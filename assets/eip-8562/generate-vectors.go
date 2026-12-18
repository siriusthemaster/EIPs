// Generates the SLH-DSA verifier test vectors: one valid proof per supported FIPS 205
// parameter set, with keys derived from the parameter set name and the
// deterministic signature of the message with the empty context string, followed
// by invalid proofs built from the same keys, each wrong in exactly one way.
package main

import (
	"bytes"
	"crypto"
	_ "crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"

	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/cloudflare/circl/xof"
	"golang.org/x/crypto/sha3"
)

type set struct {
	Name    string
	Address string
	Gas     uint64
}

var sets = []set{
	{"SLH-DSA-SHAKE-256s", "0x81a4", 215700},
	{"SLH-DSA-SHAKE-256f", "0x81a5", 447500},
}

type vector struct {
	ParameterSet string `json:"parameterSet"`
	Verifier     string `json:"verifier"`
	Gas          uint64 `json:"gas"`
	PublicKey    string `json:"publicKey"`
	Key          string `json:"key"`
	Msg          string `json:"msg"`
	Proof        string `json:"proof"`
	Valid        bool   `json:"valid"`
	Comment      string `json:"comment,omitempty"`
}

func keccak(b []byte) []byte {
	h := sha3.NewLegacyKeccak256()
	h.Write(b)
	return h.Sum(nil)
}

func hx(b []byte) string { return "0x" + hex.EncodeToString(b) }

func flip(b []byte, i int) []byte {
	c := append([]byte{}, b...)
	c[i] ^= 1
	return c
}

// claim evaluates the verifier as the specification's pseudocode does, on
// key || msg || proof.
func claim(pub *slhdsa.PublicKey, sigLen int, key, msg, proof []byte) bool {
	if len(key) != 32 || len(msg) != 32 || len(proof) != 64+sigLen {
		return false
	}
	if !bytes.Equal(key, keccak(proof[:64])) {
		return false
	}
	var pk slhdsa.PublicKey
	pk.ID = pub.ID
	if pk.UnmarshalBinary(proof[:64]) != nil {
		return false
	}
	return slhdsa.Verify(&pk, slhdsa.NewMessage(msg), proof[64:], nil)
}

func main() {
	msg := keccak([]byte("EIP-8141 proof frame: SLH-DSA test vector"))
	var out []vector
	type signed struct {
		s    set
		pub  slhdsa.PublicKey
		priv slhdsa.PrivateKey
		pk   []byte
		sig  []byte
	}
	var all []signed
	for _, s := range sets {
		id, err := slhdsa.IDByName(s.Name)
		if err != nil {
			panic(err)
		}
		// Deterministic key material: SHAKE256 of the parameter set name.
		rnd := sha3.NewShake256()
		rnd.Write([]byte("slh-dsa verifier vectors: " + s.Name))
		pub, priv, err := slhdsa.GenerateKey(rnd, id)
		if err != nil {
			panic(err)
		}
		pk, err := pub.MarshalBinary()
		if err != nil {
			panic(err)
		}
		sig, err := slhdsa.SignDeterministic(&priv, slhdsa.NewMessage(msg), nil)
		if err != nil {
			panic(err)
		}
		if !slhdsa.Verify(&pub, slhdsa.NewMessage(msg), sig, nil) {
			panic("self-verify failed for " + s.Name)
		}
		// Sanity: tampering must fail.
		bad := append([]byte{}, sig...)
		bad[len(bad)-1] ^= 1
		if slhdsa.Verify(&pub, slhdsa.NewMessage(msg), bad, nil) {
			panic("tampered signature verified for " + s.Name)
		}
		proof := append(append([]byte{}, pk...), sig...)
		out = append(out, vector{
			ParameterSet: s.Name, Verifier: s.Address, Gas: s.Gas,
			PublicKey: hx(pk), Key: hx(keccak(pk)), Msg: hx(msg), Proof: hx(proof), Valid: true,
		})
		fmt.Fprintf(os.Stderr, "%-20s pk=%d sig=%d proof=%d\n", s.Name, len(pk), len(sig), len(proof))
		all = append(all, signed{s, pub, priv, pk, sig})
	}
	for i, a := range all {
		// The other set's valid signature: a real signature of the wrong length.
		other := all[(i+1)%len(all)].sig
		out = append(out, negatives(a.s, &a.pub, &a.priv, a.pk, msg, a.sig, other)...)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		panic(err)
	}
}

// negatives returns eleven invalid proofs for one parameter set. Each differs from
// the valid vector in one way only, and each is checked to fail for that reason
// alone: the signatures in the context and pre-hash cases verify under the
// variant they were made for, and every other case changes one byte or the length.
func negatives(s set, pub *slhdsa.PublicKey, priv *slhdsa.PrivateKey, pk, msg, sig, other []byte) []vector {
	key := keccak(pk)
	ctx := []byte("EIP-8141")
	ctxSig, err := slhdsa.SignDeterministic(priv, slhdsa.NewMessage(msg), ctx)
	if err != nil {
		panic(err)
	}
	if !slhdsa.Verify(pub, slhdsa.NewMessage(msg), ctxSig, ctx) {
		panic("context signature does not verify under its context for " + s.Name)
	}
	ph, err := slhdsa.NewPreHashWithXof(xof.SHAKE256)
	if err != nil {
		panic(err)
	}
	ph.Write(msg)
	phMsg, err := ph.BuildMessage()
	if err != nil {
		panic(err)
	}
	phSig, err := slhdsa.SignDeterministic(priv, phMsg, nil)
	if err != nil {
		panic(err)
	}
	ph.Write(msg)
	phCheck, _ := ph.BuildMessage()
	if !slhdsa.Verify(pub, phCheck, phSig, nil) {
		panic("pre-hash signature does not verify as HashSLH-DSA for " + s.Name)
	}
	sha512Sig := preHashSign(s, pub, priv, msg)
	// The signature is R (n = 32 bytes), then SIG_FORS, then SIG_HT.
	forsStart := 32
	forsEnd := forsStart + forsSize(pub.ID)
	cases := []struct {
		comment string
		key     []byte
		sig     []byte
		extra   int
	}{
		{"signature with the non-empty context string \"EIP-8141\"", key, ctxSig, 0},
		{"HashSLH-DSA signature, SHAKE256 pre-hash of msg, empty context", key, phSig, 0},
		{"key is keccak256(pk) with its first bit flipped", flip(key, 0), sig, 0},
		{"proof one byte short: the last signature byte removed", key, sig, -1},
		{"proof one byte long: a zero byte appended", key, sig, 1},
		{"one bit flipped in R, signature byte 0", key, flip(sig, 0), 0},
		{fmt.Sprintf("one bit flipped in SIG_FORS, signature byte %d", (forsStart+forsEnd)/2), key, flip(sig, (forsStart+forsEnd)/2), 0},
		{fmt.Sprintf("one bit flipped in SIG_HT, signature byte %d", len(sig)-1), key, flip(sig, len(sig)-1), 0},
		{"HashSLH-DSA signature, SHA-512 pre-hash of msg, empty context", key, sha512Sig, 0},
		{fmt.Sprintf("the other parameter set's valid signature of msg, %d bytes", len(other)), key, other, 0},
		{"empty signature: the proof is pk alone", key, []byte{}, 0},
	}
	var out []vector
	for _, c := range cases {
		proof := append(append([]byte{}, pk...), c.sig...)
		switch c.extra {
		case -1:
			proof = proof[:len(proof)-1]
		case 1:
			proof = append(proof, 0)
		}
		if claim(pub, len(sig), c.key, msg, proof) {
			panic("invalid vector accepted for " + s.Name + ": " + c.comment)
		}
		out = append(out, vector{
			ParameterSet: s.Name, Verifier: s.Address, Gas: s.Gas,
			PublicKey: hx(pk), Key: hx(c.key), Msg: hx(msg), Proof: hx(proof), Valid: false,
			Comment: c.comment,
		})
	}
	if !claim(pub, len(sig), key, msg, append(append([]byte{}, pk...), sig...)) {
		panic("valid vector rejected by claim for " + s.Name)
	}
	return out
}

// forsSize is the length of SIG_FORS, k * (a + 1) * n bytes, for the two sets.
func forsSize(id slhdsa.ID) int {
	switch id {
	case slhdsa.SHAKE_256s:
		return 22 * (14 + 1) * 32
	case slhdsa.SHAKE_256f:
		return 35 * (9 + 1) * 32
	}
	panic("unsupported parameter set")
}

// preHashSign returns the HashSLH-DSA signature of msg with the SHA-512
// pre-hash and the empty context, checked to verify as HashSLH-DSA.
func preHashSign(s set, pub *slhdsa.PublicKey, priv *slhdsa.PrivateKey, msg []byte) []byte {
	ph, err := slhdsa.NewPreHashWithHash(crypto.SHA512)
	if err != nil {
		panic(err)
	}
	ph.Write(msg)
	phMsg, err := ph.BuildMessage()
	if err != nil {
		panic(err)
	}
	phSig, err := slhdsa.SignDeterministic(priv, phMsg, nil)
	if err != nil {
		panic(err)
	}
	ph.Write(msg)
	phCheck, _ := ph.BuildMessage()
	if !slhdsa.Verify(pub, phCheck, phSig, nil) {
		panic("SHA-512 pre-hash signature does not verify as HashSLH-DSA for " + s.Name)
	}
	return phSig
}
