# KAT vectors

We provide four files containing Known Answer Test vectors:

- [mldsa65_32.rsp](mldsa65_32.rsp) containing test vectors for ML-DSA-65 with 32-byte messages,
- [mldsa87_32.rsp](mldsa87_32.rsp) containing test vectors for ML-DSA-87 with 32-byte messages,
- [mldsa65_nist.rsp](mldsa65_nist.rsp) containing the NIST KAT file for ML-DSA-65 (security category 3),
- [mldsa87_nist.rsp](mldsa87_nist.rsp) containing the NIST KAT file for ML-DSA-87 (security category 5).

## Format

All files use the format of the NIST KAT files. Each entry gives the public key `pk` and the signed message `sm`, the concatenation of the signature and of the message, in the encodings of FIPS-204. Signatures are computed in pure ML-DSA mode with an empty context string.

## NIST KAT files

The files `mldsa65_nist.rsp` and `mldsa87_nist.rsp` are produced by `PQCgenKAT_sign` of the NIST reference implementation of ML-DSA (pq-crystals). The message of entry `i` has `33 * (i + 1)` bytes, as set by the NIST generator, so these files test the FIPS-204 verification but cannot be given to the precompiled contracts as they are.

## Vectors with 32-byte messages

The files `mldsa65_32.rsp` and `mldsa87_32.rsp` follow the input format of the precompiled contracts. Entry `i` is derived from entry `i` of the NIST KAT file of the same parameter set:

- the random generator of the NIST KAT is seeded with the same `seed`, so `pk` and `sk` are the same as in the NIST KAT file,
- the message is the first 32 bytes of the NIST message,
- the signature is computed by the same reference implementation, its randomness being drawn from the same random generator.

The input of `VERIFY_MLDSA65` (5293 bytes) or `VERIFY_MLDSA87` (7251 bytes) is `msg || signature || pk`, where `signature` is the first 3309 bytes (ML-DSA-65) or 4627 bytes (ML-DSA-87) of `sm`. The expected output is 1 for every entry.

## Negative vectors

The files [mldsa65_32_invalid.rsp](mldsa65_32_invalid.rsp) and [mldsa87_32_invalid.rsp](mldsa87_32_invalid.rsp) contain inputs that the precompiled contracts MUST reject. Each file has 38 entries. They are derived from entries of `mldsa65_32.rsp` and `mldsa87_32.rsp`; the field `source` is the entry the mutation starts from and `case` names the mutation. The field `input` is `msg || signature || pk`, the input of the precompiled contract, so it can be passed unchanged.

|**class**|**what it tests**|
|-|-|
|`hint`|encodings of the hint `h` that Algorithm 21 of FIPS-204 rejects: a last count above ω, cumulative counts that decrease, indices that repeat or decrease inside a polynomial, a non-zero byte in the unused part of the index list|
|`forgery`|canonical encodings that carry a wrong hint, rejected by the final hash comparison|
|`norm`|the bound on the infinity norm of `z`, which must be below γ1 - β. Four entries set one coefficient of `z` to the edge of the bound (these also change the hash). Two entries per file are signatures made with the z check of the signer removed, so `c_tilde` and the hint are consistent and only the norm check rejects them; they verify as valid when the norm check is also removed from the verifier. They are new signatures by the secret key of the source entry, not mutations|
|`length`|input lengths other than 5293 (ML-DSA-65) or 7251 (ML-DSA-87): empty, message only, missing public key, missing message, one byte short or long, message of 31 bytes, and a valid input of the other parameter set|
|`content`|bit flips in `c_tilde`, `z`, the message and the public key, material from another entry, all-zero and all-0xFF fields, and a valid signature made with the context `0x61`, which the precompiled contract must reject because it verifies with the empty context|

Every entry has `expected = 0`, the 32-byte value 0, except the class `length`: the Error Cases list names an invalid input length without saying whether the call returns 0 or fails, so those entries say `expected = fail` and a client must not return 1 for them.

All entries in the classes other than `length` were checked to be rejected by two independent verifiers, @noble/post-quantum 0.5.4 and OpenSSL 3.5.10, and the starting entries to be accepted by both.

## Boundary vectors

The files [mldsa65_32_boundary.rsp](mldsa65_32_boundary.rsp) and [mldsa87_32_boundary.rsp](mldsa87_32_boundary.rsp) pin the two numeric checks of the verifier at their exact edge. They have the same input format as the other files (input = `msg || signature || pk`) and 10 entries each, but unlike the invalid files they contain both outcomes: `expected = 1` (the output MUST be the 32-byte value 1) and `expected = 0` (the output MUST be the 32-byte value 0). The negative entries of the invalid files above, in particular the two `z-over-bound-only-violation` entries, are all above the bound, so a verifier that uses `<=` instead of `<` still passes them; the boundary files close that gap.

Bounds (FIPS 204, Algorithm 8): the z norm check is `||z||inf < gamma1 - beta` with gamma1 = 524288 and beta = tau * eta, which gives 524092 for ML-DSA-65 (beta = 196) and 524168 for ML-DSA-87 (beta = 120). The hint check is at most omega ones, omega = 55 (ML-DSA-65) and 75 (ML-DSA-87).

|**case**|**expected**|**what it pins**|
|-|-|-|
|`z-max-bound-minus-1-positive`, `z-max-bound-minus-1-negative`|1|max abs z is the bound minus 1 (524091 or 524167), attained by a positive or a negative coefficient. A verifier with `< bound - 1` rejects it|
|`z-max-at-bound-positive`, `z-max-at-bound-negative`|0|max abs z is exactly the bound (524092 or 524168). A verifier with `<=` accepts it|
|`z-max-bound-plus-1-positive`, `z-max-bound-plus-1-negative`|0|max abs z is the bound plus 1|
|`hint-count-omega-valid`|1|exactly omega hint ones, the index list is full and has no padding. A verifier that rejects a count of omega (`>=` instead of `>`) fails it|
|`hint-count-omega-minus-1-valid`|1|omega - 1 hint ones, one zero padding byte|
|`hint-count-omega-plus-1`|0|the signature of `hint-count-omega-valid` with the last cumulative count set to omega + 1|
|`hint-count-omega-minus-1-padding-nonzero`|0|the signature of `hint-count-omega-minus-1-valid` with its only padding byte (slot omega - 1) set to 0x01. A padding loop that stops one slot early accepts it|

In every `z-max` entry `c_tilde` and the hint are those of a genuine signature, so the norm check is the only thing that can reject the entry; the entries at and above the bound are accepted when the z norm check is removed from the verifier. The accepted entries (bound - 1, omega, omega - 1) are outputs of the unmodified signer.

Each entry lists the fields `n`, `seed`, `source`, `zmax`, `zindex` and `hintcount`. Generation is deterministic, see `tools/gen_boundary.mjs`: candidate n = 0, 1, 2, ... signs entry (n mod 100) of `mldsa65_32.rsp` or `mldsa87_32.rsp` with `extraEntropy = SHA-256("eip8051-boundary-v1|<parameter set name>|" + n)` (the field `seed`), using @noble/post-quantum 0.5.4 with the z norm check removed from the signer so that signatures with `||z||inf >= gamma1 - beta` are not rejected during signing. The first candidate that hits each target (max abs z and sign of its coefficient, or hint count) is used. ML-DSA-65 needed 2345 candidates and ML-DSA-87 1714. Running the script again reproduces both files byte for byte.

Verification, all three agree with the `expected` field on every entry:

- `tools/gen_boundary.mjs` checks each entry with @noble/post-quantum 0.5.4 and OpenSSL 3.5.10, and checks that the entries at and above the bound are accepted by the noble build without the z norm check,
- `tools/verify_boundary.py` checks every entry with dilithium-py 1.5.1 (pure Python),
- `tools/mutant_check.mjs` runs faulty verifiers built from noble: `<=` on z, `< bound - 1` on z, `>=` on the hint count and a padding loop one slot short. The invalid files catch only the last one; the boundary files catch all four (`<=` by the two `at-bound` entries, `< bound - 1` by the two `bound-minus-1` entries, `>=` by `hint-count-omega-valid`, the short padding loop by `hint-count-omega-minus-1-padding-nonzero`).

The entry `hint-count-omega-plus-1` pins the rejection of a last cumulative count above omega; a decoder that accepts it would read a count byte as a hint index, which is not distinguishable by a valid signature, so it is a conformance entry rather than a mutant catcher.

To reproduce, run `npm i @noble/post-quantum@0.5.4`, then `node gen_boundary.mjs <directory with the .rsp files> <output directory>` (it also builds the faulty verifiers), then `node mutant_check.mjs <directory with the .rsp files>` and `python3 verify_boundary.py mldsa65_32_boundary.rsp mldsa87_32_boundary.rsp` with `pip install dilithium-py==1.5.1`; the two scripts are in `tools/` and must be run from a directory where `@noble/post-quantum` resolves.

SHA-256 checksums of all vector files are in [SHA256SUMS](SHA256SUMS) (`sha256sum -c SHA256SUMS`).
