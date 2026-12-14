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
