// BoringSSL byte-level interop shim.
//
// Compiled by build.rs only when PQCORE_BORINGSSL_DIR points at an installed
// BoringSSL prefix (headers in include/, libcrypto.a in lib/). The Rust
// harness calls these peer-agnostic entry points; algorithm ids select the
// parameter set. Every function returns 1 on success, 0 on failure, and
// bssl_sig_verify also returns 0 for an invalid signature and -1 when the
// public key cannot be parsed.
//
// Interop is functional evidence only: this is not ACVP/CMVP/FIPS 140-3
// validation, and every registry row stays `draft`.

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bytestring.h>
#include <openssl/mlkem.h>
#include <openssl/mldsa.h>
#include <openssl/slhdsa.h>

// KEM ids: 0 = ML-KEM-768, 1 = ML-KEM-1024.
typedef struct {
    int alg;
    union {
        struct MLKEM768_private_key k768;
        struct MLKEM1024_private_key k1024;
    } u;
} bssl_kem;

// Signature ids: 0 = ML-DSA-44, 1 = ML-DSA-65, 2 = ML-DSA-87,
// 3 = SLH-DSA-SHA2-128s, 4 = SLH-DSA-SHAKE-256f.
typedef struct {
    int alg;
    union {
        struct MLDSA44_private_key d44;
        struct MLDSA65_private_key d65;
        struct MLDSA87_private_key d87;
        uint8_t slh_sha2_128s[SLHDSA_SHA2_128S_PRIVATE_KEY_BYTES];
        uint8_t slh_shake_256f[SLHDSA_SHAKE_256F_PRIVATE_KEY_BYTES];
    } u;
} bssl_sig;

void *bssl_kem_new(int alg, const uint8_t *seed, size_t seed_len) {
    if (seed == NULL) {
        return NULL;
    }
    bssl_kem *handle = calloc(1, sizeof(*handle));
    if (handle == NULL) {
        return NULL;
    }
    handle->alg = alg;
    int ok = 0;
    switch (alg) {
    case 0:
        ok = MLKEM768_private_key_from_seed(&handle->u.k768, seed, seed_len);
        break;
    case 1:
        ok = MLKEM1024_private_key_from_seed(&handle->u.k1024, seed, seed_len);
        break;
    default:
        break;
    }
    if (!ok) {
        free(handle);
        return NULL;
    }
    return handle;
}

void bssl_kem_free(void *pointer) { free(pointer); }

int bssl_kem_public(int alg, const void *pointer, uint8_t *out,
                    size_t *out_len) {
    const bssl_kem *handle = pointer;
    if (handle == NULL || handle->alg != alg || out == NULL ||
        out_len == NULL) {
        return 0;
    }
    CBB cbb;
    if (!CBB_init(&cbb, 2048)) {
        return 0;
    }
    int ok = 0;
    switch (alg) {
    case 0: {
        struct MLKEM768_public_key public_key;
        MLKEM768_public_from_private(&public_key, &handle->u.k768);
        ok = *out_len >= MLKEM768_PUBLIC_KEY_BYTES &&
             MLKEM768_marshal_public_key(&cbb, &public_key) &&
             CBB_len(&cbb) == MLKEM768_PUBLIC_KEY_BYTES;
        break;
    }
    case 1: {
        struct MLKEM1024_public_key public_key;
        MLKEM1024_public_from_private(&public_key, &handle->u.k1024);
        ok = *out_len >= MLKEM1024_PUBLIC_KEY_BYTES &&
             MLKEM1024_marshal_public_key(&cbb, &public_key) &&
             CBB_len(&cbb) == MLKEM1024_PUBLIC_KEY_BYTES;
        break;
    }
    default:
        break;
    }
    if (ok) {
        memcpy(out, CBB_data(&cbb), CBB_len(&cbb));
        *out_len = CBB_len(&cbb);
    }
    CBB_cleanup(&cbb);
    return ok;
}

int bssl_kem_encap(int alg, const uint8_t *pk, size_t pk_len, uint8_t *ct,
                   size_t *ct_len, uint8_t *ss, size_t *ss_len) {
    if (pk == NULL || ct == NULL || ct_len == NULL || ss == NULL ||
        ss_len == NULL) {
        return 0;
    }
    CBS cbs;
    CBS_init(&cbs, pk, pk_len);
    switch (alg) {
    case 0: {
        struct MLKEM768_public_key public_key;
        if (*ct_len < MLKEM768_CIPHERTEXT_BYTES ||
            *ss_len < MLKEM_SHARED_SECRET_BYTES) {
            return 0;
        }
        if (!MLKEM768_parse_public_key(&public_key, &cbs) ||
            CBS_len(&cbs) != 0) {
            return 0;
        }
        MLKEM768_encap(ct, ss, &public_key);
        *ct_len = MLKEM768_CIPHERTEXT_BYTES;
        *ss_len = MLKEM_SHARED_SECRET_BYTES;
        return 1;
    }
    case 1: {
        struct MLKEM1024_public_key public_key;
        if (*ct_len < MLKEM1024_CIPHERTEXT_BYTES ||
            *ss_len < MLKEM_SHARED_SECRET_BYTES) {
            return 0;
        }
        if (!MLKEM1024_parse_public_key(&public_key, &cbs) ||
            CBS_len(&cbs) != 0) {
            return 0;
        }
        MLKEM1024_encap(ct, ss, &public_key);
        *ct_len = MLKEM1024_CIPHERTEXT_BYTES;
        *ss_len = MLKEM_SHARED_SECRET_BYTES;
        return 1;
    }
    default:
        return 0;
    }
}

int bssl_kem_decap(int alg, const void *pointer, const uint8_t *ct,
                   size_t ct_len, uint8_t *ss, size_t *ss_len) {
    const bssl_kem *handle = pointer;
    if (handle == NULL || handle->alg != alg || ct == NULL || ss == NULL ||
        ss_len == NULL || *ss_len < MLKEM_SHARED_SECRET_BYTES) {
        return 0;
    }
    switch (alg) {
    case 0:
        if (!MLKEM768_decap(ss, ct, ct_len, &handle->u.k768)) {
            return 0;
        }
        break;
    case 1:
        if (!MLKEM1024_decap(ss, ct, ct_len, &handle->u.k1024)) {
            return 0;
        }
        break;
    default:
        return 0;
    }
    *ss_len = MLKEM_SHARED_SECRET_BYTES;
    return 1;
}

void *bssl_sig_new(int alg, const uint8_t *seed, size_t seed_len) {
    if (seed == NULL) {
        return NULL;
    }
    bssl_sig *handle = calloc(1, sizeof(*handle));
    if (handle == NULL) {
        return NULL;
    }
    handle->alg = alg;
    int ok = 0;
    switch (alg) {
    case 0:
        ok = MLDSA44_private_key_from_seed(&handle->u.d44, seed, seed_len);
        break;
    case 1:
        ok = MLDSA65_private_key_from_seed(&handle->u.d65, seed, seed_len);
        break;
    case 2:
        ok = MLDSA87_private_key_from_seed(&handle->u.d87, seed, seed_len);
        break;
    case 3: {
        uint8_t public_key[SLHDSA_SHA2_128S_PUBLIC_KEY_BYTES];
        if (seed_len == SLHDSA_SHA2_128S_SEED_BYTES) {
            SLHDSA_SHA2_128S_generate_key_from_seed(
                public_key, handle->u.slh_sha2_128s, seed);
            ok = 1;
        }
        break;
    }
    case 4: {
        uint8_t public_key[SLHDSA_SHAKE_256F_PUBLIC_KEY_BYTES];
        if (seed_len == SLHDSA_SHAKE_256F_SEED_BYTES) {
            SLHDSA_SHAKE_256F_generate_key_from_seed(
                public_key, handle->u.slh_shake_256f, seed);
            ok = 1;
        }
        break;
    }
    default:
        break;
    }
    if (!ok) {
        free(handle);
        return NULL;
    }
    return handle;
}

void bssl_sig_free(void *pointer) { free(pointer); }

int bssl_sig_public(int alg, const void *pointer, uint8_t *out,
                    size_t *out_len) {
    const bssl_sig *handle = pointer;
    if (handle == NULL || handle->alg != alg || out == NULL ||
        out_len == NULL) {
        return 0;
    }
    CBB cbb;
    if (!CBB_init(&cbb, 512)) {
        return 0;
    }
    int ok = 0;
    switch (alg) {
    case 0: {
        struct MLDSA44_public_key public_key;
        ok = MLDSA44_public_from_private(&public_key, &handle->u.d44) &&
             *out_len >= MLDSA44_PUBLIC_KEY_BYTES &&
             MLDSA44_marshal_public_key(&cbb, &public_key) &&
             CBB_len(&cbb) == MLDSA44_PUBLIC_KEY_BYTES;
        break;
    }
    case 1: {
        struct MLDSA65_public_key public_key;
        ok = MLDSA65_public_from_private(&public_key, &handle->u.d65) &&
             *out_len >= MLDSA65_PUBLIC_KEY_BYTES &&
             MLDSA65_marshal_public_key(&cbb, &public_key) &&
             CBB_len(&cbb) == MLDSA65_PUBLIC_KEY_BYTES;
        break;
    }
    case 2: {
        struct MLDSA87_public_key public_key;
        ok = MLDSA87_public_from_private(&public_key, &handle->u.d87) &&
             *out_len >= MLDSA87_PUBLIC_KEY_BYTES &&
             MLDSA87_marshal_public_key(&cbb, &public_key) &&
             CBB_len(&cbb) == MLDSA87_PUBLIC_KEY_BYTES;
        break;
    }
    case 3:
        if (*out_len >= SLHDSA_SHA2_128S_PUBLIC_KEY_BYTES) {
            SLHDSA_SHA2_128S_public_from_private(out, handle->u.slh_sha2_128s);
            *out_len = SLHDSA_SHA2_128S_PUBLIC_KEY_BYTES;
            return 1;
        }
        break;
    case 4:
        if (*out_len >= SLHDSA_SHAKE_256F_PUBLIC_KEY_BYTES) {
            SLHDSA_SHAKE_256F_public_from_private(out, handle->u.slh_shake_256f);
            *out_len = SLHDSA_SHAKE_256F_PUBLIC_KEY_BYTES;
            return 1;
        }
        break;
    default:
        break;
    }
    if (ok) {
        memcpy(out, CBB_data(&cbb), CBB_len(&cbb));
        *out_len = CBB_len(&cbb);
    }
    CBB_cleanup(&cbb);
    return ok;
}

int bssl_sig_sign(int alg, const void *pointer, const uint8_t *msg,
                  size_t msg_len, const uint8_t *ctx, size_t ctx_len,
                  uint8_t *sig, size_t *sig_len) {
    const bssl_sig *handle = pointer;
    if (handle == NULL || handle->alg != alg || sig == NULL ||
        sig_len == NULL) {
        return 0;
    }
    switch (alg) {
    case 0:
        if (*sig_len < MLDSA44_SIGNATURE_BYTES) {
            return 0;
        }
        if (!MLDSA44_sign(sig, &handle->u.d44, msg, msg_len, ctx, ctx_len)) {
            return 0;
        }
        *sig_len = MLDSA44_SIGNATURE_BYTES;
        return 1;
    case 1:
        if (*sig_len < MLDSA65_SIGNATURE_BYTES) {
            return 0;
        }
        if (!MLDSA65_sign(sig, &handle->u.d65, msg, msg_len, ctx, ctx_len)) {
            return 0;
        }
        *sig_len = MLDSA65_SIGNATURE_BYTES;
        return 1;
    case 2:
        if (*sig_len < MLDSA87_SIGNATURE_BYTES) {
            return 0;
        }
        if (!MLDSA87_sign(sig, &handle->u.d87, msg, msg_len, ctx, ctx_len)) {
            return 0;
        }
        *sig_len = MLDSA87_SIGNATURE_BYTES;
        return 1;
    case 3:
        if (*sig_len < SLHDSA_SHA2_128S_SIGNATURE_BYTES) {
            return 0;
        }
        if (!SLHDSA_SHA2_128S_sign(sig, handle->u.slh_sha2_128s, msg, msg_len,
                                   ctx, ctx_len)) {
            return 0;
        }
        *sig_len = SLHDSA_SHA2_128S_SIGNATURE_BYTES;
        return 1;
    case 4:
        if (*sig_len < SLHDSA_SHAKE_256F_SIGNATURE_BYTES) {
            return 0;
        }
        if (!SLHDSA_SHAKE_256F_sign(sig, handle->u.slh_shake_256f, msg,
                                   msg_len, ctx, ctx_len)) {
            return 0;
        }
        *sig_len = SLHDSA_SHAKE_256F_SIGNATURE_BYTES;
        return 1;
    default:
        return 0;
    }
}

int bssl_sig_verify(int alg, const uint8_t *pk, size_t pk_len,
                    const uint8_t *sig, size_t sig_len, const uint8_t *msg,
                    size_t msg_len, const uint8_t *ctx, size_t ctx_len) {
    if (pk == NULL) {
        return -1;
    }
    CBS cbs;
    CBS_init(&cbs, pk, pk_len);
    switch (alg) {
    case 0: {
        struct MLDSA44_public_key public_key;
        if (!MLDSA44_parse_public_key(&public_key, &cbs) ||
            CBS_len(&cbs) != 0) {
            return -1;
        }
        return MLDSA44_verify(&public_key, sig, sig_len, msg, msg_len, ctx,
                              ctx_len);
    }
    case 1: {
        struct MLDSA65_public_key public_key;
        if (!MLDSA65_parse_public_key(&public_key, &cbs) ||
            CBS_len(&cbs) != 0) {
            return -1;
        }
        return MLDSA65_verify(&public_key, sig, sig_len, msg, msg_len, ctx,
                              ctx_len);
    }
    case 2: {
        struct MLDSA87_public_key public_key;
        if (!MLDSA87_parse_public_key(&public_key, &cbs) ||
            CBS_len(&cbs) != 0) {
            return -1;
        }
        return MLDSA87_verify(&public_key, sig, sig_len, msg, msg_len, ctx,
                              ctx_len);
    }
    case 3:
        if (pk_len != SLHDSA_SHA2_128S_PUBLIC_KEY_BYTES) {
            return -1;
        }
        return SLHDSA_SHA2_128S_verify(sig, sig_len, pk, msg, msg_len, ctx,
                                       ctx_len);
    case 4:
        if (pk_len != SLHDSA_SHAKE_256F_PUBLIC_KEY_BYTES) {
            return -1;
        }
        return SLHDSA_SHAKE_256F_verify(sig, sig_len, pk, msg, msg_len, ctx,
                                        ctx_len);
    default:
        return -1;
    }
}
