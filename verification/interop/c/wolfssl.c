// wolfSSL/wolfCrypt byte-level interop shim.
//
// Compiled by build.rs only when PQCORE_WOLFSSL_DIR points at an installed
// wolfSSL prefix (headers in include/, libwolfssl.a in lib/). The Rust harness
// calls these peer-agnostic entry points; algorithm ids select the parameter
// set. Every function returns 1 on success, 0 on failure, and wolf_sig_verify
// also returns 0 for an invalid signature.
//
// Interop is functional evidence only: this is not ACVP/CMVP/FIPS 140-3
// validation, and every registry row stays `draft`.

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/wolfcrypt/wc_mldsa.h>
#include <wolfssl/wolfcrypt/wc_mlkem.h>
#include <wolfssl/wolfcrypt/wc_slhdsa.h>

// KEM ids: 0 = ML-KEM-512, 1 = ML-KEM-768, 2 = ML-KEM-1024.
typedef struct {
    int alg;
    MlKemKey key;
} wolf_kem;

// Signature ids: 0 = ML-DSA-44, 1 = ML-DSA-65, 2 = ML-DSA-87,
// 3 = SLH-DSA-SHA2-128s, 4 = SLH-DSA-SHAKE-256f.
typedef struct {
    int alg;
    union {
        wc_MlDsaKey dsa;
        SlhDsaKey slh;
    } u;
} wolf_sig;

static int kem_type(int alg) {
    switch (alg) {
    case 0:
        return WC_ML_KEM_512;
    case 1:
        return WC_ML_KEM_768;
    case 2:
        return WC_ML_KEM_1024;
    default:
        return -1;
    }
}

static int mldsa_level(int alg) {
    switch (alg) {
    case 0:
        return WC_ML_DSA_44;
    case 1:
        return WC_ML_DSA_65;
    case 2:
        return WC_ML_DSA_87;
    default:
        return -1;
    }
}

static int slh_param(int alg, enum SlhDsaParam *param, size_t *n) {
    switch (alg) {
    case 3:
        *param = SLHDSA_SHAKE128S;
        *n = 16;
        return 1;
    case 4:
        *param = SLHDSA_SHAKE256F;
        *n = 32;
        return 1;
    default:
        return 0;
    }
}

void *wolf_kem_new(int alg, const uint8_t *seed, size_t seed_len) {
    if (seed == NULL || seed_len != WC_ML_KEM_MAKEKEY_RAND_SZ) {
        return NULL;
    }
    int type = kem_type(alg);
    if (type < 0) {
        return NULL;
    }
    wolf_kem *handle = calloc(1, sizeof(*handle));
    if (handle == NULL) {
        return NULL;
    }
    handle->alg = alg;
    if (wc_MlKemKey_Init(&handle->key, type, NULL, INVALID_DEVID) != 0 ||
        wc_MlKemKey_MakeKeyWithRandom(&handle->key, seed, (int)seed_len) !=
            0) {
        wc_MlKemKey_Free(&handle->key);
        free(handle);
        return NULL;
    }
    return handle;
}

void wolf_kem_free(void *pointer) {
    wolf_kem *handle = pointer;
    if (handle != NULL) {
        wc_MlKemKey_Free(&handle->key);
        free(handle);
    }
}

int wolf_kem_public(int alg, const void *pointer, uint8_t *out,
                    size_t *out_len) {
    const wolf_kem *handle = pointer;
    if (handle == NULL || handle->alg != alg || out == NULL ||
        out_len == NULL) {
        return 0;
    }
    word32 length = 0;
    if (wc_MlKemKey_PublicKeySize((MlKemKey *)&handle->key, &length) != 0 ||
        *out_len < length) {
        return 0;
    }
    if (wc_MlKemKey_EncodePublicKey((MlKemKey *)&handle->key, out, length) !=
        0) {
        return 0;
    }
    *out_len = length;
    return 1;
}

int wolf_kem_encap(int alg, const uint8_t *pk, size_t pk_len, uint8_t *ct,
                   size_t *ct_len, uint8_t *ss, size_t *ss_len) {
    if (pk == NULL || ct == NULL || ct_len == NULL || ss == NULL ||
        ss_len == NULL) {
        return 0;
    }
    int type = kem_type(alg);
    if (type < 0) {
        return 0;
    }
    MlKemKey key;
    if (wc_MlKemKey_Init(&key, type, NULL, INVALID_DEVID) != 0) {
        return 0;
    }
    word32 needed_ct = 0;
    word32 needed_ss = 0;
    int ok = wc_MlKemKey_DecodePublicKey(&key, pk, (word32)pk_len) == 0 &&
             wc_MlKemKey_CipherTextSize(&key, &needed_ct) == 0 &&
             wc_MlKemKey_SharedSecretSize(&key, &needed_ss) == 0 &&
             *ct_len >= needed_ct && *ss_len >= needed_ss;
    if (ok) {
        uint8_t random[WC_ML_KEM_ENC_RAND_SZ];
        memset(random, 0x42, sizeof(random));
        ok = wc_MlKemKey_EncapsulateWithRandom(&key, ct, ss, random,
                                              sizeof(random)) == 0;
        if (ok) {
            *ct_len = needed_ct;
            *ss_len = needed_ss;
        }
    }
    wc_MlKemKey_Free(&key);
    return ok;
}

int wolf_kem_decap(int alg, const void *pointer, const uint8_t *ct,
                   size_t ct_len, uint8_t *ss, size_t *ss_len) {
    const wolf_kem *handle = pointer;
    if (handle == NULL || handle->alg != alg || ct == NULL || ss == NULL ||
        ss_len == NULL) {
        return 0;
    }
    word32 needed = 0;
    if (wc_MlKemKey_SharedSecretSize((MlKemKey *)&handle->key, &needed) != 0 ||
        *ss_len < needed ||
        wc_MlKemKey_Decapsulate((MlKemKey *)&handle->key, ss, ct,
                                (word32)ct_len) != 0) {
        return 0;
    }
    *ss_len = needed;
    return 1;
}

void *wolf_sig_new(int alg, const uint8_t *seed, size_t seed_len) {
    if (seed == NULL) {
        return NULL;
    }
    wolf_sig *handle = calloc(1, sizeof(*handle));
    if (handle == NULL) {
        return NULL;
    }
    handle->alg = alg;
    if (alg <= 2) {
        int level = mldsa_level(alg);
        if (seed_len != 32 ||
            wc_MlDsaKey_Init(&handle->u.dsa, NULL, INVALID_DEVID) != 0 ||
            wc_MlDsaKey_SetParams(&handle->u.dsa, (byte)level) != 0 ||
            wc_MlDsaKey_MakeKeyFromSeed(&handle->u.dsa, seed) != 0) {
            wc_MlDsaKey_Free(&handle->u.dsa);
            free(handle);
            return NULL;
        }
    } else {
        enum SlhDsaParam param;
        size_t n = 0;
        if (!slh_param(alg, &param, &n) || seed_len != 3 * n ||
            wc_SlhDsaKey_Init(&handle->u.slh, param, NULL, INVALID_DEVID) !=
                0 ||
            wc_SlhDsaKey_MakeKeyWithRandom(&handle->u.slh, seed, (word32)n,
                                          seed + n, (word32)n, seed + 2 * n,
                                          (word32)n) != 0) {
            wc_SlhDsaKey_Free(&handle->u.slh);
            free(handle);
            return NULL;
        }
    }
    return handle;
}

void wolf_sig_free(void *pointer) {
    wolf_sig *handle = pointer;
    if (handle != NULL) {
        if (handle->alg <= 2) {
            wc_MlDsaKey_Free(&handle->u.dsa);
        } else {
            wc_SlhDsaKey_Free(&handle->u.slh);
        }
        free(handle);
    }
}

int wolf_sig_public(int alg, const void *pointer, uint8_t *out,
                    size_t *out_len) {
    const wolf_sig *handle = pointer;
    if (handle == NULL || handle->alg != alg || out == NULL ||
        out_len == NULL) {
        return 0;
    }
    if (alg <= 2) {
        word32 length = (word32)*out_len;
        if (wc_MlDsaKey_ExportPubRaw((wc_MlDsaKey *)&handle->u.dsa, out,
                                    &length) != 0) {
            return 0;
        }
        *out_len = length;
        return 1;
    }
    word32 length = (word32)*out_len;
    if (wc_SlhDsaKey_ExportPublic((SlhDsaKey *)&handle->u.slh, out, &length) !=
        0) {
        return 0;
    }
    *out_len = length;
    return 1;
}

int wolf_sig_sign(int alg, const void *pointer, const uint8_t *msg,
                  size_t msg_len, const uint8_t *ctx, size_t ctx_len,
                  uint8_t *sig, size_t *sig_len) {
    const wolf_sig *handle = pointer;
    if (handle == NULL || handle->alg != alg || sig == NULL ||
        sig_len == NULL || ctx_len > 255) {
        return 0;
    }
    if (alg <= 2) {
        word32 length = (word32)*sig_len;
        uint8_t seed[32];
        memset(seed, 0x42, sizeof(seed));
        if (wc_MlDsaKey_SignCtxWithSeed(
                (wc_MlDsaKey *)&handle->u.dsa, ctx, (byte)ctx_len, sig,
                &length, msg, (word32)msg_len, seed) != 0) {
            return 0;
        }
        *sig_len = length;
        return 1;
    }
    word32 length = (word32)*sig_len;
    if (wc_SlhDsaKey_SignDeterministic((SlhDsaKey *)&handle->u.slh, ctx,
                                      (byte)ctx_len, msg, (word32)msg_len,
                                      sig, &length) != 0) {
        return 0;
    }
    *sig_len = length;
    return 1;
}

int wolf_sig_verify(int alg, const uint8_t *pk, size_t pk_len,
                    const uint8_t *sig, size_t sig_len, const uint8_t *msg,
                    size_t msg_len, const uint8_t *ctx, size_t ctx_len) {
    if (pk == NULL || ctx_len > 255) {
        return -1;
    }
    if (alg <= 2) {
        int level = mldsa_level(alg);
        wc_MlDsaKey key;
        if (wc_MlDsaKey_Init(&key, NULL, INVALID_DEVID) != 0) {
            return -1;
        }
        int res = 0;
        int ok = wc_MlDsaKey_SetParams(&key, (byte)level) == 0 &&
                 wc_MlDsaKey_ImportPubRaw(&key, pk, (word32)pk_len) == 0 &&
                 wc_MlDsaKey_VerifyCtx(&key, sig, (word32)sig_len, ctx,
                                       (byte)ctx_len, msg, (word32)msg_len,
                                       &res) == 0;
        wc_MlDsaKey_Free(&key);
        return ok ? (res ? 1 : 0) : -1;
    }
    enum SlhDsaParam param;
    size_t n = 0;
    if (!slh_param(alg, &param, &n)) {
        return -1;
    }
    SlhDsaKey key;
    if (wc_SlhDsaKey_Init(&key, param, NULL, INVALID_DEVID) != 0) {
        return -1;
    }
    int result = -1;
    if (wc_SlhDsaKey_ImportPublic(&key, pk, (word32)pk_len) == 0) {
        result = wc_SlhDsaKey_Verify(&key, ctx, (byte)ctx_len, msg,
                                     (word32)msg_len, sig,
                                     (word32)sig_len) == 0
                     ? 1
                     : 0;
    }
    wc_SlhDsaKey_Free(&key);
    return result;
}
