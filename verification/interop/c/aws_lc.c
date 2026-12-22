// AWS-LC byte-level interop shim.
//
// Compiled by build.rs only when PQCORE_AWS_LC_DIR points at an installed
// AWS-LC prefix (headers in include/, libcrypto.a in lib/). AWS-LC has no
// seeded key-generation entry point for these algorithms, so the shim imports
// PQCore's already-generated raw keys through the EVP raw-key constructors and
// exercises AWS-LC's own encapsulation, decapsulation, signing and verification.
//
// Interop is functional evidence only: this is not ACVP/CMVP/FIPS 140-3
// validation, and every registry row stays `draft`.

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/evp.h>
#include <openssl/nid.h>

// KEM ids: 0 = ML-KEM-512, 1 = ML-KEM-768, 2 = ML-KEM-1024.
typedef struct {
    int alg;
    EVP_PKEY *key;
} aws_kem;

// Signature ids: 0 = ML-DSA-44, 1 = ML-DSA-65, 2 = ML-DSA-87.
typedef struct {
    int alg;
    EVP_PKEY *key;
} aws_sig;

static int kem_nid(int alg) {
    switch (alg) {
    case 0:
        return NID_MLKEM512;
    case 1:
        return NID_MLKEM768;
    case 2:
        return NID_MLKEM1024;
    default:
        return 0;
    }
}

static int sig_nid(int alg) {
    switch (alg) {
    case 0:
        return NID_MLDSA44;
    case 1:
        return NID_MLDSA65;
    case 2:
        return NID_MLDSA87;
    default:
        return 0;
    }
}

void *aws_kem_new(int alg, const uint8_t *pk, size_t pk_len,
                  const uint8_t *sk, size_t sk_len) {
    int nid = kem_nid(alg);
    if (nid == 0 || pk == NULL || sk == NULL) {
        return NULL;
    }
    EVP_PKEY *key = EVP_PKEY_kem_new_raw_key(nid, pk, pk_len, sk, sk_len);
    if (key == NULL) {
        return NULL;
    }
    aws_kem *handle = calloc(1, sizeof(*handle));
    if (handle == NULL) {
        EVP_PKEY_free(key);
        return NULL;
    }
    handle->alg = alg;
    handle->key = key;
    return handle;
}

void aws_kem_free(void *pointer) {
    aws_kem *handle = pointer;
    if (handle != NULL) {
        EVP_PKEY_free(handle->key);
        free(handle);
    }
}

int aws_kem_public(const void *pointer, uint8_t *out, size_t *out_len) {
    const aws_kem *handle = pointer;
    if (handle == NULL || out == NULL || out_len == NULL) {
        return 0;
    }
    return EVP_PKEY_get_raw_public_key(handle->key, out, out_len) ? 1 : 0;
}

int aws_kem_encap(int alg, const uint8_t *pk, size_t pk_len, uint8_t *ct,
                  size_t *ct_len, uint8_t *ss, size_t *ss_len) {
    int nid = kem_nid(alg);
    if (nid == 0 || pk == NULL || ct == NULL || ct_len == NULL || ss == NULL ||
        ss_len == NULL) {
        return 0;
    }
    EVP_PKEY *key = EVP_PKEY_kem_new_raw_public_key(nid, pk, pk_len);
    if (key == NULL) {
        return 0;
    }
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(key, NULL);
    int ok = ctx != NULL &&
             EVP_PKEY_encapsulate(ctx, ct, ct_len, ss, ss_len) > 0;
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(key);
    return ok;
}

int aws_kem_decap(const void *pointer, const uint8_t *ct, size_t ct_len,
                  uint8_t *ss, size_t *ss_len) {
    const aws_kem *handle = pointer;
    if (handle == NULL || ct == NULL || ss == NULL || ss_len == NULL) {
        return 0;
    }
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(handle->key, NULL);
    int ok = ctx != NULL &&
             EVP_PKEY_decapsulate(ctx, ss, ss_len, ct, ct_len) > 0;
    EVP_PKEY_CTX_free(ctx);
    return ok;
}

void *aws_sig_new(int alg, const uint8_t *sk, size_t sk_len) {
    int nid = sig_nid(alg);
    if (nid == 0 || sk == NULL) {
        return NULL;
    }
    EVP_PKEY *key = EVP_PKEY_pqdsa_new_raw_private_key(nid, sk, sk_len);
    if (key == NULL) {
        return NULL;
    }
    aws_sig *handle = calloc(1, sizeof(*handle));
    if (handle == NULL) {
        EVP_PKEY_free(key);
        return NULL;
    }
    handle->alg = alg;
    handle->key = key;
    return handle;
}

void aws_sig_free(void *pointer) {
    aws_sig *handle = pointer;
    if (handle != NULL) {
        EVP_PKEY_free(handle->key);
        free(handle);
    }
}

int aws_sig_public(const void *pointer, uint8_t *out, size_t *out_len) {
    const aws_sig *handle = pointer;
    if (handle == NULL || out == NULL || out_len == NULL) {
        return 0;
    }
    return EVP_PKEY_get_raw_public_key(handle->key, out, out_len) ? 1 : 0;
}

int aws_sig_sign(const void *pointer, const uint8_t *msg, size_t msg_len,
                 const uint8_t *ctx, size_t ctx_len, uint8_t *sig,
                 size_t *sig_len) {
    const aws_sig *handle = pointer;
    if (handle == NULL || sig == NULL || sig_len == NULL) {
        return 0;
    }
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    if (md == NULL) {
        return 0;
    }
    EVP_PKEY_CTX *pctx = NULL;
    int ok = EVP_DigestSignInit(md, &pctx, NULL, NULL, handle->key) == 1 &&
             EVP_PKEY_CTX_set1_signature_context_string(pctx, ctx, ctx_len) ==
                 1 &&
             EVP_DigestSign(md, sig, sig_len, msg, msg_len) == 1;
    EVP_MD_CTX_free(md);
    return ok;
}

int aws_sig_verify(int alg, const uint8_t *pk, size_t pk_len,
                   const uint8_t *sig, size_t sig_len, const uint8_t *msg,
                   size_t msg_len, const uint8_t *ctx, size_t ctx_len) {
    int nid = sig_nid(alg);
    if (nid == 0 || pk == NULL) {
        return -1;
    }
    EVP_PKEY *key = EVP_PKEY_pqdsa_new_raw_public_key(nid, pk, pk_len);
    if (key == NULL) {
        return -1;
    }
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    if (md == NULL) {
        EVP_PKEY_free(key);
        return -1;
    }
    EVP_PKEY_CTX *pctx = NULL;
    int result = -1;
    if (EVP_DigestVerifyInit(md, &pctx, NULL, NULL, key) == 1 &&
        EVP_PKEY_CTX_set1_signature_context_string(pctx, ctx, ctx_len) == 1) {
        result = EVP_DigestVerify(md, sig, sig_len, msg, msg_len) == 1 ? 1 : 0;
    }
    EVP_MD_CTX_free(md);
    EVP_PKEY_free(key);
    return result;
}
