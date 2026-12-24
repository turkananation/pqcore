#include "pqcore.h"

#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

_Static_assert(sizeof(pqcore_error_t) == 8, "pqcore_error_t must be 8 bytes");
_Static_assert(offsetof(pqcore_error_t, code) == 0, "error code must be first");
_Static_assert(offsetof(pqcore_error_t, detail) == 4, "error detail must be second");
_Static_assert(sizeof(pqcore_service_output_t) == 8, "service output must be 8 bytes");
_Static_assert(offsetof(pqcore_service_output_t, reserved) == 1, "service reserved offset");
_Static_assert(offsetof(pqcore_service_output_t, written) == 4, "service written offset");
_Static_assert(sizeof(pqcore_module_t) == 8, "handle must be 64 bits");
_Static_assert(sizeof(pqcore_buffer_t) == sizeof(uintptr_t) + 8, "buffer descriptor size");
_Static_assert(offsetof(pqcore_buffer_t, data) == 0, "buffer data offset");
_Static_assert(offsetof(pqcore_buffer_t, len) == sizeof(uintptr_t), "buffer len offset");
_Static_assert(offsetof(pqcore_buffer_t, reserved) == sizeof(uintptr_t) + 4, "buffer reserved");
_Static_assert(sizeof(pqcore_const_buffer_t) == sizeof(uintptr_t) + 8, "const buffer size");
_Static_assert(offsetof(pqcore_const_buffer_t, data) == 0, "const buffer data offset");
_Static_assert(PQCORE_OK == 0, "success status must be zero");
_Static_assert(PQCORE_STATE_UNINITIALIZED == 0, "state values are stable");
_Static_assert(PQCORE_STATE_ERROR == 3, "state values are stable");
_Static_assert(PQCORE_ABI_VERSION == 1, "ABI version is stable");
_Static_assert(PQCORE_MLKEM512_ENCAPSULATION_KEY_BYTES == 800, "ML-KEM-512 key size");
_Static_assert(PQCORE_MLKEM512_DECAPSULATION_KEY_BYTES == 1632, "ML-KEM-512 secret size");
_Static_assert(PQCORE_MLKEM512_CIPHERTEXT_BYTES == 768, "ML-KEM-512 ciphertext size");
_Static_assert(PQCORE_MLKEM_SHARED_SECRET_BYTES == 32, "ML-KEM shared secret size");
_Static_assert(PQCORE_MLDSA44_PUBLIC_KEY_BYTES == 1312, "ML-DSA-44 public key size");
_Static_assert(PQCORE_MLDSA44_SECRET_KEY_BYTES == 2560, "ML-DSA-44 secret key size");
_Static_assert(PQCORE_MLDSA44_SIGNATURE_BYTES == 2420, "ML-DSA-44 signature size");

static const uint8_t IMAGE[] = "pqcore-ffi-image";
static const uint8_t IMAGE_DIGEST[32] = {
    0xB8, 0x30, 0x70, 0xEE, 0x71, 0x5F, 0xFE, 0x92, 0x12, 0x6D, 0x63, 0x2A, 0x94, 0x90, 0x2A,
    0x87, 0xD7, 0x7D, 0x9C, 0xB4, 0xB6, 0xA1, 0x60, 0xF1, 0x7E, 0x18, 0x38, 0x66, 0x71, 0x7E,
    0xE7, 0x2E,
};
static const uint8_t ABC_DIGEST[32] = {
    0xBA, 0x78, 0x16, 0xBF, 0x8F, 0x01, 0xCF, 0xEA, 0x41, 0x41, 0x40, 0xDE, 0x5D, 0xAE, 0x22,
    0x23, 0xB0, 0x03, 0x61, 0xA3, 0x96, 0x17, 0x7A, 0x9C, 0xB4, 0x10, 0xFF, 0x61, 0xF2, 0x00,
    0x15, 0xAD,
};

int main(void) {
    assert(pqcore_abi_version() == PQCORE_ABI_VERSION);

    pqcore_module_t handle = 0;
    pqcore_error_t error = pqcore_module_create(&handle);
    assert(error.code == PQCORE_OK);
    assert(handle != 0);

    uint8_t state = 0xFF;
    error = pqcore_module_state(handle, &state);
    assert(error.code == PQCORE_OK);
    assert(state == PQCORE_STATE_UNINITIALIZED);

    error = pqcore_module_integrity_check(handle, IMAGE, (uint32_t)(sizeof IMAGE - 1), IMAGE_DIGEST);
    assert(error.code == PQCORE_OK);
    assert(pqcore_module_self_test(handle).code == PQCORE_OK);

    uint8_t seed[48];
    for (size_t index = 0; index < sizeof seed; index++) {
        seed[index] = (uint8_t)index;
    }
    error = pqcore_module_instantiate_drbg(handle, seed, (uint32_t)sizeof seed);
    assert(error.code == PQCORE_OK);
    assert(pqcore_module_finalize(handle).code == PQCORE_OK);

    uint8_t digest[32] = {0};
    pqcore_service_output_t service = {0};
    error = pqcore_module_sha256(handle, (const uint8_t *)"abc", 3, digest, &service);
    assert(error.code == PQCORE_OK);
    assert(service.indicator == 0);
    assert(service.written == 32);
    assert(memcmp(digest, ABC_DIGEST, sizeof digest) == 0);

    uint8_t random[32] = {0};
    pqcore_service_output_t random_service = {0};
    error = pqcore_module_random_bytes(handle, random, (uint32_t)sizeof random, &random_service);
    assert(error.code == PQCORE_OK);
    assert(random_service.written == 32);

    error = pqcore_module_declare_entropy_source(handle, PQCORE_ENTROPY_CLASS_OS_CSPRNG, 256);
    assert(error.code == PQCORE_OK);

    uint8_t kem_ek[PQCORE_MLKEM512_ENCAPSULATION_KEY_BYTES];
    uint8_t kem_dk[PQCORE_MLKEM512_DECAPSULATION_KEY_BYTES];
    pqcore_buffer_t ek_out = {kem_ek, PQCORE_MLKEM512_ENCAPSULATION_KEY_BYTES, 0};
    pqcore_buffer_t dk_out = {kem_dk, PQCORE_MLKEM512_DECAPSULATION_KEY_BYTES, 0};
    pqcore_service_output_t kem_service = {0, {0, 0, 0}, 0};
    error = pqcore_mlkem512_keygen(handle, ek_out, dk_out, &kem_service);
    assert(error.code == PQCORE_OK);
    assert(kem_service.written == 2432);

    uint8_t kem_ct[PQCORE_MLKEM512_CIPHERTEXT_BYTES];
    uint8_t kem_shared[PQCORE_MLKEM_SHARED_SECRET_BYTES];
    uint8_t kem_recovered[PQCORE_MLKEM_SHARED_SECRET_BYTES];
    pqcore_const_buffer_t ek_in = {kem_ek, PQCORE_MLKEM512_ENCAPSULATION_KEY_BYTES, 0};
    pqcore_buffer_t ct_out = {kem_ct, PQCORE_MLKEM512_CIPHERTEXT_BYTES, 0};
    pqcore_buffer_t shared_out = {kem_shared, PQCORE_MLKEM_SHARED_SECRET_BYTES, 0};
    error = pqcore_mlkem512_encaps(handle, ek_in, ct_out, shared_out, &kem_service);
    assert(error.code == PQCORE_OK);
    assert(kem_service.written == 800);

    pqcore_const_buffer_t dk_in = {kem_dk, PQCORE_MLKEM512_DECAPSULATION_KEY_BYTES, 0};
    pqcore_const_buffer_t ct_in = {kem_ct, PQCORE_MLKEM512_CIPHERTEXT_BYTES, 0};
    pqcore_buffer_t recovered_out = {kem_recovered, PQCORE_MLKEM_SHARED_SECRET_BYTES, 0};
    error = pqcore_mlkem512_decaps(handle, dk_in, ct_in, recovered_out, &kem_service);
    assert(error.code == PQCORE_OK);
    assert(kem_service.written == PQCORE_MLKEM_SHARED_SECRET_BYTES);
    assert(memcmp(kem_shared, kem_recovered, sizeof kem_shared) == 0);
    memset(kem_dk, 0, sizeof kem_dk);
    memset(kem_shared, 0, sizeof kem_shared);
    memset(kem_recovered, 0, sizeof kem_recovered);

    assert(pqcore_module_zeroize(handle).code == PQCORE_OK);
    assert(pqcore_module_destroy(handle).code == PQCORE_OK);
    assert(pqcore_module_destroy(handle).code == PQCORE_INVALID_ARGUMENT);
    assert(pqcore_module_create(NULL).code == PQCORE_INVALID_ARGUMENT);
    return 0;
}
