/* C11 ABI asserts for the PQCore C header.
 *
 * Compiled standalone against include/pqcore.h by every C compiler in the
 * platform matrix. No library call is made, so this is a header/layout check.
 */
#include "pqcore.h"

#include <stddef.h>
#include <stdint.h>

_Static_assert(sizeof(pqcore_error_t) == 8, "pqcore_error_t must be 8 bytes");
_Static_assert(_Alignof(pqcore_error_t) == 4, "pqcore_error_t alignment");
_Static_assert(offsetof(pqcore_error_t, code) == 0, "error code offset");
_Static_assert(offsetof(pqcore_error_t, detail) == 4, "error detail offset");

_Static_assert(sizeof(pqcore_service_output_t) == 8, "service output size");
_Static_assert(_Alignof(pqcore_service_output_t) == 4, "service output alignment");
_Static_assert(offsetof(pqcore_service_output_t, indicator) == 0, "indicator offset");
_Static_assert(offsetof(pqcore_service_output_t, reserved) == 1, "reserved offset");
_Static_assert(offsetof(pqcore_service_output_t, written) == 4, "written offset");

_Static_assert(sizeof(pqcore_module_t) == 8, "handle size");
_Static_assert(_Alignof(pqcore_module_t) == 8, "handle alignment");

_Static_assert(sizeof(pqcore_buffer_t) == sizeof(uintptr_t) + 8, "buffer size");
_Static_assert(_Alignof(pqcore_buffer_t) == _Alignof(uintptr_t), "buffer alignment");
_Static_assert(offsetof(pqcore_buffer_t, data) == 0, "buffer data offset");
_Static_assert(offsetof(pqcore_buffer_t, len) == sizeof(uintptr_t), "buffer len offset");
_Static_assert(offsetof(pqcore_buffer_t, reserved) == sizeof(uintptr_t) + 4, "buffer reserved offset");
_Static_assert(sizeof(pqcore_const_buffer_t) == sizeof(uintptr_t) + 8, "const buffer size");
_Static_assert(offsetof(pqcore_const_buffer_t, data) == 0, "const buffer data offset");
_Static_assert(offsetof(pqcore_const_buffer_t, len) == sizeof(uintptr_t), "const buffer len offset");
_Static_assert(offsetof(pqcore_const_buffer_t, reserved) == sizeof(uintptr_t) + 4, "const reserved");

_Static_assert(PQCORE_OK == 0, "success is zero");
_Static_assert(PQCORE_ABI_VERSION == 1, "ABI version is stable");
_Static_assert(PQCORE_STATE_UNINITIALIZED == 0, "state values are stable");
_Static_assert(PQCORE_STATE_ERROR == 3, "state values are stable");
_Static_assert(PQCORE_MLKEM512_ENCAPSULATION_KEY_BYTES == 800, "ML-KEM-512 key");
_Static_assert(PQCORE_MLDSA44_SIGNATURE_BYTES == 2420, "ML-DSA-44 signature");

int main(void) {
    return PQCORE_ABI_VERSION == 1 ? 0 : 1;
}
