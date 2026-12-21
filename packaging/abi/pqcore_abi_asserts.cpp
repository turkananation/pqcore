// C++17 ABI asserts for the PQCore C header.
//
// Compiled standalone against include/pqcore.h by every C++ compiler in the
// platform matrix. No library call is made.

#include "pqcore.h"

#include <cstddef>
#include <cstdint>

static_assert(sizeof(pqcore_error_t) == 8, "pqcore_error_t must be 8 bytes");
static_assert(alignof(pqcore_error_t) == 4, "pqcore_error_t alignment");
static_assert(offsetof(pqcore_error_t, code) == 0, "error code offset");
static_assert(offsetof(pqcore_error_t, detail) == 4, "error detail offset");

static_assert(sizeof(pqcore_service_output_t) == 8, "service output size");
static_assert(alignof(pqcore_service_output_t) == 4, "service output alignment");
static_assert(offsetof(pqcore_service_output_t, indicator) == 0, "indicator offset");
static_assert(offsetof(pqcore_service_output_t, reserved) == 1, "reserved offset");
static_assert(offsetof(pqcore_service_output_t, written) == 4, "written offset");

static_assert(sizeof(pqcore_module_t) == 8, "handle size");
static_assert(alignof(pqcore_module_t) == 8, "handle alignment");

static_assert(PQCORE_OK == 0, "success is zero");
static_assert(PQCORE_ABI_VERSION == 1, "ABI version is stable");
static_assert(PQCORE_STATE_UNINITIALIZED == 0, "state values are stable");
static_assert(PQCORE_STATE_ERROR == 3, "state values are stable");

int main() {
    return PQCORE_ABI_VERSION == 1 ? 0 : 1;
}
