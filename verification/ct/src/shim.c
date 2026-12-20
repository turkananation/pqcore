#include <stddef.h>
#include <valgrind/callgrind.h>
#include <valgrind/memcheck.h>

/* Marks memory as undefined so Memcheck reports any branch or address that
   depends on it. Outside Valgrind the client request is a no-op. */
void pqcore_ct_make_undefined(void *address, size_t length) {
    VALGRIND_MAKE_MEM_UNDEFINED(address, length);
}

/* Toggles Callgrind collection around a deterministic measurement region.
   Run Callgrind with --collect-atstart=no so only the marked region counts. */
void pqcore_ct_counts_start(void) {
    CALLGRIND_TOGGLE_COLLECT;
}

void pqcore_ct_counts_stop(void) {
    CALLGRIND_TOGGLE_COLLECT;
}
