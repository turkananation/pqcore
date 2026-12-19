#include <stddef.h>
#include <valgrind/memcheck.h>

/* Marks memory as undefined so Memcheck reports any branch or address that
   depends on it. Outside Valgrind the client request is a no-op. */
void pqcore_ct_make_undefined(void *address, size_t length) {
    VALGRIND_MAKE_MEM_UNDEFINED(address, length);
}
