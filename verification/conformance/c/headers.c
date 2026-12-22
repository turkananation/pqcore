// All four public C headers in one translation unit.
//
// build.rs compiles this file with the include directories of pqcore,
// pqverify, pqforge_hal and pqfoundry. It is never linked: the point is to
// catch a macro, typedef or enum collision between the repositories' headers.
#include "pqcore.h"
#include "pqfoundry.h"
#include "pqforge_hal.h"
#include "pqverify.h"

int conformance_headers_compile_together(void) { return 1; }
