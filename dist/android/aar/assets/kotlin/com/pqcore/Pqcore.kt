package com.pqcore

/**
 * Kotlin facade over the PQCore native library.
 *
 * The handle stays opaque to application code. Calls are serialized inside the
 * native library by one global mutex, but the facade remains single-owner: a
 * call after [destroy] fails with an invalid-handle error.
 */
object Pqcore {
    init {
        System.loadLibrary("pqcore_ffi")
    }

    external fun create(): Long
    external fun destroy(handle: Long)
    external fun sha256(handle: Long, input: ByteArray): ByteArray
}
