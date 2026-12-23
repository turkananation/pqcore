package com.pqcore

/**
 * Kotlin facade over the PQCore native library.
 *
 * The handle stays opaque to application code. Each native handle is
 * serialized by its own mutex, so independent handles can run in parallel, but
 * the facade remains single-owner: a call after [destroy] fails with an
 * invalid-handle error.
 *
 * A fresh handle is not usable for [sha256] until the module is initialized:
 * [integrityCheck], [selfTest], [instantiateDrbg] and [finalizeModule].
 */
object Pqcore {
    init {
        System.loadLibrary("pqcore_ffi")
    }

    external fun create(): Long
    external fun destroy(handle: Long)
    external fun sha256(handle: Long, input: ByteArray): ByteArray

    /**
     * Runs the software integrity test over [image] and compares it with
     * [expectedDigest] (32 bytes).
     */
    external fun integrityCheck(handle: Long, image: ByteArray, expectedDigest: ByteArray)

    /** Runs the cryptographic algorithm self-tests. */
    external fun selfTest(handle: Long)

    /**
     * Instantiates the module DRBG from [seedMaterial] (at least 48 bytes:
     * 32 entropy bytes followed by a 16-byte nonce).
     */
    external fun instantiateDrbg(handle: Long, seedMaterial: ByteArray)

    /**
     * Reseeds (or re-instantiates) the module DRBG from [seedMaterial]
     * (at least 32 bytes).
     */
    external fun reseed(handle: Long, seedMaterial: ByteArray)

    /** Completes initialization; services are only available afterwards. */
    external fun finalizeModule(handle: Long)
}
