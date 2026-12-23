// Swift wrapper for the PQCore C ABI.
//
// Source artifact for the iOS/macOS integration layer. It is not compiled in
// this environment (no Swift toolchain); the C ABI it calls is tested on the
// host and in wasm.
//
// A fresh handle is not usable for `sha256` until the module is initialized:
// `integrityCheck`, `selfTest`, `instantiateDrbg` and `finalize`.

import Foundation
import PQCore
#if canImport(Security)
import Security
#endif

/// Typed mirror of `pqcore_error_t`; the numeric code is never dropped.
public struct PqcoreError: Error {
    public let code: Int32
    public let detail: UInt32
}

/// Owns exactly one module handle.
public final class PqcoreModule {
    private var handle: pqcore_module_t = 0

    public init() throws {
        var created: pqcore_module_t = 0
        let error = pqcore_module_create(&created)
        guard error.code == PQCORE_OK else {
            throw PqcoreError(code: error.code, detail: error.detail)
        }
        handle = created
    }

    deinit {
        if handle != 0 {
            _ = pqcore_module_destroy(handle)
        }
    }

    private func check(_ error: pqcore_error_t) throws {
        guard error.code == PQCORE_OK else {
            throw PqcoreError(code: error.code, detail: error.detail)
        }
    }

    /// Runs the software integrity test over `image`.
    public func integrityCheck(_ image: [UInt8], expectedDigest: [UInt8]) throws {
        guard expectedDigest.count == 32 else {
            throw PqcoreError(code: PQCORE_INVALID_ARGUMENT, detail: 0)
        }
        let error = image.withUnsafeBufferPointer { imageBuffer in
            expectedDigest.withUnsafeBufferPointer { digestBuffer in
                pqcore_module_integrity_check(handle, imageBuffer.baseAddress,
                                              UInt32(imageBuffer.count),
                                              digestBuffer.baseAddress)
            }
        }
        try check(error)
    }

    /// Runs the cryptographic algorithm self-tests.
    public func selfTest() throws {
        try check(pqcore_module_self_test(handle))
    }

    /// Instantiates the DRBG (at least 48 bytes: 32 entropy + 16 nonce).
    public func instantiateDrbg(seedMaterial: [UInt8]) throws {
        let error = seedMaterial.withUnsafeBufferPointer { buffer in
            pqcore_module_instantiate_drbg(handle, buffer.baseAddress,
                                           UInt32(buffer.count))
        }
        try check(error)
    }

    /// Reseeds (or re-instantiates) the DRBG (at least 32 bytes).
    public func reseed(seedMaterial: [UInt8]) throws {
        var service = pqcore_service_output_t()
        let error = seedMaterial.withUnsafeBufferPointer { buffer in
            pqcore_module_reseed(handle, buffer.baseAddress, UInt32(buffer.count),
                                 &service)
        }
        try check(error)
    }

    /// Completes initialization; services are only available afterwards.
    public func finalizeModule() throws {
        try check(pqcore_module_finalize(handle))
    }

    /// SHA-256 through the module; requires a fully initialized module.
    public func sha256(_ input: [UInt8]) throws -> [UInt8] {
        var digest = [UInt8](repeating: 0, count: 32)
        var service = pqcore_service_output_t()
        let error = input.withUnsafeBufferPointer { buffer in
            digest.withUnsafeMutableBufferPointer { output in
                pqcore_module_sha256(handle, buffer.baseAddress, UInt32(buffer.count),
                                     output.baseAddress, &service)
            }
        }
        try check(error)
        return digest
    }
}

/// Entropy callback bridging `SecRandomCopyBytes`.
///
/// The C callback must be a non-capturing function; the context pointer
/// carries no Swift object. Only available on platforms with the Security
/// framework; the module call itself takes caller-supplied seed material.
#if canImport(Security)
public func secRandomEntropy(_ out: UnsafeMutablePointer<UInt8>?, _ length: UInt32) -> Int32 {
    guard let out else { return PQCORE_INVALID_ARGUMENT }
    let status = SecRandomCopyBytes(kSecRandomDefault, Int(length), out)
    return status == errSecSuccess ? PQCORE_OK : PQCORE_ENTROPY_FAILURE
}
#endif
