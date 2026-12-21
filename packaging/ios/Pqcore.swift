// Swift wrapper for the PQCore C ABI.
//
// Source artifact for the iOS/macOS integration layer. It is not compiled in
// this environment (no Swift toolchain); the C ABI it calls is tested on the
// host and in wasm.

import Foundation
import PQCore
import Security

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
        guard error.code == PQCORE_OK else {
            throw PqcoreError(code: error.code, detail: error.detail)
        }
        return digest
    }
}

/// Entropy callback bridging `SecRandomCopyBytes`.
///
/// The C callback must be a non-capturing function; the context pointer
/// carries no Swift object.
public func secRandomEntropy(_ out: UnsafeMutablePointer<UInt8>?, _ length: UInt32) -> Int32 {
    guard let out else { return PQCORE_INVALID_ARGUMENT }
    let status = SecRandomCopyBytes(kSecRandomDefault, Int(length), out)
    return status == errSecSuccess ? PQCORE_OK : PQCORE_ENTROPY_FAILURE
}
