// Browser entropy glue for PQCore wasm integrations.
//
// WebCrypto is the only accepted source: browsers require a secure context
// (HTTPS or localhost). There is deliberately no Math.random fallback.

export function webcryptoEntropy(length) {
    if (!globalThis.crypto || typeof globalThis.crypto.getRandomValues !== "function") {
        throw new Error("WebCrypto getRandomValues is unavailable; refusing to use a weaker source");
    }
    const out = new Uint8Array(length);
    globalThis.crypto.getRandomValues(out);
    return out;
}

// Bridge for a wasm import such as `env.pqcore_host_fill(pointer, length)`.
export function webcryptoHostFill(memory, pointer, length) {
    const view = new Uint8Array(memory.buffer, pointer, length);
    view.set(webcryptoEntropy(length));
    return 0;
}
