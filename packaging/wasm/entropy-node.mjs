// Node entropy glue for PQCore wasm integrations.
//
// Prefer WebCrypto when the Node version exposes it; otherwise use
// crypto.randomFillSync. There is deliberately no Math.random fallback.
// WASI integrations should instead let the runtime provide `random_get`.

import { randomFillSync, webcrypto } from "node:crypto";

export function nodeEntropy(length) {
    const out = new Uint8Array(length);
    if (globalThis.crypto && typeof globalThis.crypto.getRandomValues === "function") {
        globalThis.crypto.getRandomValues(out);
    } else if (webcrypto && typeof webcrypto.getRandomValues === "function") {
        webcrypto.getRandomValues(out);
    } else {
        randomFillSync(out);
    }
    return out;
}

// Bridge for a wasm import such as `env.pqcore_host_fill(pointer, length)`.
export function nodeHostFill(memory, pointer, length) {
    const view = new Uint8Array(memory.buffer, pointer, length);
    view.set(nodeEntropy(length));
    return 0;
}
