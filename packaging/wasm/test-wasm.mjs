// Node harness for the wasm smoke cdylib.
//
//   node packaging/wasm/test-wasm.mjs <smoke.wasm> [<pqcore_ffi.wasm>]
//
// The host entropy import is backed by WebCrypto. WASI modules are run through
// Node's WASI preview 1 implementation; no device or emulator is involved.

import fs from "node:fs";
import { webcrypto } from "node:crypto";
import { WASI } from "node:wasi";

function hostImports(getMemory) {
    return {
        env: {
            pqcore_host_fill(pointer, length) {
                const memory = getMemory();
                const view = new Uint8Array(memory.buffer, pointer, length);
                webcrypto.getRandomValues(view);
                return 0;
            },
        },
    };
}

function checkRawFfi(file) {
    const module = new WebAssembly.Module(fs.readFileSync(file));
    const instance = new WebAssembly.Instance(module, {});
    const exports = instance.exports;
    if (exports.pqcore_abi_version() !== 1) {
        throw new Error("raw pqcore_ffi.wasm: ABI version is not 1");
    }
    const names = WebAssembly.Module.exports(module)
        .filter((entry) => entry.kind === "function")
        .map((entry) => entry.name)
        .filter((name) => name.startsWith("pqcore_"))
        .sort();
    if (names.length !== 32) {
        throw new Error(`raw pqcore_ffi.wasm: expected 32 pqcore exports, found ${names.length}`);
    }
    console.log(`wasm raw ffi: passed (${file}: ABI 1, 32 pqcore exports)`);
}

async function runSmoke(file) {
    const bytes = fs.readFileSync(file);
    const module = new WebAssembly.Module(bytes);
    let instance;
    const imports = hostImports(() => instance.exports.memory);
    const isWasi = file.includes("wasip1");
    if (isWasi) {
        const wasi = new WASI({
            version: "preview1",
            args: [],
            env: {},
            preopens: {},
        });
        instance = new WebAssembly.Instance(module, {
            wasi_snapshot_preview1: wasi.wasiImport,
            ...imports,
        });
        wasi.initialize(instance);
    } else {
        instance = new WebAssembly.Instance(module, imports);
    }
    const step = instance.exports.pqcore_wasm_smoke();
    if (step !== 0) {
        throw new Error(`${file}: smoke failed at step ${step}`);
    }
    console.log(`wasm smoke: passed (${file}: full C ABI roundtrip with WebCrypto host entropy)`);
}

const smoke = process.argv[2];
const raw = process.argv[3];
if (!smoke) {
    throw new Error("usage: node packaging/wasm/test-wasm.mjs <smoke.wasm> [<pqcore_ffi.wasm>]");
}
await runSmoke(smoke);
if (raw) {
    checkRawFfi(raw);
}
