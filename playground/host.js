// SparLang zero-dependency browser host for 0-import .wasm modules.
export async function loadSparWasm(url) {
  const res = await fetch(url);
  if (!res.ok) throw new Error(`HTTP ${res.status} loading ${url}`);
  let result;
  if (typeof WebAssembly.instantiateStreaming === "function") {
    try {
      result = await WebAssembly.instantiateStreaming(res.clone());
    } catch {
      result = await WebAssembly.instantiate(await res.arrayBuffer());
    }
  } else {
    result = await WebAssembly.instantiate(await res.arrayBuffer());
  }
  const { module, instance } = result;
  const exports = instance.exports;
  const size = Number(res.headers?.get("content-length")) || 0;
  const bytes = () => (exports.memory ? new Uint8Array(exports.memory.buffer) : null);
  const readUtf8 = (ptr, len) => {
    const view = bytes();
    return view ? new TextDecoder().decode(view.subarray(ptr, ptr + len)) : "";
  };
  return {
    module,
    instance,
    exports,
    size,
    imports: WebAssembly.Module.imports(module),
    memory: exports.memory || null,
    bytes,
    readUtf8,
  };
}
