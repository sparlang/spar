// playground/compiler.js — Zero-Dependency Universal Host for SparLang Self-Hosted Wasm Compiler (spar2_web.wasm)
// Works in both modern browsers (ES/global) and Node.js (CommonJS require).
// Security invariants:
//   - Verifies 0 WebAssembly imports on BOTH spar2_web.wasm and every compiled child .wasm before instantiation.
//   - Wraps every compiler call in try/finally with spar_heap_mark() / spar_heap_reset() (O(1) constant memory).
//   - Re-acquires memory.buffer views after every Wasm call (immune to memory.grow detachment).
//   - Browser UI uses strictly textContent / DOM nodes (0 innerHTML, strict CSP compliant).
(function (root, factory) {
  if (typeof module === "object" && module.exports) {
    module.exports = factory();
  } else {
    root.Spar2Playground = factory();
  }
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  const MAX_SRC_BYTES = 1048576;
  const MAX_OUT_BYTES = 4 * 1024 * 1024;
  const DEFAULT_OUT_CAP = 131072;

  const ERROR_DESCRIPTIONS = {
    9001: "Lexer error: unexpected character or malformed token",
    9002: "Parser error: unexpected token or missing delimiter",
    9003: "Unsupported construct in stage2_proto pure SSA subset",
    9004: "Undefined variable or function symbol",
    9005: "Program exceeds SSA compiler table limit (functions/records/fields/params)",
    9006: "Type mismatch in expression or return statement",
    9007: "Invalid call arity or non-pure operation",
    9008: "Token stream limit exceeded",
    9009: "Expression/block recursion depth limit exceeded (> 64)",
    9010: "Capability error (E0401): unsupported or malformed `allow` capability (supported: stdout, alloc)",
    9011: "Capability error (E0401): `print` requires `allow stdout`",
    9012: "Capability error (E0401): `bytes_new`/`ints_new` requires `allow alloc`",
    9013: "Purity error (E0402): `pure fn` cannot perform I/O, allocate, or call non-pure functions",
    9014: "Constant error: invalid, duplicate, type-mismatched, or reassigned `const` declaration",
    9015: "Choice/Match error (E0701): invalid `choice` ADT, variant construction, or non-exhaustive/malformed `match`",
    9016: "Contract error (E0605): invalid, impure, misplaced, or bypassed `given`/`ensure` contract",
    9101: "CIC proof emitter: unsupported construct for zero-axiom kernel discharge",
    9102: "CIC proof emitter: empty module or missing verifiable function",
    9103: "CIC proof emitter: contract/branch proof obligations exceed linear fragment",
    9104: "CIC proof emitter: internal encoding error",
    9105: "CIC proof emitter: emitted SSA effect unauthorized by declared `allow` manifest",
    9201: "PCE builder: invalid base binary magic, size, or buffer precondition",
    9202: "PCE builder: invalid header, section structure, or unsupported import/section",
    9203: "PCE builder: strict W^X, DataDirectory, or required-section invariant failed",
    9204: "PCE builder: section name, flags, or virtual-address layout overflow",
    9205: "PCE verifier: executable code/GOT segment or entry alignment violation",
    9206: "PCE verifier: linkedit/import/fixups allowlist or load-command violation",
    9207: "PCE verifier: non-zero header or alignment padding smuggling detected",
    9208: "PCE verifier: embedded proof or signature section bounds mismatch",
    9209: "PCE verifier: invalid Mach-O CodeDirectory or missing proof section",
    9210: "PCE verifier: SHA-256 page hash or trailing padding mismatch",
    9211: "PCE verifier: invalid LC_NOTE spar.proof descriptor",
    9212: "PCE verifier: non-zero LC_NOTE alignment slack smuggling detected",
    9300: "Empty source input",
    9301: "Invalid target_arch (expected 0=aarch64, 1=x86_64, 2=wasm32, 3=spirv, 4=riscv64, 5=wgsl, 6=macos-arm64, 7=windows-x86_64, 8=windows-arm64)",
    9302: "PCE/proof requires an executable target (aarch64, x86_64, riscv64, wasm32, macos-arm64, windows-x86_64, or windows-arm64)",
    9303: "Output buffer too small (host auto-retries up to 4 MiB)",
    9304: "Emitter produced empty output",
    9305: "Source exceeds 1 MiB limit",
    9401: "SPIR-V validator: malformed header or version",
    9403: "SPIR-V emitter: function uses loop/construct unsupported in acyclic GPU shader fragment",
    9404: "SPIR-V emitter: no pure scalar functions found to emit",
    9501: "Emitter error 9501 (WGSL invalid workgroup / Mach-O invalid buffer precondition)",
    9502: "Emitter error 9502 (WGSL no pure scalar fn / Mach-O invalid entry or GOT count)",
    9503: "Emitter error 9503 (WGSL unsupported loop construct / Mach-O empty __cstring)",
    9504: "Mach-O 64 emitter: __TEXT segment exceeds 1 GiB bound",
    9505: "Mach-O 64 emitter: ADRP page offset out of ±4 GiB range",
    9506: "Mach-O 64 emitter: load-command size invariant mismatch",
    9507: "Mach-O 64 emitter: SHA-256 page hash error",
    9508: "Mach-O 64 emitter: LC_CODE_SIGNATURE size invariant mismatch",
    9601: "PE32+ emitter: invalid buffer or workspace precondition",
    9602: "PE32+ emitter: invalid entry point or unreachable call target",
    9603: "PE32+ emitter: invalid Win32 IAT symbol index or mask",
    9604: "PE32+ emitter: .text/.rdata virtual size exceeds 1 GiB bound",
    9605: "PE32+ emitter: unresolved IAT or string RVA",
    9606: "PE32+ emitter: RIP-relative disp32 or ADRP ±4 GiB page-delta out of range",
    9607: "PE32+ emitter: PE header size invariant mismatch",
    9608: "PE32+ emitter: .rdata Hint/Name or string offset mismatch",
    9609: "PE32+ emitter: .rdata virtual size mismatch"
  };

  const PRESETS = [
    {
      id: "clamp_budget",
      name: "Clamp & Safe Path (CIC + GPU + Wasm)",
      description: "Pure scalar policy functions: compiles to 0-import Wasm, SPIR-V 1.3 GPU shader, Linux AArch64/x86_64 ELF64, and a 0-axiom Lean 4 CIC proof.",
      sampleFn: "clamp_budget",
      sampleArgs: ["15", "5", "10"],
      code:
`pure fn clamp_budget(x: int, lo: int, hi: int) int {
    if x < lo { return lo }
    if x > hi { return hi }
    return x
}

pure fn is_safe_path_char(ch: int) bool {
    return (ch >= 48 and ch <= 57) or (ch >= 65 and ch <= 90) or (ch >= 97 and ch <= 122) or ch == 45 or ch == 46 or ch == 95
}

run {
    _ = clamp_budget(15, 5, 10)
}
`
    },
    {
      id: "fib_iter",
      name: "Iterative Fibonacci & GCD (Wasm + Native)",
      description: "Loop-heavy pure compute compiled to tiny 0-import WebAssembly & native W^X ELF64.",
      sampleFn: "fib",
      sampleArgs: ["20"],
      code:
`pure fn fib(n: int) int {
    if n <= 1 { return n }
    a = 0
    b = 1
    for i in 2..(n + 1) {
        t = a + b
        a = b
        b = t
    }
    return b
}

pure fn gcd(a: int, b: int) int {
    x = a
    y = b
    if x < 0 { x = 0 - x }
    if y < 0 { y = 0 - y }
    while y != 0 {
        r = x % y
        x = y
        y = r
    }
    return x
}

run {
    _ = fib(20)
}
`
    },
    {
      id: "ct_select",
      name: "Constant-Time Crypto Primitives (CIC + Wasm)",
      description: "Branchless bit-masking constant-time select & saturating add for cryptographic kernels.",
      sampleFn: "ct_select",
      sampleArgs: ["1", "42", "99"],
      code:
`pure fn ct_select(cond: int, a: int, b: int) int {
    mask = 0 - (cond & 1)
    return (a & mask) | (b & (mask ^ -1))
}

pure fn sat_add_u16(a: int, b: int) int {
    s = a + b
    if s < 0 { return 0 }
    if s > 65535 { return 65535 }
    return s
}

run {
    _ = ct_select(1, 42, 99)
}
`
    },
    {
      id: "gpu_shader",
      name: "SPIR-V 1.3 GPU Compute Shader (UB-Guarded)",
      description: "Compiles directly to a validated SPIR-V 1.3 GLCompute shader with branchless div/rem/shift UB guards.",
      sampleFn: "gpu_mix",
      sampleArgs: ["100", "7", "3"],
      code:
`pure fn gpu_mix(a: int, b: int, s: int) int {
    if b == 0 { return a }
    q = a / b
    r = a % b
    return (q << s) ^ r
}

run {
    _ = gpu_mix(100, 7, 3)
}
`
    },
    {
      id: "risk_gate",
      name: "Formal Policy Gate (Zero-Axiom Proof)",
      description: "Deterministic security decision gate with 0-axiom Lean 4 CIC proof certificate and Proof-Carrying Executable support.",
      sampleFn: "allow_tx",
      sampleArgs: ["250", "500", "1"],
      code:
`pure fn allow_tx(amount: int, limit: int, verified: int) int {
    if amount <= 0 { return 0 }
    if limit <= 0 { return 0 }
    if verified == 0 { return 0 }
    if amount > limit { return 0 }
    return 1
}

run {
    _ = allow_tx(250, 500, 1)
}
`
    },
    {
      id: "loop_proof",
      name: "Counted-Loop Proofs: Fib & Fact (Nat.rec + PairNat CIC)",
      description: "Wave 20A: Iterative counted for-loops automatically lower to zero-axiom Lean 4.35 Nat.rec + PairNat structural-induction proofs!",
      sampleFn: "fib_nat",
      sampleArgs: ["7"],
      code:
`pure fn sum_to(n: int) int {
    acc = 0
    for i in 0..n {
        acc = acc + i
    }
    return acc
}

pure fn fact_nat(n: int) int {
    acc = 1
    for i in 1..n {
        acc = acc * i
    }
    return acc
}

pure fn fib_nat(n: int) int {
    a = 0
    b = 1
    for i in 0..n {
        nxt = a + b
        a = b
        b = nxt
    }
    return a
}

run {
    _ = fib_nat(7)
}
`
    }
  ];

  const SPIRV_OPNAMES = {
    11: "OpExtInstImport",
    14: "OpMemoryModel",
    15: "OpEntryPoint",
    16: "OpExecutionMode",
    17: "OpCapability",
    19: "OpTypeVoid",
    20: "OpTypeBool",
    21: "OpTypeInt",
    22: "OpTypeFloat",
    23: "OpTypeVector",
    29: "OpTypeRuntimeArray",
    30: "OpTypeStruct",
    32: "OpTypePointer",
    33: "OpTypeFunction",
    43: "OpConstant",
    54: "OpFunction",
    55: "OpFunctionParameter",
    56: "OpFunctionEnd",
    59: "OpVariable",
    61: "OpLoad",
    62: "OpStore",
    65: "OpAccessChain",
    71: "OpDecorate",
    72: "OpMemberDecorate",
    81: "OpCompositeExtract",
    128: "OpIAdd",
    130: "OpISub",
    132: "OpIMul",
    135: "OpSDiv",
    138: "OpSRem",
    164: "OpLogicalEqual",
    165: "OpLogicalNotEqual",
    166: "OpLogicalOr",
    167: "OpLogicalAnd",
    168: "OpLogicalNot",
    169: "OpSelect",
    170: "OpIEqual",
    171: "OpINotEqual",
    172: "OpUGreaterThan",
    173: "OpSGreaterThan",
    174: "OpUGreaterThanEqual",
    175: "OpSGreaterThanEqual",
    176: "OpULessThan",
    177: "OpSLessThan",
    178: "OpULessThanEqual",
    179: "OpSLessThanEqual",
    194: "OpShiftRightLogical",
    195: "OpShiftRightArithmetic",
    196: "OpShiftLeftLogical",
    197: "OpBitwiseOr",
    198: "OpBitwiseXor",
    199: "OpBitwiseAnd",
    200: "OpNot",
    245: "OpPhi",
    246: "OpLoopMerge",
    247: "OpSelectionMerge",
    248: "OpLabel",
    249: "OpBranch",
    250: "OpBranchConditional",
    253: "OpReturn",
    254: "OpReturnValue"
  };

  function encodeUtf8(str) {
    if (typeof TextEncoder !== "undefined") {
      return new TextEncoder().encode(str);
    }
    return Uint8Array.from(Buffer.from(str, "utf8"));
  }

  function decodeUtf8(bytes) {
    if (typeof TextDecoder !== "undefined") {
      return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
    }
    return Buffer.from(bytes).toString("utf8");
  }

  function formatHexDump(bytes, maxBytes) {
    const limit = Math.min(bytes.length, maxBytes || 512);
    const lines = [];
    for (let off = 0; off < limit; off += 16) {
      const hex = [];
      let ascii = "";
      for (let i = 0; i < 16; i++) {
        if (off + i < limit) {
          const b = bytes[off + i];
          hex.push(b.toString(16).padStart(2, "0"));
          ascii += b >= 32 && b <= 126 ? String.fromCharCode(b) : ".";
        } else {
          hex.push("  ");
          ascii += " ";
        }
      }
      lines.push(off.toString(16).padStart(6, "0") + "  " + hex.slice(0, 8).join(" ") + "  " + hex.slice(8).join(" ") + "  |" + ascii + "|");
    }
    if (bytes.length > limit) {
      lines.push("... (" + (bytes.length - limit) + " more bytes)");
    }
    return lines.join("\n");
  }

  function elfSegTypeName(t) {
    if (t === 1) return "PT_LOAD";
    if (t === 2) return "PT_DYNAMIC";
    if (t === 3) return "PT_INTERP";
    if (t === 4) return "PT_NOTE";
    if (t === 6) return "PT_PHDR";
    if (t === 0x6474e551) return "PT_GNU_STACK";
    if (t === 0x6474e552) return "PT_GNU_RELRO";
    return "PT_0x" + t.toString(16);
  }

  function inspectElf64(bytes) {
    if (bytes.length < 64 || bytes[0] !== 0x7F || bytes[1] !== 0x45 || bytes[2] !== 0x4C || bytes[3] !== 0x46) {
      return null;
    }
    // Require ELFCLASS64 (2) and ELFDATA2LSB (1)
    if (bytes[4] !== 2 || bytes[5] !== 1) {
      return null;
    }
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const eMachine = dv.getUint16(18, true);
    const eEntry = dv.getBigUint64(24, true);
    const ePhoff = Number(dv.getBigUint64(32, true));
    const eShoff = Number(dv.getBigUint64(40, true));
    const ePhentsize = dv.getUint16(54, true);
    const ePhnum = dv.getUint16(56, true);
    const eShentsize = dv.getUint16(58, true);
    const eShnum = dv.getUint16(60, true);
    const eShstrndx = dv.getUint16(62, true);
    const archName = eMachine === 183 ? "EM_AARCH64 (183)" : eMachine === 62 ? "EM_X86_64 (62)" : eMachine === 243 ? "EM_RISCV (243)" : "Machine " + eMachine;
    const segments = [];
    let rweCount = 0;
    const safePhnum = Math.min(ePhnum, 64);
    if (ePhentsize >= 56 && ePhoff >= 0 && ePhoff <= bytes.length) {
      for (let i = 0; i < safePhnum; i++) {
        const off = ePhoff + i * ePhentsize;
        if (off < 0 || off + 56 > bytes.length) break;
        const pType = dv.getUint32(off, true);
        const pFlags = dv.getUint32(off + 4, true);
        const pVaddr = dv.getBigUint64(off + 16, true);
        const pFilesz = dv.getBigUint64(off + 32, true);
        const pMemsz = dv.getBigUint64(off + 40, true);
        if ((pFlags & 3) === 3) rweCount++;
        const perm = ((pFlags & 4) ? "R" : "-") + ((pFlags & 2) ? "W" : "-") + ((pFlags & 1) ? "X" : "-");
        segments.push({ type: pType, typeName: elfSegTypeName(pType), perm: perm, vaddr: "0x" + pVaddr.toString(16), filesz: Number(pFilesz), memsz: Number(pMemsz) });
      }
    }
    // Fail-closed W^X: must inspect every declared program header (1..64) with valid entry size
    const wxStrict = ePhnum > 0 && ePhnum <= 64 && ePhentsize >= 56 && segments.length === ePhnum && rweCount === 0;
    // Parse ELF64 section header table for non-alloc `.spar.proof` PCE section
    let hasPce = false;
    let pceSize = 0;
    const safeShnum = Math.min(eShnum, 64);
    if (eShoff > 0 && eShentsize >= 64 && safeShnum > 0 && eShnum <= 64 && eShstrndx < safeShnum) {
      const shstrHdr = eShoff + eShstrndx * eShentsize;
      if (shstrHdr >= 0 && shstrHdr + 64 <= bytes.length) {
        const strOff = Number(dv.getBigUint64(shstrHdr + 24, true));
        const strSz = Number(dv.getBigUint64(shstrHdr + 32, true));
        if (strOff >= 0 && strSz >= 0 && strOff + strSz <= bytes.length) {
          for (let i = 0; i < safeShnum; i++) {
            const soff = eShoff + i * eShentsize;
            if (soff < 0 || soff + 64 > bytes.length) break;
            const shName = dv.getUint32(soff, true);
            const shFlags = dv.getBigUint64(soff + 8, true);
            const shOffset = Number(dv.getBigUint64(soff + 24, true));
            const shSize = Number(dv.getBigUint64(soff + 32, true));
            if (shName < strSz) {
              let end = strOff + shName;
              const maxEnd = Math.min(strOff + strSz, end + 64);
              while (end < maxEnd && bytes[end] !== 0) end++;
              const secName = decodeUtf8(bytes.subarray(strOff + shName, end));
              if (secName === ".spar.proof" && shFlags === 0n && shSize > 0 && shOffset >= 0 && shOffset + shSize <= bytes.length) {
                hasPce = true;
                pceSize = shSize;
                break;
              }
            }
          }
        }
      }
    }
    return {
      format: "ELF64 Static Executable",
      arch: archName,
      entry: "0x" + eEntry.toString(16),
      phnum: ePhnum,
      wxStrict: wxStrict,
      hasPce: hasPce,
      pceSize: pceSize,
      segments: segments
    };
  }

  function inspectSpirv(bytes) {
    if (bytes.length < 20 || (bytes.length % 4) !== 0) return null;
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    if (dv.getUint32(0, true) !== 0x07230203) return null;
    const ver = dv.getUint32(4, true);
    const verMajor = (ver >> 16) & 0xFF;
    const verMinor = (ver >> 8) & 0xFF;
    const bound = dv.getUint32(12, true);
    const words = bytes.length / 4;
    const insns = [];
    let pos = 5;
    let truncated = false;
    while (pos < words) {
      const hdr = dv.getUint32(pos * 4, true);
      const wc = hdr >>> 16;
      const op = hdr & 0xFFFF;
      if (wc <= 0 || pos + wc > words) {
        truncated = true;
        break;
      }
      const operands = [];
      for (let k = 1; k < wc; k++) {
        operands.push(dv.getUint32((pos + k) * 4, true));
      }
      const name = SPIRV_OPNAMES[op] || ("Op#" + op);
      insns.push({ op: op, name: name, wc: wc, operands: operands });
      pos += wc;
    }
    return {
      format: "SPIR-V " + verMajor + "." + verMinor + " GLCompute Shader",
      version: verMajor + "." + verMinor,
      bound: bound,
      words: words,
      instructionCount: insns.length,
      truncated: truncated,
      insns: insns
    };
  }

  function inspectCicProof(text) {
    const lines = text.split(/\r?\n/).filter(function (l) { return l.trim().length > 0; });
    let axioms = 0;
    let defs = 0;
    let theorems = 0;
    let inductives = 0;
    let parseErrors = 0;
    let header = "Lean 4 NDJSON CIC";
    for (let i = 0; i < lines.length; i++) {
      let obj;
      try {
        obj = JSON.parse(lines[i]);
      } catch (_) {
        parseErrors++;
        continue;
      }
      if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
        parseErrors++;
        continue;
      }
      if (Object.prototype.hasOwnProperty.call(obj, "axiom")) axioms++;
      if (Object.prototype.hasOwnProperty.call(obj, "def")) defs++;
      if (Object.prototype.hasOwnProperty.call(obj, "thm")) theorems++;
      if (Object.prototype.hasOwnProperty.call(obj, "inductive")) inductives++;
      if (Object.prototype.hasOwnProperty.call(obj, "meta") && obj.meta && typeof obj.meta === "object") {
        const exp = obj.meta.exporter;
        const lean = obj.meta.lean;
        const fmt = obj.meta.format;
        if (exp && typeof exp === "object" && fmt && typeof fmt === "object") {
          const leanVer = (lean && typeof lean === "object" && typeof lean.version === "string") ? lean.version : "4";
          header = String(exp.name || "spar2") + " v" + String(exp.version || "?") + " (Lean " + leanVer + ", fmt " + String(fmt.version || "?") + ")";
        }
      }
    }
    return {
      header: header,
      lines: lines.length,
      axioms: axioms,
      definitions: defs,
      theorems: theorems,
      inductives: inductives,
      parseErrors: parseErrors,
      zeroAxiom: parseErrors === 0 && axioms === 0 && (theorems > 0 || defs > 0)
    };
  }

  class Spar2WebCompiler {
    constructor(instance, wasmByteLength) {
      this.exports = instance.exports;
      this.wasmByteLength = wasmByteLength;
      this.abiVersion = Number(this.exports.spar2_abi_version());
    }

    static async fromBytes(wasmBytes) {
      const mod = await WebAssembly.compile(wasmBytes);
      const imps = WebAssembly.Module.imports(mod);
      if (imps.length !== 0) {
        throw new Error("Security gate rejected compiler Wasm: expected 0 imports, got " + imps.length);
      }
      const inst = await WebAssembly.instantiate(mod, {});
      return new Spar2WebCompiler(inst, wasmBytes.byteLength);
    }

    static async fromUrl(url) {
      const resp = await fetch(url);
      if (!resp.ok) {
        throw new Error("Failed to load " + url + " (HTTP " + resp.status + ")");
      }
      const buf = await resp.arrayBuffer();
      return Spar2WebCompiler.fromBytes(new Uint8Array(buf));
    }

    getHeapPages() {
      return this.exports.memory.buffer.byteLength >>> 16;
    }

    _invoke(fnName, srcBytes, arch, opt, outCap) {
      if (srcBytes.length > MAX_SRC_BYTES) {
        return { ok: false, rc: 9305, error: ERROR_DESCRIPTIONS[9305], errPos: 0, fnCnt: 0, insCnt: 0, blkCnt: 0, neededLen: 0, bytes: new Uint8Array(0), ms: 0, heapPages: this.getHeapPages() };
      }
      const e = this.exports;
      const t0 = typeof performance !== "undefined" ? performance.now() : Date.now();
      const mark = e.spar_heap_mark();
      try {
        const srcPtr = e.spar_alloc(srcBytes.length || 1) >>> 0;
        const outPtr = e.spar_alloc(outCap) >>> 0;
        const stPtr = e.spar_alloc(48) >>> 0;
        if (srcBytes.length > 0) {
          new Uint8Array(e.memory.buffer).set(srcBytes, srcPtr);
        }
        const srcH = e.spar_bytes_wrap(srcPtr, srcBytes.length);
        const outH = e.spar_bytes_wrap(outPtr, outCap);
        const stH = e.spar_bytes_wrap(stPtr, 48);
        const ret = Number(e[fnName](srcH, BigInt(arch), BigInt(opt ? 1 : 0), outH, stH));
        const dv = new DataView(e.memory.buffer, stPtr, 48);
        const rc = Number(dv.getBigInt64(0, true));
        const errPos = Number(dv.getBigInt64(8, true));
        const fnCnt = Number(dv.getBigInt64(16, true));
        const insCnt = Number(dv.getBigInt64(24, true));
        const blkCnt = Number(dv.getBigInt64(32, true));
        const neededLen = Number(dv.getBigInt64(40, true));
        const validLen = ret > 0 && ret <= outCap && (outPtr + ret) <= e.memory.buffer.byteLength;
        const ok = validLen && rc === 0;
        let outBytes = new Uint8Array(0);
        if (ok) {
          outBytes = new Uint8Array(e.memory.buffer).slice(outPtr, outPtr + ret);
        }
        const t1 = typeof performance !== "undefined" ? performance.now() : Date.now();
        const errCode = ok ? 0 : (rc || (ret < 0 ? -ret : 9309));
        return {
          ok: ok,
          rc: errCode,
          error: ok ? "" : (ERROR_DESCRIPTIONS[errCode] || ("Compiler returned error code " + errCode)),
          errPos: errPos,
          fnCnt: fnCnt,
          insCnt: insCnt,
          blkCnt: blkCnt,
          neededLen: neededLen,
          bytes: outBytes,
          ms: Math.max(0, t1 - t0),
          heapPages: this.getHeapPages()
        };
      } finally {
        e.spar_heap_reset(mark);
      }
    }

    call(fnName, sourceText, arch, opt) {
      const srcBytes = typeof sourceText === "string" ? encodeUtf8(sourceText) : sourceText;
      let res = this._invoke(fnName, srcBytes, arch, opt, DEFAULT_OUT_CAP);
      if (!res.ok && res.rc === 9303 && res.neededLen > DEFAULT_OUT_CAP && res.neededLen <= MAX_OUT_BYTES) {
        res = this._invoke(fnName, srcBytes, arch, opt, res.neededLen + 64);
      }
      return res;
    }

    compile(sourceText, arch, opt) {
      return this.call("spar2_compile", sourceText, arch, opt);
    }

    emitProof(sourceText, arch, opt) {
      return this.call("spar2_emit_proof", sourceText, arch, opt);
    }

    compilePce(sourceText, arch, opt) {
      return this.call("spar2_compile_pce", sourceText, arch, opt);
    }

    static async instantiateChildWasm(wasmBytes) {
      const mod = await WebAssembly.compile(wasmBytes);
      const imps = WebAssembly.Module.imports(mod);
      if (imps.length !== 0) {
        throw new Error("Compiled child .wasm has " + imps.length + " imports (expected 0)");
      }
      const inst = await WebAssembly.instantiate(mod, {});
      const fns = [];
      const keys = Object.keys(inst.exports);
      for (let i = 0; i < keys.length; i++) {
        const k = keys[i];
        if (typeof inst.exports[k] === "function" && k !== "_start") {
          fns.push({ name: k, arity: inst.exports[k].length });
        }
      }
      return { module: mod, imports: imps.length, exports: inst.exports, functions: fns };
    }
  }

  // Strip WGSL // and /* ... */ (including nested) comments in strictly O(N) time (no ReDoS)
  function stripWgslComments(src) {
    let out = "";
    let i = 0;
    const n = src.length;
    let blockDepth = 0;
    while (i < n) {
      const c = src.charCodeAt(i);
      const next = (i + 1 < n) ? src.charCodeAt(i + 1) : 0;
      if (blockDepth > 0) {
        if (c === 47 && next === 42) { blockDepth++; i += 2; continue; }
        if (c === 42 && next === 47) { blockDepth--; i += 2; out += " "; continue; }
        if (c === 10) out += "\n";
        i++;
        continue;
      }
      if (c === 47 && next === 47) {
        i += 2;
        while (i < n && src.charCodeAt(i) !== 10) i++;
        continue;
      }
      if (c === 47 && next === 42) {
        blockDepth = 1;
        i += 2;
        continue;
      }
      out += src[i];
      i++;
    }
    return blockDepth === 0 ? out : null;
  }

  // Inspect Apple Silicon Mach-O 64 binary (fail-closed: validates 16 KB W^X, all dylib load cmds, segment bounds & LC_CODE_SIGNATURE)
  function inspectMachO64(bytes) {
    if (!(bytes instanceof Uint8Array) || bytes.length < 32) return null;
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const magic = dv.getUint32(0, true);
    if (magic !== 0xFEEDFACF) return null;
    const cputype = dv.getUint32(4, true);
    const filetype = dv.getUint32(12, true);
    const ncmds = dv.getUint32(16, true);
    const sizeofcmds = dv.getUint32(20, true);
    const flags = dv.getUint32(24, true);
    if (cputype === 0 || filetype === 0 || 32 + sizeofcmds > bytes.length || ncmds > 256) return null;
    const fileLenBi = BigInt(bytes.length);
    const segments = [];
    const dylibs = [];
    let wxStrict = true;
    let entryOff = -1n;
    let codeSig = null;
    let pceNote = null;
    let off = 32;
    const endCmds = 32 + sizeofcmds;
    function readAscii(start, lim) {
      let s = "";
      for (let k = start; k < lim && bytes[k] !== 0; k++) {
        const ch = bytes[k];
        if (ch >= 0x20 && ch <= 0x7E) s += String.fromCharCode(ch);
      }
      return s;
    }
    for (let i = 0; i < ncmds; i++) {
      if (off + 8 > endCmds) return null;
      const cmd = dv.getUint32(off, true);
      const cmdsize = dv.getUint32(off + 4, true);
      if (cmdsize < 8 || (cmdsize & 7) !== 0 || off + cmdsize > endCmds) return null;
      if (cmd === 0x01) return null;
      if (cmd === 0x19) {
        if (cmdsize < 72) return null;
        const nsects = dv.getUint32(off + 64, true);
        if (72 + nsects * 80 > cmdsize) return null;
        const sname = readAscii(off + 8, off + 24);
        const vmaddr = dv.getBigUint64(off + 24, true);
        const vmsize = dv.getBigUint64(off + 32, true);
        const fileoff = dv.getBigUint64(off + 40, true);
        const filesize = dv.getBigUint64(off + 48, true);
        if (fileoff > fileLenBi || filesize > fileLenBi - fileoff) return null;
        const maxprot = dv.getUint32(off + 56, true);
        const initprot = dv.getUint32(off + 60, true);
        if (((initprot & 2) && (initprot & 4)) || ((maxprot & 2) && (maxprot & 4))) wxStrict = false;
        const perm = ((initprot & 1) ? "R" : "-") + ((initprot & 2) ? "W" : "-") + ((initprot & 4) ? "X" : "-");
        segments.push({ name: sname, perm: perm, vmaddr: "0x" + vmaddr.toString(16), vmsize: vmsize.toString(), fileoff: fileoff.toString(), filesize: filesize.toString() });
      } else if (cmd === 0x0C || cmd === 0x20 || cmd === 0x80000018 || cmd === 0x8000001F || cmd === 0x80000023) {
        if (cmdsize < 24) return null;
        const strOff = dv.getUint32(off + 8, true);
        if (strOff < 24 || strOff >= cmdsize) return null;
        dylibs.push(readAscii(off + strOff, off + cmdsize));
      } else if (cmd === 0x80000028) {
        if (cmdsize < 24) return null;
        entryOff = dv.getBigUint64(off + 8, true);
        if (entryOff >= fileLenBi) return null;
      } else if (cmd === 0x31) {
        if (cmdsize !== 40) return null;
        const noff = dv.getBigUint64(off + 24, true);
        const nsz = dv.getBigUint64(off + 32, true);
        if (nsz === 0n || noff > fileLenBi || nsz > fileLenBi - noff) return null;
        // Exact 16-byte data_owner match: "spar.proof" + 6 NUL bytes (no control-byte stripping!)
        const wantOwner = [115, 112, 97, 114, 46, 112, 114, 111, 111, 102, 0, 0, 0, 0, 0, 0];
        let isSparProof = true;
        for (let k = 0; k < 16; k++) {
          if (bytes[off + 8 + k] !== wantOwner[k]) { isSparProof = false; break; }
        }
        if (isSparProof) {
          if (pceNote !== null) return null;
          pceNote = { owner: "spar.proof", offset: Number(noff), size: Number(nsz) };
        }
      } else if (cmd === 0x1D) {
        if (cmdsize < 16 || codeSig !== null) return null;
        const dataoff = dv.getUint32(off + 8, true);
        const datasize = dv.getUint32(off + 12, true);
        if (datasize < 60 || dataoff > bytes.length || datasize > bytes.length - dataoff) return null;
        const sbMagic = dv.getUint32(dataoff, false);
        const sbLen = dv.getUint32(dataoff + 4, false);
        const sbCnt = dv.getUint32(dataoff + 8, false);
        const slotType = dv.getUint32(dataoff + 12, false);
        const slotOff = dv.getUint32(dataoff + 16, false);
        if (sbMagic !== 0xFADE0CC0 || sbLen < 20 || sbLen > datasize || sbCnt < 1 || slotType !== 0 || slotOff < 20) return null;
        const cdOff = dataoff + slotOff;
        if (cdOff + 40 > dataoff + sbLen) return null;
        const cdMagic = dv.getUint32(cdOff, false);
        const cdLen = dv.getUint32(cdOff + 4, false);
        const cdFlags = dv.getUint32(cdOff + 12, false);
        const hashOff = dv.getUint32(cdOff + 16, false);
        const codeSlots = dv.getUint32(cdOff + 28, false);
        const hashSize = bytes[cdOff + 36];
        const hashTypeByte = bytes[cdOff + 37];
        if (cdMagic !== 0xFADE0C02 || cdLen < 40 || cdOff + cdLen > dataoff + sbLen) return null;
        if (codeSlots === 0 || hashSize === 0 || hashOff < 40 || hashOff + codeSlots * hashSize > cdLen) return null;
        if (hashTypeByte === 2 && hashSize !== 32) return null;
        codeSig = {
          valid: true,
          adHoc: (cdFlags & 0x2) !== 0,
          hashType: hashTypeByte === 2 ? "SHA-256" : ("type-" + hashTypeByte),
          codeSlots: codeSlots,
          offset: dataoff,
          size: datasize
        };
      }
      off += cmdsize;
    }
    if (off !== endCmds || segments.length === 0) return null;
    return {
      format: "Mach-O 64",
      arch: cputype === 0x0100000C ? "ARM64 (Apple Silicon)" : ("0x" + cputype.toString(16)),
      filetype: filetype === 2 ? "MH_EXECUTE" : String(filetype),
      pie: (flags & 0x00200000) !== 0,
      wxStrict: wxStrict,
      entryOff: entryOff >= 0n ? ("0x" + entryOff.toString(16)) : "none",
      segments: segments,
      dylibs: dylibs,
      codeSig: codeSig,
      pceNote: pceNote
    };
  }

  // Inspect Windows PE32+ binary (fail-closed: validates strict W^X, ASLR/DEP/RELOCS_STRIPPED, section bounds & IDT/ILT/IAT)
  function inspectPE64(bytes) {
    if (!(bytes instanceof Uint8Array) || bytes.length < 512) return null;
    if (bytes[0] !== 0x4D || bytes[1] !== 0x5A) return null;
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const lfanew = dv.getUint32(0x3C, true);
    if (lfanew < 0x40 || lfanew + 24 + 240 > bytes.length) return null;
    if (bytes[lfanew] !== 0x50 || bytes[lfanew + 1] !== 0x45 || bytes[lfanew + 2] !== 0 || bytes[lfanew + 3] !== 0) return null;
    const mach = dv.getUint16(lfanew + 4, true);
    const nsects = dv.getUint16(lfanew + 6, true);
    const optSz = dv.getUint16(lfanew + 20, true);
    const coffChars = dv.getUint16(lfanew + 22, true);
    const optOff = lfanew + 24;
    if (optSz < 240 || optOff + optSz + nsects * 40 > bytes.length || nsects === 0 || nsects > 32) return null;
    if (dv.getUint16(optOff, true) !== 0x020B) return null;
    const entryRva = dv.getUint32(optOff + 16, true);
    const imgBase = dv.getBigUint64(optOff + 24, true);
    const subsys = dv.getUint16(optOff + 68, true);
    const dllChars = dv.getUint16(optOff + 70, true);
    const numDirs = dv.getUint32(optOff + 108, true);
    const availDirs = Math.min(numDirs, 16);
    if (112 + availDirs * 8 > optSz) return null;
    const idtRva = availDirs >= 2 ? dv.getUint32(optOff + 112 + 8, true) : 0;
    const idtSize = availDirs >= 2 ? dv.getUint32(optOff + 112 + 12, true) : 0;
    const iatRva = availDirs >= 13 ? dv.getUint32(optOff + 112 + 12 * 8, true) : 0;
    const sections = [];
    let wxStrict = true;
    for (let i = 0; i < nsects; i++) {
      const so = optOff + optSz + i * 40;
      let name = "";
      for (let k = 0; k < 8 && bytes[so + k] !== 0; k++) {
        const ch = bytes[so + k];
        if (ch >= 0x20 && ch <= 0x7E) name += String.fromCharCode(ch);
      }
      const vsz = dv.getUint32(so + 8, true);
      const rva = dv.getUint32(so + 12, true);
      const rawsz = dv.getUint32(so + 16, true);
      const foff = dv.getUint32(so + 20, true);
      const chars = dv.getUint32(so + 36, true);
      if (foff > bytes.length || rawsz > bytes.length - foff) return null;
      if ((chars & 0x80000000) && (chars & 0x20000000)) wxStrict = false;
      const perm = ((chars & 0x40000000) ? "R" : "-") + ((chars & 0x80000000) ? "W" : "-") + ((chars & 0x20000000) ? "X" : "-");
      sections.push({ name: name, perm: perm, rva: rva, vsz: vsz, foff: foff, rawsz: rawsz });
    }
    function rvaToSlice(rva, minSize) {
      const need = minSize || 1;
      for (let i = 0; i < sections.length; i++) {
        const s = sections[i];
        const mapSz = Math.min(s.vsz, s.rawsz);
        if (rva >= s.rva && (rva - s.rva) + need <= mapSz) {
          return { off: s.foff + (rva - s.rva), end: s.foff + mapSz };
        }
      }
      return null;
    }
    function readCstrIn(loc) {
      if (!loc || loc.off < 0 || loc.off >= loc.end || loc.end > bytes.length) return "";
      let out = "";
      const lim = Math.min(loc.end, loc.off + 128);
      for (let k = loc.off; k < lim && bytes[k] !== 0; k++) {
        const ch = bytes[k];
        if (ch >= 0x20 && ch <= 0x7E) out += String.fromCharCode(ch);
      }
      return out;
    }
    const imports = [];
    if (idtRva > 0) {
      const idtLoc = rvaToSlice(idtRva, 20);
      if (!idtLoc) return null;
      const idtEnd = idtSize > 0 ? Math.min(idtLoc.end, idtLoc.off + idtSize) : idtLoc.end;
      for (let d = 0, io = idtLoc.off; io + 20 <= idtEnd && d < 16; d++, io += 20) {
        const ilt = dv.getUint32(io, true);
        const nameRva = dv.getUint32(io + 12, true);
        const ft = dv.getUint32(io + 16, true);
        if (ilt === 0 && nameRva === 0 && ft === 0) break;
        const dllLoc = rvaToSlice(nameRva, 1);
        if (!dllLoc) return null;
        const dll = readCstrIn(dllLoc);
        const syms = [];
        const thunkRva = ilt || ft;
        const thunkLoc = thunkRva > 0 ? rvaToSlice(thunkRva, 8) : null;
        if (!thunkLoc) return null;
        for (let s = 0, to = thunkLoc.off; to + 8 <= thunkLoc.end && s < 64; s++, to += 8) {
          const entry = dv.getBigUint64(to, true);
          if (entry === 0n) break;
          if ((entry & 0x8000000000000000n) !== 0n) {
            syms.push("#" + Number(entry & 0xFFFFn));
          } else if (entry <= 0x7FFFFFFFn) {
            const hnLoc = rvaToSlice(Number(entry), 3);
            if (!hnLoc) return null;
            syms.push(readCstrIn({ off: hnLoc.off + 2, end: hnLoc.end }));
          } else {
            return null;
          }
        }
        imports.push({ dll: dll, symbols: syms });
      }
    }
    return {
      format: mach === 0xAA64 ? "PE32+ (Windows ARM64)" : (mach === 0x8664 ? "PE32+ (Windows x86_64)" : "PE32+"),
      arch: mach === 0x8664 ? "AMD64 (x86_64)" : (mach === 0xAA64 ? "ARM64 (0xAA64)" : ("0x" + mach.toString(16))),
      entryRva: "0x" + entryRva.toString(16),
      imageBase: "0x" + imgBase.toString(16),
      subsystem: subsys === 3 ? "CUI (Console)" : String(subsys),
      dllCharacteristics: "0x" + dllChars.toString(16),
      aslrDep: (dllChars & 0x0160) === 0x0160 && (coffChars & 0x0001) === 0,
      wxStrict: wxStrict,
      iatRva: "0x" + iatRva.toString(16),
      sections: sections,
      imports: imports
    };
  }

  // Inspect WebGPU WGSL 1.0 compute shader bindings, workgroup size, and safety guards (strictly O(N), fail-closed)
  function inspectWgsl(wgslText) {
    if (typeof wgslText !== "string" || !wgslText.trim()) return null;
    const clean = stripWgslComments(wgslText);
    if (clean === null) return null;
    const lines = clean.split(/\r?\n/);
    const inputs = [];
    const seenBindings = Object.create(null);
    let params = null;
    let output = null;
    let workgroupSize = [64, 1, 1];
    let entryPoint = "main";
    let hasBoundsGuard = false;
    let hasUbGuards = false;
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (line.indexOf("arrayLength(") >= 0) hasBoundsGuard = true;
      if (line.indexOf("spar_sdiv_i32") >= 0 || line.indexOf("spar_srem_i32") >= 0) hasUbGuards = true;

      if (/^[ \t]*@group\(/.test(line) || line.indexOf("@binding(") >= 0) {
        const gm = /^[ \t]*@group\((\d+)\)[ \t]+@binding\((\d+)\)[ \t]+var<storage,[ \t]*(read_write|read)>[ \t]+([A-Za-z_][A-Za-z0-9_]*)[ \t]*:[ \t]*([A-Za-z0-9_<>]+)[ \t]*;/.exec(line);
        if (!gm) return null;
        const grp = Number(gm[1]);
        const bnd = Number(gm[2]);
        if (grp !== 0 || !Number.isSafeInteger(bnd) || bnd < 0 || bnd > 0xFFFFFFFF) return null;
        const bKey = String(bnd);
        if (seenBindings[bKey]) return null;
        seenBindings[bKey] = true;
        const access = gm[3];
        const name = gm[4];
        const rawType = gm[5];
        if (rawType === "Params") {
          if (access !== "read" || params !== null) return null;
          params = { binding: bnd, access: access, name: name, type: "Params" };
          continue;
        }
        const am = /^array<([A-Za-z0-9_]+)>$/.exec(rawType);
        if (!am) return null;
        const entry = { binding: bnd, access: access, name: name, elemType: am[1] };
        if (access === "read_write") {
          if (output !== null) return null;
          output = entry;
        } else {
          inputs.push(entry);
        }
        continue;
      }
      const wm = /^[ \t]*@compute[ \t]+@workgroup_size\((\d+)(?:,[ \t]*(\d+))?(?:,[ \t]*(\d+))?\)/.exec(line);
      if (wm) {
        const wx = Number(wm[1]);
        const wy = wm[2] ? Number(wm[2]) : 1;
        const wz = wm[3] ? Number(wm[3]) : 1;
        if (!Number.isSafeInteger(wx) || wx < 1 || wx > 1024 || wy < 1 || wz < 1) return null;
        workgroupSize = [wx, wy, wz];
        continue;
      }
      const fm = /^[ \t]*fn[ \t]+([A-Za-z_][A-Za-z0-9_]*)[ \t]*\([ \t]*@builtin\(global_invocation_id\)/.exec(line);
      if (fm) {
        entryPoint = fm[1];
      }
    }
    if (!output) return null;
    return {
      entryPoint: entryPoint,
      workgroupSize: workgroupSize,
      params: params,
      inputs: inputs,
      output: output,
      hasBoundsGuard: hasBoundsGuard,
      hasUbGuards: hasUbGuards
    };
  }

  // Execute a compiled WGSL 1.0 compute shader directly on WebGPU (`navigator.gpu` or injected gpuProvider for testing)
  async function runWgslOnWebGpu(wgslText, inputVectors, gpuProvider) {
    const info = inspectWgsl(wgslText);
    if (!info) {
      throw new Error("WGSL shader failed binding/layout inspection (expected @group(0) storage bindings and a single read_write output)");
    }
    if (info.output.elemType !== "i32") {
      throw new Error("WebGPU playground runner supports array<i32> output shaders (got array<" + info.output.elemType + ">)");
    }
    for (let k = 0; k < info.inputs.length; k++) {
      if (info.inputs[k].elemType !== "i32") {
        throw new Error("WebGPU playground runner supports array<i32> inputs (binding " + info.inputs[k].binding + " is array<" + info.inputs[k].elemType + ">)");
      }
    }
    if (!Array.isArray(inputVectors) || inputVectors.length !== info.inputs.length) {
      throw new Error("Expected " + info.inputs.length + " input lane vector(s), got " + (Array.isArray(inputVectors) ? inputVectors.length : 0));
    }
    const validatedInputs = [];
    let laneCount = 4;
    for (let k = 0; k < inputVectors.length; k++) {
      const vec = inputVectors[k];
      if (!Array.isArray(vec) && !(vec instanceof Int32Array)) {
        throw new Error("Input vector #" + k + " must be an Array or Int32Array");
      }
      const len = vec.length;
      if (!Number.isInteger(len) || len < 1 || len > 4096) {
        throw new Error("Lane count must be an integer between 1 and 4096 (got " + len + ")");
      }
      if (k === 0) {
        laneCount = len;
      } else if (len !== laneCount) {
        throw new Error("All input vectors must have identical lane count (" + laneCount + ")");
      }
      const arr = new Int32Array(laneCount);
      for (let j = 0; j < laneCount; j++) {
        const val = vec[j];
        if (typeof val !== "number" || !Number.isInteger(val) || val < -2147483648 || val > 2147483647) {
          throw new Error("Input vector #" + k + "[" + j + "] must be an i32 integer (got " + String(val) + ")");
        }
        arr[j] = val;
      }
      validatedInputs.push(arr);
    }

    const gpu = gpuProvider !== undefined ? gpuProvider : (typeof navigator !== "undefined" ? navigator.gpu : null);
    if (!gpu || typeof gpu.requestAdapter !== "function") {
      throw new Error("WebGPU (navigator.gpu) is not available in this browser — try Chrome/Edge 113+ or Safari 18+ with WebGPU enabled, or inspect/download the WGSL shader.");
    }

    const adapter = await gpu.requestAdapter();
    if (!adapter) {
      throw new Error("No WebGPU adapter found on this device.");
    }
    const device = await adapter.requestDevice();
    if (!device) {
      throw new Error("WebGPU adapter failed to create a GPUDevice.");
    }
    const byteLen = laneCount * 4;
    const buffersToDestroy = [];
    const STORAGE = (typeof GPUBufferUsage !== "undefined" && GPUBufferUsage.STORAGE) ? GPUBufferUsage.STORAGE : 0x0080;
    const COPY_DST = (typeof GPUBufferUsage !== "undefined" && GPUBufferUsage.COPY_DST) ? GPUBufferUsage.COPY_DST : 0x0008;
    const COPY_SRC = (typeof GPUBufferUsage !== "undefined" && GPUBufferUsage.COPY_SRC) ? GPUBufferUsage.COPY_SRC : 0x0004;
    const MAP_READ = (typeof GPUBufferUsage !== "undefined" && GPUBufferUsage.MAP_READ) ? GPUBufferUsage.MAP_READ : 0x0001;
    const MODE_READ = (typeof GPUMapMode !== "undefined" && GPUMapMode.READ) ? GPUMapMode.READ : 0x0001;
    const hasScopes = typeof device.pushErrorScope === "function" && typeof device.popErrorScope === "function";

    try {
      if (hasScopes) {
        device.pushErrorScope("out-of-memory");
        device.pushErrorScope("validation");
      }

      const module = device.createShaderModule({ code: wgslText });
      if (typeof module.getCompilationInfo === "function") {
        const compInfo = await module.getCompilationInfo();
        const errs = (compInfo && Array.isArray(compInfo.messages))
          ? compInfo.messages.filter(function (m) { return m && m.type === "error"; })
          : [];
        if (errs.length > 0) {
          throw new Error("WGSL validation error: " + errs.map(function (e) { return "line " + (e.lineNum || 0) + ": " + e.message; }).join("; "));
        }
      }

      const t0 = typeof performance !== "undefined" ? performance.now() : Date.now();
      const pipeline = typeof device.createComputePipelineAsync === "function"
        ? await device.createComputePipelineAsync({
            layout: "auto",
            compute: { module: module, entryPoint: info.entryPoint }
          })
        : device.createComputePipeline({
            layout: "auto",
            compute: { module: module, entryPoint: info.entryPoint }
          });

      const entries = [];
      if (info.params) {
        // Bind @binding(k) var<storage, read> params: Params { n: u32 } (4 bytes aligned to 4B)
        const pBuf = device.createBuffer({ size: 4, usage: STORAGE | COPY_DST });
        buffersToDestroy.push(pBuf);
        device.queue.writeBuffer(pBuf, 0, new Uint32Array([laneCount >>> 0]));
        entries.push({ binding: info.params.binding, resource: { buffer: pBuf } });
      }
      for (let k = 0; k < info.inputs.length; k++) {
        const inBuf = device.createBuffer({ size: byteLen, usage: STORAGE | COPY_DST });
        buffersToDestroy.push(inBuf);
        device.queue.writeBuffer(inBuf, 0, validatedInputs[k]);
        entries.push({ binding: info.inputs[k].binding, resource: { buffer: inBuf } });
      }

      const outBuf = device.createBuffer({ size: byteLen, usage: STORAGE | COPY_SRC });
      buffersToDestroy.push(outBuf);
      entries.push({ binding: info.output.binding, resource: { buffer: outBuf } });

      const readBuf = device.createBuffer({ size: byteLen, usage: MAP_READ | COPY_DST });
      buffersToDestroy.push(readBuf);

      const bindGroup = device.createBindGroup({
        layout: pipeline.getBindGroupLayout(0),
        entries: entries
      });

      const enc = device.createCommandEncoder();
      const pass = enc.beginComputePass();
      pass.setPipeline(pipeline);
      pass.setBindGroup(0, bindGroup);
      const wgX = info.workgroupSize[0];
      pass.dispatchWorkgroups(Math.ceil(laneCount / wgX), 1, 1);
      pass.end();
      enc.copyBufferToBuffer(outBuf, 0, readBuf, 0, byteLen);
      device.queue.submit([enc.finish()]);

      if (hasScopes) {
        const valErr = await device.popErrorScope();
        const oomErr = await device.popErrorScope();
        if (valErr) throw new Error("WebGPU validation error: " + (valErr.message || String(valErr)));
        if (oomErr) throw new Error("WebGPU out-of-memory error: " + (oomErr.message || String(oomErr)));
      }

      await readBuf.mapAsync(MODE_READ);
      let result;
      try {
        const mapped = readBuf.getMappedRange();
        result = Array.from(new Int32Array(mapped.slice(0)));
      } finally {
        readBuf.unmap();
      }
      const t1 = typeof performance !== "undefined" ? performance.now() : Date.now();
      return {
        lanes: laneCount,
        workgroups: Math.ceil(laneCount / wgX),
        values: result,
        ms: Math.max(0, t1 - t0),
        info: info
      };
    } finally {
      for (let i = 0; i < buffersToDestroy.length; i++) {
        try { buffersToDestroy[i].destroy(); } catch (_e) {}
      }
      if (device && typeof device.destroy === "function") {
        try { device.destroy(); } catch (_e) {}
      }
    }
  }

  // Parse SparLang `pure fn name(p1: ty, ...) ret_ty` signatures in strictly O(N) time (no ReDoS, null-proto map)
  function parseFnSignatures(src) {
    const sigs = Object.create(null);
    const re = /^[ \t]*(?:pure[ \t]+)?fn[ \t]+([A-Za-z_][A-Za-z0-9_]*)[ \t]*\(([^)\r\n]*)\)(?:[ \t]+([A-Za-z0-9_]+))?/gm;
    let m;
    while ((m = re.exec(src)) !== null) {
      const name = m[1];
      const raw = m[2].trim();
      const retType = m[3] ? m[3].trim() : "void";
      const params = raw ? raw.split(",").map(function (p) {
        const parts = p.split(":");
        return { name: parts[0].trim(), type: parts[1] ? parts[1].trim() : "int" };
      }) : [];
      sigs[name] = { params: params, retType: retType };
    }
    return sigs;
  }

  // Browser UI bootstrapper (only runs when DOM element #spar-editor is present)
  function initBrowserUI() {
    if (typeof document === "undefined") return;
    const editor = document.getElementById("spar-editor");
    if (!editor) return;

    const presetSel = document.getElementById("preset-select");
    const targetSel = document.getElementById("target-select");
    const optCheck = document.getElementById("opt-toggle");
    const compileBtn = document.getElementById("compile-btn");
    const downloadBtn = document.getElementById("download-btn");
    const statusBanner = document.getElementById("status-banner");
    const badgeWasm = document.getElementById("badge-wasm");
    const badgeMem = document.getElementById("badge-mem");
    const mTime = document.getElementById("m-time");
    const mSize = document.getElementById("m-size");
    const mIr = document.getElementById("m-ir");
    const mPages = document.getElementById("m-pages");
    const runPanel = document.getElementById("run-panel");
    const proofPanel = document.getElementById("proof-panel");
    const inspectPanel = document.getElementById("inspect-panel");
    const hexPanel = document.getElementById("hex-panel");
    const presetDesc = document.getElementById("preset-desc");
    const tabBtns = document.querySelectorAll(".tab-btn");
    const tabViews = document.querySelectorAll(".tab-view");

    let compiler = null;
    let lastArtifact = null; // { bytes, filename, mime }
    let currentPreset = PRESETS[0];

    function clearEl(el) {
      while (el.firstChild) el.removeChild(el.firstChild);
    }

    function setBanner(kind, msg) {
      statusBanner.className = "status-bar " + kind;
      statusBanner.textContent = msg;
    }

    function selectTab(tabId) {
      for (let i = 0; i < tabBtns.length; i++) {
        tabBtns[i].classList.toggle("active", tabBtns[i].getAttribute("data-tab") === tabId);
      }
      for (let i = 0; i < tabViews.length; i++) {
        tabViews[i].classList.toggle("active", tabViews[i].id === tabId);
      }
    }

    for (let i = 0; i < tabBtns.length; i++) {
      tabBtns[i].addEventListener("click", function () {
        selectTab(this.getAttribute("data-tab"));
      });
    }

    // Populate presets
    for (let i = 0; i < PRESETS.length; i++) {
      const p = PRESETS[i];
      const opt = document.createElement("option");
      opt.value = p.id;
      opt.textContent = p.name;
      presetSel.appendChild(opt);
    }

    function loadPreset(id) {
      for (let i = 0; i < PRESETS.length; i++) {
        if (PRESETS[i].id === id) {
          currentPreset = PRESETS[i];
          editor.value = currentPreset.code;
          presetDesc.textContent = currentPreset.description;
          break;
        }
      }
    }

    presetSel.addEventListener("change", function () {
      loadPreset(presetSel.value);
      if (compiler) runCompile();
    });

    editor.addEventListener("keydown", function (ev) {
      if ((ev.ctrlKey || ev.metaKey) && ev.key === "Enter") {
        ev.preventDefault();
        if (compiler) runCompile();
      } else if (ev.key === "Tab") {
        ev.preventDefault();
        const s = editor.selectionStart;
        const end = editor.selectionEnd;
        editor.value = editor.value.substring(0, s) + "    " + editor.value.substring(end);
        editor.selectionStart = editor.selectionEnd = s + 4;
      }
    });

    const I64_MIN = -9223372036854775808n;
    const I64_MAX = 9223372036854775807n;

    function renderChildRunner(child, srcText, autoExec) {
      clearEl(runPanel);
      const sigs = parseFnSignatures(srcText);
      const hdr = document.createElement("div");
      hdr.className = "mini-meta";
      hdr.textContent = "Child module verified: 0 WebAssembly imports · " + child.functions.length + " exported pure function(s)" + (autoExec ? "" : " (click Run to execute edited code)");
      runPanel.appendChild(hdr);

      if (child.functions.length === 0) {
        const empty = document.createElement("div");
        empty.className = "muted";
        empty.textContent = "No exported pure functions found.";
        runPanel.appendChild(empty);
        return;
      }

      for (let i = 0; i < child.functions.length; i++) {
        const fn = child.functions[i];
        const sig = sigs[fn.name] || { params: [], retType: "int" };
        const params = sig.params;
        const card = document.createElement("div");
        card.className = "fn-card";

        const titleRow = document.createElement("div");
        titleRow.className = "fn-title";
        const nameEl = document.createElement("code");
        nameEl.textContent = fn.name + "(" + params.map(function (p) { return p.name + ": " + p.type; }).join(", ") + ")" + (sig.retType && sig.retType !== "void" ? " -> " + sig.retType : "");
        titleRow.appendChild(nameEl);
        card.appendChild(titleRow);

        const row = document.createElement("div");
        row.className = "fn-controls";
        const inputs = [];
        for (let j = 0; j < fn.arity; j++) {
          const pty = params[j] ? params[j].type : "int";
          const inp = document.createElement("input");
          inp.type = "text";
          inp.className = "arg-input";
          inp.placeholder = params[j] ? (params[j].name + ":" + pty) : ("arg" + j);
          if (currentPreset && currentPreset.sampleFn === fn.name && currentPreset.sampleArgs[j] !== undefined) {
            inp.value = currentPreset.sampleArgs[j];
          } else if (pty === "float" || pty === "f64") {
            inp.value = "1.5";
          } else if (pty === "bool") {
            inp.value = "true";
          } else {
            inp.value = String((j + 1) * 5);
          }
          inputs.push({ el: inp, type: pty });
          row.appendChild(inp);
        }

        const btn = document.createElement("button");
        btn.type = "button";
        btn.textContent = "Run";
        const out = document.createElement("span");
        out.className = "fn-result";

        function execFn() {
          try {
            const args = inputs.map(function (item) {
              const v = item.el.value.trim();
              if (item.type === "float" || item.type === "f64") {
                const f = Number(v);
                if (!v || !Number.isFinite(f)) throw new Error("finite float expected");
                return f;
              }
              if (item.type === "bool") {
                if (v === "true" || v === "1") return 1n;
                if (v === "false" || v === "0") return 0n;
                throw new Error("bool (true/false/0/1) expected");
              }
              if (!/^-?\d+$/.test(v)) throw new Error("integer expected");
              const bi = BigInt(v);
              if (bi < I64_MIN || bi > I64_MAX) throw new Error("int64 out of range");
              return bi;
            });
            const t0 = performance.now();
            const val = child.exports[fn.name].apply(null, args);
            const dt = performance.now() - t0;
            const formatted = sig.retType === "bool" ? (Number(val) !== 0 ? "true" : "false") : String(val);
            out.className = "fn-result ok";
            out.textContent = "= " + formatted + "  (" + (dt * 1000).toFixed(1) + " us)";
          } catch (err) {
            out.className = "fn-result err";
            out.textContent = "trap/err: " + err.message;
          }
        }

        btn.addEventListener("click", execFn);
        row.appendChild(btn);
        row.appendChild(out);
        card.appendChild(row);
        runPanel.appendChild(card);
        if (autoExec) execFn();
      }
    }

    async function runCompile() {
      if (!compiler) return;
      const src = editor.value;
      const mode = targetSel.value;
      const opt = optCheck.checked ? 1 : 0;
      const isUnmodifiedPreset = !!(currentPreset && src === currentPreset.code);

      let res;
      let filename = "output.bin";
      let mime = "application/octet-stream";

      try {
        if (mode === "wasm32") {
          res = compiler.compile(src, 2, opt);
          filename = "program.wasm";
          mime = "application/wasm";
        } else if (mode === "wgsl") {
          res = compiler.compile(src, 5, opt);
          filename = "shader.wgsl";
          mime = "text/plain";
        } else if (mode === "spirv") {
          res = compiler.compile(src, 3, opt);
          filename = "shader.spv";
        } else if (mode === "aarch64") {
          res = compiler.compile(src, 0, opt);
          filename = "program_aarch64.elf";
        } else if (mode === "x86_64") {
          res = compiler.compile(src, 1, opt);
          filename = "program_x86_64.elf";
        } else if (mode === "riscv64") {
          res = compiler.compile(src, 4, opt);
          filename = "program_riscv64.elf";
        } else if (mode === "macos_arm64") {
          res = compiler.compile(src, 6, opt);
          filename = "program_macos_arm64";
        } else if (mode === "windows_x86_64") {
          res = compiler.compile(src, 7, opt);
          filename = "program_windows_x86_64.exe";
        } else if (mode === "windows_arm64") {
          res = compiler.compile(src, 8, opt);
          filename = "program_windows_arm64.exe";
        } else if (mode === "pce_aarch64") {
          res = compiler.compilePce(src, 0, opt);
          filename = "program_aarch64.pce.elf";
        } else if (mode === "pce_riscv64") {
          res = compiler.compilePce(src, 4, opt);
          filename = "program_riscv64.pce.elf";
        } else if (mode === "pce_wasm32") {
          res = compiler.compilePce(src, 2, opt);
          filename = "program.pce.wasm";
          mime = "application/wasm";
        } else if (mode === "pce_macos_arm64") {
          res = compiler.compilePce(src, 6, opt);
          filename = "program_macos_arm64.pce";
        } else if (mode === "pce_windows_x86_64") {
          res = compiler.compilePce(src, 7, opt);
          filename = "program_windows_x86_64.pce.exe";
        } else if (mode === "pce_windows_arm64") {
          res = compiler.compilePce(src, 8, opt);
          filename = "program_windows_arm64.pce.exe";
        } else {
          res = compiler.emitProof(src, 2, opt);
          filename = "proof.export";
          mime = "text/plain";
        }
      } catch (err) {
        lastArtifact = null;
        downloadBtn.disabled = true;
        setBanner("err", "Compiler Wasm trap: " + err.message);
        clearEl(runPanel);
        proofPanel.textContent = "(compiler trapped)";
        inspectPanel.textContent = "(compiler trapped)";
        hexPanel.textContent = "(no artifact)";
        mPages.textContent = compiler.getHeapPages() + " pages (O(1) reset)";
        return;
      }

      mTime.textContent = res.ms.toFixed(2) + " ms";
      mSize.textContent = res.bytes.length.toLocaleString() + " B";
      mIr.textContent = res.fnCnt + " fn · " + res.insCnt + " SSA · " + res.blkCnt + " blk";
      mPages.textContent = res.heapPages + " pages (O(1) reset)";
      badgeMem.textContent = "Heap: " + res.heapPages + " pages (reset=O(1))";

      if (!res.ok) {
        lastArtifact = null;
        downloadBtn.disabled = true;
        setBanner("err", "Error [" + res.rc + "] at byte " + res.errPos + ": " + res.error);
        clearEl(runPanel);
        const p = document.createElement("pre");
        p.className = "code-out";
        p.textContent = "Compilation failed with code " + res.rc + " at byte offset " + res.errPos + ".\n" + res.error;
        runPanel.appendChild(p);
        proofPanel.textContent = "(compile failed — no proof emitted)";
        inspectPanel.textContent = "(compile failed — no artifact)";
        hexPanel.textContent = "(no artifact)";
        return;
      }

      lastArtifact = { bytes: res.bytes, filename: filename, mime: mime };
      downloadBtn.disabled = false;
      setBanner("ok", "Compiled " + filename + " (" + res.bytes.length.toLocaleString() + " B) in " + res.ms.toFixed(2) + " ms — 100% client-side, 0 network calls.");
      hexPanel.textContent = formatHexDump(res.bytes, 1024);

      // Red-Team M4: emit CIC proof for the ACTUAL selected target arch (defaulting to Wasm32 only for GPU shaders)
      const proofArchMap = {
        aarch64: 0, pce_aarch64: 0,
        x86_64: 1,
        wasm32: 2, pce_wasm32: 2,
        riscv64: 4, pce_riscv64: 4,
        macos_arm64: 6, pce_macos_arm64: 6,
        windows_x86_64: 7, pce_windows_x86_64: 7,
        windows_arm64: 8, pce_windows_arm64: 8
      };
      const proofArch = Object.prototype.hasOwnProperty.call(proofArchMap, mode) ? proofArchMap[mode] : 2;
      let prf;
      try {
        prf = mode === "proof" ? res : compiler.emitProof(src, proofArch, opt);
      } catch (err) {
        prf = { ok: false, rc: 9104, error: "CIC proof emitter trapped: " + err.message };
      }
      if (prf.ok) {
        const prfText = decodeUtf8(prf.bytes);
        const prfInfo = inspectCicProof(prfText);
        proofPanel.textContent =
          "CIC Certificate: " + prfInfo.header + " | Axioms: " + prfInfo.axioms +
          " (" + (prfInfo.zeroAxiom ? "ZERO-AXIOM PASS" : "CHECK") + ") | Theorems: " + prfInfo.theorems +
          " | Defs: " + prfInfo.definitions + " | Inductives: " + prfInfo.inductives +
          " | " + prf.bytes.length + " B\n" +
          "------------------------------------------------------------------------\n" +
          prfText;
      } else {
        proofPanel.textContent = "CIC proof not emitted for this program (code " + prf.rc + ": " + prf.error + ").\nTip: Acyclic pure functions (clamp_budget, ct_select, allow_tx) produce zero-axiom Lean 4 CIC proofs.";
      }

      // Inspect target artifact
      if (mode === "wasm32" || mode === "pce_wasm32") {
        try {
          const child = await Spar2WebCompiler.instantiateChildWasm(res.bytes);
          renderChildRunner(child, src, isUnmodifiedPreset);
          const pceSecs = mode === "pce_wasm32" ? WebAssembly.Module.customSections(child.module, "spar.proof") : [];
          const pceLine = mode === "pce_wasm32"
            ? ("PCE Proof: " + (pceSecs.length === 1 ? ("EMBEDDED custom section \"spar.proof\" (" + pceSecs[0].byteLength + " B, zero-axiom CIC)") : "MISSING") + "\n")
            : "";
          inspectPanel.textContent =
            "WebAssembly 1.0 MVP Binary (" + res.bytes.length + " B)\n" +
            pceLine +
            "Imports : 0 (100% sandboxed pure compute)\n" +
            "Exports : " + child.functions.map(function (f) { return f.name + "/" + f.arity; }).join(", ") + "\n" +
            "SSA IR  : " + res.fnCnt + " function(s), " + res.insCnt + " instructions, " + res.blkCnt + " basic blocks\n";
          selectTab("tab-run");
        } catch (err) {
          setBanner("err", "Child Wasm verification error: " + err.message);
          clearEl(runPanel);
          const p = document.createElement("pre");
          p.className = "code-out";
          p.textContent = "Child Wasm rejected: " + err.message;
          runPanel.appendChild(p);
          inspectPanel.textContent = "Child Wasm rejected: " + err.message;
        }
      } else if (mode === "wgsl") {
        const wgText = decodeUtf8(res.bytes);
        const wgInfo = inspectWgsl(wgText);
        clearEl(runPanel);
        const hasGpu = typeof navigator !== "undefined" && !!navigator.gpu;
        const note = document.createElement("div");
        note.className = "mini-meta";
        note.textContent = "WebGPU WGSL 1.0 compute shader (" + res.bytes.length + " B, arrayLength() OOB-guarded) · " +
          (hasGpu ? "WebGPU detected (ready for live GPU dispatch)" : "WebGPU unavailable in this browser (inspect/download shader)");
        runPanel.appendChild(note);

        if (wgInfo) {
          const card = document.createElement("div");
          card.className = "fn-card";
          const title = document.createElement("div");
          title.className = "fn-title";
          const codeEl = document.createElement("code");
          codeEl.textContent = "@compute @workgroup_size(" + wgInfo.workgroupSize.join(", ") + ") fn " + wgInfo.entryPoint +
            " -> " + wgInfo.output.name + " : array<" + wgInfo.output.elemType + ">";
          title.appendChild(codeEl);
          card.appendChild(title);

          const vecInputs = [];
          const sampleBase = (currentPreset && Array.isArray(currentPreset.sampleArgs)) ? currentPreset.sampleArgs : [];
          for (let k = 0; k < wgInfo.inputs.length; k++) {
            const inpRow = document.createElement("div");
            inpRow.className = "fn-controls";
            inpRow.style.marginBottom = "6px";
            const lbl = document.createElement("span");
            lbl.className = "muted";
            lbl.textContent = "@binding(" + wgInfo.inputs[k].binding + ") " + wgInfo.inputs[k].name + " (" + wgInfo.inputs[k].elemType + " lanes):";
            const inp = document.createElement("input");
            inp.type = "text";
            inp.style.width = "220px";
            inp.style.fontFamily = "var(--mono)";
            const baseVal = sampleBase[k] !== undefined && /^-?\d+$/.test(sampleBase[k]) ? Number(sampleBase[k]) : (k + 1) * 5;
            inp.value = [baseVal, baseVal + 2, baseVal + 5, baseVal + 10].join(", ");
            vecInputs.push(inp);
            inpRow.appendChild(lbl);
            inpRow.appendChild(inp);
            card.appendChild(inpRow);
          }

          const ctrlRow = document.createElement("div");
          ctrlRow.className = "fn-controls";
          const gpuBtn = document.createElement("button");
          gpuBtn.type = "button";
          gpuBtn.className = "primary";
          gpuBtn.textContent = "Run on WebGPU (GPU)";
          const gpuOut = document.createElement("span");
          gpuOut.className = "fn-result";
          gpuOut.textContent = hasGpu ? "Click to execute on GPU" : "navigator.gpu unavailable";

          gpuBtn.addEventListener("click", async function () {
            gpuBtn.disabled = true;
            try {
              const parsed = vecInputs.map(function (el) {
                const parts = el.value.split(",").map(function (s) { return s.trim(); }).filter(function (s) { return s.length > 0; });
                if (parts.length === 0) throw new Error("enter at least 1 comma-separated i32 value");
                return parts.map(function (s) {
                  if (!/^-?\d+$/.test(s)) throw new Error("invalid i32: " + s);
                  const n = Number(s);
                  if (!Number.isSafeInteger(n) || n < -2147483648 || n > 2147483647) throw new Error("i32 out of range: " + s);
                  return n;
                });
              });
              const gpuRes = await runWgslOnWebGpu(wgText, parsed);
              gpuOut.className = "fn-result ok";
              gpuOut.textContent = wgInfo.output.name + " = [" + gpuRes.values.join(", ") + "]  (" + gpuRes.lanes + " lanes · " + gpuRes.ms.toFixed(2) + " ms)";
            } catch (err) {
              gpuOut.className = "fn-result err";
              gpuOut.textContent = err.message;
            } finally {
              gpuBtn.disabled = false;
            }
          });

          ctrlRow.appendChild(gpuBtn);
          ctrlRow.appendChild(gpuOut);
          card.appendChild(ctrlRow);
          runPanel.appendChild(card);
        }

        inspectPanel.textContent = wgText;
        selectTab(hasGpu ? "tab-run" : "tab-inspect");
      } else if (mode === "spirv") {
        const spv = inspectSpirv(res.bytes);
        clearEl(runPanel);
        const note = document.createElement("div");
        note.className = "mini-meta";
        note.textContent = "SPIR-V 1.3 GPU shader ready. Switch to Binary Inspector to view decoded SPIR-V instructions, or Download .spv.";
        runPanel.appendChild(note);
        if (spv) {
          const maxShow = Math.min(spv.insns.length, 512);
          const lines = [
            spv.format + " (" + res.bytes.length + " B, " + spv.words + " words)",
            "ID Bound: " + spv.bound + " | Instructions: " + spv.instructionCount + (spv.truncated ? " | WARNING: TRUNCATED STREAM" : ""),
            "------------------------------------------------------------------------"
          ];
          for (let i = 0; i < maxShow; i++) {
            const ins = spv.insns[i];
            lines.push(String(i).padStart(3, " ") + "  " + ins.name.padEnd(24, " ") + " " + ins.operands.join(" "));
          }
          if (spv.insns.length > maxShow) {
            lines.push("... (" + (spv.insns.length - maxShow) + " more instructions)");
          }
          inspectPanel.textContent = lines.join("\n");
          selectTab("tab-inspect");
        }
      } else if (mode === "macos_arm64" || mode === "pce_macos_arm64") {
        const mo = inspectMachO64(res.bytes);
        clearEl(runPanel);
        const note = document.createElement("div");
        note.className = "mini-meta";
        note.textContent = (mode === "pce_macos_arm64" ? "Signed Proof-Carrying " : "Signed ") + "Apple Silicon Mach-O 64 binary compiled in-browser (0 server calls). Download or inspect headers below.";
        runPanel.appendChild(note);
        if (mo) {
          const lines = [
            mo.format + " (" + res.bytes.length + " B)",
            "Arch       : " + mo.arch + " | " + mo.filetype + (mo.pie ? " | MH_PIE" : ""),
            "Entry Off  : " + mo.entryOff,
            "Strict W^X : " + (mo.wxStrict ? "PASS (16 KB W^X, 0 RWE)" : "FAIL"),
            "Dylibs     : " + (mo.dylibs.join(", ") || "none"),
            "CodeSig    : " + (mo.codeSig && mo.codeSig.valid ? ("VALID (" + mo.codeSig.hashType + ", ad-hoc=" + mo.codeSig.adHoc + ", " + mo.codeSig.codeSlots + " 4KB pages)") : "missing"),
            mo.pceNote ? ("PCE Note   : LC_NOTE \"spar.proof\" (" + mo.pceNote.size + " B at 0x" + mo.pceNote.offset.toString(16) + ", zero-axiom CIC)") : "PCE Note   : none",
            "Segments (" + mo.segments.length + "):"
          ];
          for (let i = 0; i < mo.segments.length; i++) {
            const sg = mo.segments[i];
            lines.push("  " + sg.name.padEnd(13, " ") + " perm=" + sg.perm + " vmaddr=" + sg.vmaddr + " vmsize=" + sg.vmsize + " filesz=" + sg.filesize);
          }
          inspectPanel.textContent = lines.join("\n");
          selectTab("tab-inspect");
        } else {
          setBanner("err", "Fail-closed inspector rejected malformed Mach-O 64 artifact.");
          inspectPanel.textContent = "(malformed Mach-O 64 artifact rejected by inspector)";
          selectTab("tab-inspect");
        }
      } else if (mode === "windows_x86_64" || mode === "windows_arm64" || mode === "pce_windows_x86_64" || mode === "pce_windows_arm64") {
        const pe = inspectPE64(res.bytes);
        clearEl(runPanel);
        const note = document.createElement("div");
        note.className = "mini-meta";
        const isPcePe = (mode === "pce_windows_x86_64" || mode === "pce_windows_arm64");
        const isArmPe = (mode === "windows_arm64" || mode === "pce_windows_arm64");
        note.textContent = (isPcePe ? "Proof-Carrying " : "Standalone ")
          + (isArmPe ? "Windows ARM64 PE32+ (0xAA64 .exe, 0 svc)" : "Windows x86_64 PE32+ (.exe)")
          + " compiled in-browser (0 server calls, 0 CRT). Download or inspect headers below.";
        runPanel.appendChild(note);
        if (pe) {
          const lines = [
            pe.format + " (" + res.bytes.length + " B)",
            "Arch       : " + pe.arch + " | " + pe.subsystem,
            "Entry RVA  : " + pe.entryRva + " (ImageBase " + pe.imageBase + ")",
            "Hardening  : " + pe.dllCharacteristics + (pe.aslrDep ? " (HIGH_ENTROPY_VA | ASLR | DEP)" : ""),
            "Strict W^X : " + (pe.wxStrict ? "PASS (0 RWE sections)" : "FAIL"),
            "Imports    : " + pe.imports.map(function (im) { return im.dll + " [" + im.symbols.join(", ") + "]"; }).join("; "),
            "Sections (" + pe.sections.length + "):"
          ];
          for (let i = 0; i < pe.sections.length; i++) {
            const sc = pe.sections[i];
            lines.push("  " + sc.name.padEnd(8, " ") + " perm=" + sc.perm + " rva=0x" + sc.rva.toString(16) + " vsz=" + sc.vsz + " rawsz=" + sc.rawsz);
          }
          inspectPanel.textContent = lines.join("\n");
          selectTab("tab-inspect");
        } else {
          setBanner("err", "Fail-closed inspector rejected malformed PE32+ artifact.");
          inspectPanel.textContent = "(malformed PE32+ artifact rejected by inspector)";
          selectTab("tab-inspect");
        }
      } else if (mode === "aarch64" || mode === "x86_64" || mode === "riscv64" || mode === "pce_aarch64" || mode === "pce_riscv64") {
        const elf = inspectElf64(res.bytes);
        clearEl(runPanel);
        const note = document.createElement("div");
        note.className = "mini-meta";
        note.textContent = "Standalone native ELF64 binary compiled in-browser. Inspect headers in Binary Inspector or click Download Artifact.";
        runPanel.appendChild(note);
        if (elf) {
          const lines = [
            elf.format + " (" + res.bytes.length + " B)",
            "Arch    : " + elf.arch,
            "Entry   : " + elf.entry,
            "Strict W^X: " + (elf.wxStrict ? "PASS (0 RWE segments)" : "FAIL"),
            "Embedded PCE (.spar.proof): " + (elf.hasPce ? ("YES (" + elf.pceSize + " B non-alloc ELF section)") : "No"),
            "Program Headers (" + elf.phnum + "):"
          ];
          for (let i = 0; i < elf.segments.length; i++) {
            const seg = elf.segments[i];
            lines.push("  " + seg.typeName + " #" + i + "  perm=" + seg.perm + "  vaddr=" + seg.vaddr + "  filesz=" + seg.filesz + "  memsz=" + seg.memsz);
          }
          inspectPanel.textContent = lines.join("\n");
          selectTab("tab-inspect");
        }
      } else {
        selectTab("tab-proof");
      }
    }

    compileBtn.addEventListener("click", runCompile);
    targetSel.addEventListener("change", runCompile);
    optCheck.addEventListener("change", runCompile);

    downloadBtn.addEventListener("click", function () {
      if (!lastArtifact) return;
      const blob = new Blob([lastArtifact.bytes], { type: lastArtifact.mime });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = lastArtifact.filename;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
    });

    loadPreset(PRESETS[0].id);
    setBanner("info", "Loading self-hosted 0-import SparLang compiler (dist/spar2_web.wasm)...");

    Spar2WebCompiler.fromUrl("./dist/spar2_web.wasm")
      .then(function (c) {
        compiler = c;
        badgeWasm.textContent = "spar2_web.wasm: " + (c.wasmByteLength / 1024).toFixed(1) + " KiB · 0 imports · ABI v" + c.abiVersion;
        badgeWasm.classList.add("ok");
        compileBtn.disabled = false;
        runCompile();
      })
      .catch(function (err) {
        setBanner("err", "Could not load dist/spar2_web.wasm (" + err.message + "). Run `make playground-compiler` and serve via: python3 -m http.server 8080 -d playground");
      });
  }

  if (typeof document !== "undefined") {
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", initBrowserUI);
    } else {
      initBrowserUI();
    }
  }

  return {
    PRESETS: PRESETS,
    ERROR_DESCRIPTIONS: ERROR_DESCRIPTIONS,
    Spar2WebCompiler: Spar2WebCompiler,
    inspectElf64: inspectElf64,
    inspectMachO64: inspectMachO64,
    inspectPE64: inspectPE64,
    inspectSpirv: inspectSpirv,
    inspectWgsl: inspectWgsl,
    runWgslOnWebGpu: runWgslOnWebGpu,
    inspectCicProof: inspectCicProof,
    formatHexDump: formatHexDump,
    parseFnSignatures: parseFnSignatures
  };
});
