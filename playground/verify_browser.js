"use strict";
// Live browser-JS / WebAssembly / WebGPU runtime verifier invoked directly
// by playground/build_playground.spar (zero shell, zero npm, zero frameworks).

const fs = require("fs");
const path = require("path");

function assert(cond, msg) {
  if (!cond) {
    console.error("FAIL:", msg);
    process.exit(1);
  }
}

function assertEq(label, got, exp) {
  if (got !== exp) {
    console.error(`FAIL [${label}]: got=${got} expected=${exp}`);
    process.exit(1);
  }
}

function readFileNoFollow(filePath) {
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(filePath, flags);
  try {
    const st = fs.fstatSync(fd);
    assert(st.isFile(), `refused non-regular file: ${filePath}`);
    return fs.readFileSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}

function verifyCompilerHtmlCsp(html) {
  const stripped = html.replace(/<!--[\s\S]*?-->/g, "");
  const headMatch = stripped.match(/<head\b[^>]*>([\s\S]*?)<\/head>/i);
  assert(headMatch, "compiler.html missing <head>...</head>");
  const head = headMatch[1];
  const metaRe = /<meta\b[^>]*>/gi;
  const cspTags = [];
  let m;
  while ((m = metaRe.exec(head)) !== null) {
    const tag = m[0];
    const heq = tag.match(/\bhttp-equiv\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i);
    if (heq && ((heq[1] || heq[2] || heq[3] || "").trim().toLowerCase() === "content-security-policy")) {
      const cnt = tag.match(/\bcontent\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i);
      cspTags.push(cnt ? (cnt[1] ?? cnt[2] ?? cnt[3] ?? "") : "");
    }
  }
  assert(cspTags.length === 1, `compiler.html <head> must have exactly 1 CSP <meta> tag (found ${cspTags.length})`);
  const content = cspTags[0];
  assert(content.indexOf("&") < 0, "compiler.html CSP content must not contain HTML character references ('&')");
  const dirs = new Map();
  for (const rawDir of content.toLowerCase().split(";")) {
    const toks = rawDir.trim().split(/\s+/).filter(Boolean);
    if (toks.length === 0) continue;
    const dname = toks[0];
    const args = toks.slice(1);
    assert(!args.includes("'unsafe-eval'"), `compiler.html CSP directive '${dname}' must NOT allow 'unsafe-eval'`);
    assert(!dirs.has(dname), `compiler.html CSP duplicate directive '${dname}'`);
    dirs.set(dname, args);
  }
  const sc = dirs.get("script-src");
  assert(sc && sc.includes("'self'") && sc.includes("'wasm-unsafe-eval'"), "compiler.html CSP script-src must include 'self' and 'wasm-unsafe-eval'");
  assert(!sc.includes("'unsafe-inline'") && !sc.includes("*"), "compiler.html CSP script-src must NOT allow 'unsafe-inline' or '*'");
  const obj = dirs.get("object-src");
  assert(obj && obj.length === 1 && obj[0] === "'none'", "compiler.html CSP object-src must be strictly 'none'");
  const base = dirs.get("base-uri");
  assert(base && base.length === 1 && base[0] === "'none'", "compiler.html CSP base-uri must be strictly 'none'");
}

async function verifyDemos(mandelbrotPath, petriPath, vectorPath) {
  const entries = [
    ["mandelbrot_wasm", mandelbrotPath],
    ["petri_wasm", petriPath],
    ["vector_simd_wasm", vectorPath],
  ];
  const mods = {};
  for (const [name, wasmPath] of entries) {
    const buf = readFileNoFollow(wasmPath);
    const mod = await WebAssembly.compile(buf);
    const imps = WebAssembly.Module.imports(mod);
    assertEq(`${name}.imports`, imps.length, 0);
    const inst = await WebAssembly.instantiate(mod);
    mods[name] = { size: buf.length, exports: inst.exports };
    console.log(`  [PASS] ${name}.wasm (${buf.length} B, 0 imports, ${Object.keys(inst.exports).length} exports)`);
  }

  const m = mods.mandelbrot_wasm.exports;
  assertEq("mandelbrot(0,0)", m.mandelbrot_iter(0.0, 0.0, 64n), 64n);
  assertEq("mandelbrot(1,1)", m.mandelbrot_iter(1.0, 1.0, 64n), 2n);
  assertEq("palette_rgb(5)", m.palette_rgb(5n, 64n), 0x3590c8n);
  assertEq("mandelbrot_checksum", m.mandelbrot_checksum(32n, 24n, 64n), 285223n);

  const p = mods.petri_wasm.exports;
  const seed = 1n << 32n;
  assertEq("ca_popcount(rule110,1)", p.ca_popcount(p.ca_step(seed, 110n)), 2n);
  const m0 = p.petri_pack(5n, 2n, 1n, 0n);
  const m1 = p.petri_step_n(m0, 25n);
  assertEq("petri_tokens conserved", p.petri_tokens(m1), 8n);
  assertEq("petri_fire disabled", p.petri_fire(m0, 3n), -1n);

  const v = mods.vector_simd_wasm.exports;
  assertEq("dot_i64_rodata", v.dot_i64_rodata(1n, 10n), -1490n);
  const cos = v.dot_f64_kernel(1024n, 0.75);
  assert(cos > -0.10 && cos < -0.08, `dot_f64_kernel unexpected value ${cos}`);
  assertEq("corpus_len", v.corpus_len(), 86n);
  assertEq("corpus_find(:)", v.corpus_find_byte(58n, 0n), 8n);
  assertEq("corpus_count(:)", v.corpus_count_byte(58n), 8n);
  const magic = [0n, 1n, 2n, 3n, 4n, 5n, 6n, 7n]
    .map((i) => String.fromCharCode(Number(v.magic_byte(i))))
    .join("");
  assertEq("magic_bytes", magic, "SPAR095!");
  console.log("All 3 playground .wasm demos verified live (0 imports).");
}

async function verifyCompiler(wasmPath, modPath, htmlPath) {
  const resolvedMod = path.resolve(modPath);
  assert(fs.lstatSync(resolvedMod).isFile(), `refused symlink or non-regular compiler.js: ${resolvedMod}`);
  const pg = require(resolvedMod);

  // 0. Verify HTML <head> CSP permits WebAssembly compilation ('wasm-unsafe-eval') without JS eval
  const html = readFileNoFollow(htmlPath).toString("utf8");
  verifyCompilerHtmlCsp(html);

  const wasmBytes = new Uint8Array(readFileNoFollow(wasmPath));
  const compiler = await pg.Spar2WebCompiler.fromBytes(wasmBytes);
  assert(compiler.abiVersion >= 1, "abiVersion >= 1");
  console.log(`  [PASS] Loaded spar2_web.wasm (${wasmBytes.length} B, 0 imports, ABI v${compiler.abiVersion})`);

  // 1. Compile & live-execute every preset to 0-import child Wasm + all native targets
  for (const preset of pg.PRESETS) {
    const rw = compiler.compile(preset.code, 2, 1);
    assert(rw.ok && rw.bytes.length > 0, `preset ${preset.id} wasm32 compile failed: ${rw.rc} ${rw.error}`);
    const child = await pg.Spar2WebCompiler.instantiateChildWasm(rw.bytes);
    assert(child.imports === 0, `preset ${preset.id} child imports != 0`);
    const fn = child.exports[preset.sampleFn];
    assert(typeof fn === "function", `preset ${preset.id} missing export ${preset.sampleFn}`);
    const val = fn.apply(null, preset.sampleArgs.map(BigInt));
    assert(typeof val === "bigint", `preset ${preset.id} did not return bigint`);

    const ra = compiler.compile(preset.code, 0, 1);
    assert(ra.ok, `preset ${preset.id} aarch64 failed: ${ra.rc}`);
    const elfA = pg.inspectElf64(ra.bytes);
    assert(elfA && elfA.wxStrict && elfA.arch.indexOf("AARCH64") >= 0, `preset ${preset.id} bad aarch64 ELF`);

    const rx = compiler.compile(preset.code, 1, 1);
    assert(rx.ok, `preset ${preset.id} x86_64 failed: ${rx.rc}`);
    const elfX = pg.inspectElf64(rx.bytes);
    assert(elfX && elfX.wxStrict && elfX.arch.indexOf("X86_64") >= 0, `preset ${preset.id} bad x86_64 ELF`);

    const rrv = compiler.compile(preset.code, 4, 1);
    assert(rrv.ok, `preset ${preset.id} riscv64 failed: ${rrv.rc}`);
    const elfRv = pg.inspectElf64(rrv.bytes);
    assert(elfRv && elfRv.wxStrict && elfRv.arch.indexOf("RISCV") >= 0, `preset ${preset.id} bad riscv64 ELF`);

    const rm64 = compiler.compile(preset.code, 6, 1);
    assert(rm64.ok, `preset ${preset.id} macos-arm64 failed: ${rm64.rc}`);
    const mo = pg.inspectMachO64(rm64.bytes);
    assert(
      mo && mo.wxStrict && mo.pie && mo.arch.indexOf("ARM64") >= 0 &&
      mo.filetype === "MH_EXECUTE" && mo.codeSig && mo.codeSig.valid &&
      mo.dylibs.length === 1 && mo.dylibs[0] === "/usr/lib/libSystem.B.dylib",
      `preset ${preset.id} bad Mach-O 64`
    );

    const rpe = compiler.compile(preset.code, 7, 1);
    assert(rpe.ok, `preset ${preset.id} windows-x86_64 failed: ${rpe.rc}`);
    const pe = pg.inspectPE64(rpe.bytes);
    assert(
      pe && pe.wxStrict && pe.aslrDep && pe.arch.indexOf("AMD64") >= 0 &&
      pe.dllCharacteristics === "0x8160" && pe.imports.length === 1 &&
      pe.imports[0].dll === "kernel32.dll",
      `preset ${preset.id} bad PE32+`
    );

    const rpea = compiler.compile(preset.code, 8, 1);
    assert(rpea.ok, `preset ${preset.id} windows-arm64 failed: ${rpea.rc}`);
    const pea = pg.inspectPE64(rpea.bytes);
    assert(
      pea && pea.wxStrict && pea.aslrDep && pea.arch.indexOf("ARM64") >= 0 &&
      pea.dllCharacteristics === "0x8160" && pea.imports.length === 1 &&
      pea.imports[0].dll === "kernel32.dll",
      `preset ${preset.id} bad PE32+ ARM64`
    );

    console.log(`  [PASS] preset=${preset.id}: wasm=${rw.bytes.length}B (${preset.sampleFn}=${val}), a64=${ra.bytes.length}B, x64=${rx.bytes.length}B, rv64=${rrv.bytes.length}B, mac=${rm64.bytes.length}B, win64=${rpe.bytes.length}B, wina64=${rpea.bytes.length}B (${rw.ms.toFixed(1)} ms)`);
  }

  // 2. Verify SPIR-V 1.3 & WebGPU WGSL 1.0 GPU Compute Shader compilation, inspectors & WebGPU runner
  const gpuPreset = pg.PRESETS.find((p) => p.id === "gpu_shader");
  const rSpv = compiler.compile(gpuPreset.code, 3, 1);
  assert(rSpv.ok, `gpu_shader SPIR-V compile failed: ${rSpv.rc} ${rSpv.error}`);
  const spv = pg.inspectSpirv(rSpv.bytes);
  assert(spv && spv.version === "1.3" && !spv.truncated && spv.instructionCount > 15, "SPIR-V 1.3 header/insns check failed");
  const rWg = compiler.compile(gpuPreset.code, 5, 1);
  assert(rWg.ok, `gpu_shader WGSL compile failed: ${rWg.rc} ${rWg.error}`);
  const wgTxt = Buffer.from(rWg.bytes).toString("utf8");
  assert(
    wgTxt.indexOf("@compute @workgroup_size(64, 1, 1)") >= 0 &&
    wgTxt.indexOf("arrayLength(&out_buf)") >= 0 &&
    wgTxt.indexOf("spar_sdiv_i32") >= 0,
    "WGSL 1.0 output check failed"
  );
  const wgInfo = pg.inspectWgsl(wgTxt);
  assert(
    wgInfo && wgInfo.entryPoint === "main" && wgInfo.params && wgInfo.params.binding === 0 &&
    wgInfo.inputs.length === 3 && wgInfo.output && wgInfo.output.binding === 4 &&
    wgInfo.output.name === "out_buf" && wgInfo.hasBoundsGuard && wgInfo.hasUbGuards,
    "inspectWgsl check failed"
  );

  // Strict mock WebGPU provider (Red-Team C1+H1-H5)
  function makeMockGpu(opts) {
    const state = { destroyedCount: 0, deviceDestroyed: false, dispatchedWg: 0, scopesPushed: 0, scopesPopped: 0, paramsN: -1 };
    const gpu = {
      async requestAdapter() {
        return {
          async requestDevice() {
            const written = new Map();
            const scopes = [];
            return {
              pushErrorScope(kind) { scopes.push(kind); state.scopesPushed++; },
              async popErrorScope() {
                const k = scopes.pop(); state.scopesPopped++;
                if (opts && opts.injectValError && k === "validation") return { message: "injected GPU validation error" };
                return null;
              },
              createShaderModule({ code }) {
                return { code, async getCompilationInfo() { return { messages: [] }; } };
              },
              async createComputePipelineAsync() {
                if (opts && opts.throwPipeline) throw new Error("pipeline compile boom");
                return { getBindGroupLayout() { return {}; } };
              },
              createBuffer({ size, usage }) {
                assert(Number.isInteger(size) && size > 0 && (size % 4) === 0, `invalid GPUBuffer size: ${size}`);
                return {
                  size, usage, data: new Int32Array(size / 4), destroyed: false, mapped: false,
                  destroy() { if (!this.destroyed) { this.destroyed = true; state.destroyedCount++; } },
                  async mapAsync() {
                    if (opts && opts.throwMap) throw new Error("mapAsync boom");
                    this.mapped = true;
                  },
                  getMappedRange() { return this.data.buffer; },
                  unmap() { this.mapped = false; },
                };
              },
              createBindGroup({ entries }) {
                const byBind = new Map();
                for (const e of entries) {
                  assert(!byBind.has(e.binding), `duplicate binding ${e.binding}`);
                  byBind.set(e.binding, e.resource.buffer);
                }
                for (const reqB of [0, 1, 2, 3, 4]) {
                  assert(byBind.has(reqB), `missing required @binding(${reqB})`);
                }
                return { byBind };
              },
              createCommandEncoder() {
                let bg = null;
                return {
                  beginComputePass() {
                    return {
                      setPipeline() {},
                      setBindGroup(_i, g) { bg = g; },
                      dispatchWorkgroups(x) { state.dispatchedWg = x; },
                      end() {},
                    };
                  },
                  copyBufferToBuffer(src, _so, dst) {
                    const pArr = written.get(bg.byBind.get(0));
                    assert(pArr && pArr.length === 1, "params buffer missing");
                    state.paramsN = pArr[0];
                    const a = written.get(bg.byBind.get(1));
                    const b = written.get(bg.byBind.get(2));
                    const s = written.get(bg.byBind.get(3));
                    const lim = Math.min(state.paramsN, dst.data.length);
                    for (let i = 0; i < lim; i++) {
                      dst.data[i] = b[i] === 0 ? a[i] : (((Math.trunc(a[i] / b[i])) << (s[i] & 31)) ^ (a[i] % b[i]));
                    }
                  },
                  finish() { return {}; },
                };
              },
              queue: {
                writeBuffer(buf, _off, arr) {
                  written.set(buf, arr instanceof Uint32Array ? Uint32Array.from(arr) : Int32Array.from(arr));
                },
                submit() {},
              },
              destroy() { state.deviceDestroyed = true; },
            };
          },
        };
      },
    };
    return { gpu, state };
  }

  const lanes70A = Array.from({ length: 70 }, (_, i) => i === 0 ? 100 : (i === 1 ? 20 : 10 + i));
  const lanes70B = Array.from({ length: 70 }, (_, i) => i === 0 ? 7 : (i === 1 ? 0 : 3));
  const lanes70S = Array.from({ length: 70 }, (_, i) => i === 0 ? 3 : 1);
  const mOk = makeMockGpu({});
  const gpuRes = await pg.runWgslOnWebGpu(wgTxt, [lanes70A, lanes70B, lanes70S], mOk.gpu);
  assert(gpuRes.lanes === 70 && gpuRes.workgroups === 2 && mOk.state.dispatchedWg === 2 && mOk.state.paramsN === 70, "WebGPU multi-workgroup/Params check failed");
  assert(gpuRes.values[0] === 114 && gpuRes.values[1] === 20, `WebGPU values mismatch: ${gpuRes.values.slice(0, 4)}`);
  assert(mOk.state.destroyedCount === 6 && mOk.state.deviceDestroyed && mOk.state.scopesPushed === 2 && mOk.state.scopesPopped === 2, `WebGPU cleanup/scope mismatch: ${JSON.stringify(mOk.state)}`);

  const mValErr = makeMockGpu({ injectValError: true });
  let caughtVal = false;
  try { await pg.runWgslOnWebGpu(wgTxt, [[1], [1], [1]], mValErr.gpu); } catch (e) { caughtVal = e.message.indexOf("validation") >= 0; }
  assert(caughtVal && mValErr.state.destroyedCount === 6 && mValErr.state.deviceDestroyed, "H1 GPU validation error scope or cleanup failed");

  const mMapErr = makeMockGpu({ throwMap: true });
  let caughtMap = false;
  try { await pg.runWgslOnWebGpu(wgTxt, [[1], [1], [1]], mMapErr.gpu); } catch (e) { caughtMap = e.message.indexOf("mapAsync") >= 0; }
  assert(caughtMap && mMapErr.state.destroyedCount === 6 && mMapErr.state.deviceDestroyed, "H5 throw-path buffer/device cleanup failed");

  assert(pg.inspectWgsl("@group(0) @binding(1) var<storage, read> a: array<i32>;\n@group(0) @binding(1) var<storage, read_write> out_buf: array<i32>;") === null, "H4 duplicate @binding must reject");
  assert(pg.inspectWgsl("// arrayLength(&out_buf)\n@group(0) @binding(0) var<storage, read_write> out_buf: array<i32>;").hasBoundsGuard === false, "H4 comment spoofing must not set hasBoundsGuard");
  const badF32In = "@group(0) @binding(0) var<storage, read> a: array<f32>;\n@group(0) @binding(1) var<storage, read_write> out_buf: array<i32>;\n@compute @workgroup_size(64) fn main(@builtin(global_invocation_id) g: vec3<u32>) {}";
  let caughtF32 = false;
  try { await pg.runWgslOnWebGpu(badF32In, [[1]], mOk.gpu); } catch (e) { caughtF32 = e.message.indexOf("array<f32>") >= 0; }
  assert(caughtF32, "H2 non-i32 input must reject");
  for (const badVecs of [[{}, [1], [1]], [["abcd"], [1], [1]], [[1.5], [1], [1]], [[2147483648], [1], [1]]]) {
    let badCaught = false;
    try { await pg.runWgslOnWebGpu(wgTxt, badVecs, mOk.gpu); } catch (_e) { badCaught = true; }
    assert(badCaught, "H3 malformed inputVectors must fail closed");
  }
  let gpuErrCaught = false;
  try { await pg.runWgslOnWebGpu(wgTxt, [[1], [1], [1]], null); } catch (e) { gpuErrCaught = e.message.indexOf("WebGPU") >= 0; }
  assert(gpuErrCaught, "M1 missing/null gpuProvider must fail closed");
  console.log(`  [PASS] GPU Shaders: SPIR-V 1.3 (${rSpv.bytes.length} B, ${spv.instructionCount} insns) + WebGPU WGSL 1.0 (${rWg.bytes.length} B, Params+70-lane dispatch+Red-Team C1/H1-H5/M1-M2 verified)`);

  // 3. Verify Zero-Axiom Lean 4 CIC Proofs & Universal 7/7 PCEs
  const gatePreset = pg.PRESETS.find((p) => p.id === "risk_gate");
  const rPrf = compiler.emitProof(gatePreset.code, 2, 1);
  assert(rPrf.ok, `risk_gate CIC proof failed: ${rPrf.rc}`);
  const prfInfo = pg.inspectCicProof(Buffer.from(rPrf.bytes).toString("utf8"));
  assert(prfInfo.zeroAxiom && prfInfo.axioms === 0 && prfInfo.parseErrors === 0, "CIC proof must have 0 axioms");

  const loopPreset = pg.PRESETS.find((p) => p.id === "loop_proof");
  const rLoopPrf = compiler.emitProof(loopPreset.code, 2, 1);
  assert(rLoopPrf.ok, `loop_proof CIC proof failed: ${rLoopPrf.rc}`);
  const loopTxt = Buffer.from(rLoopPrf.bytes).toString("utf8");
  const loopInfo = pg.inspectCicProof(loopTxt);
  assert(loopInfo.zeroAxiom && loopInfo.axioms === 0 && loopInfo.parseErrors === 0 && loopTxt.indexOf('"str":"PairNat"') >= 0 && loopInfo.theorems >= 30, "Wave 20A loop CIC proof check failed");

  const rPce = compiler.compilePce(gatePreset.code, 0, 1);
  assert(rPce.ok, `risk_gate PCE compile failed: ${rPce.rc}`);
  const pceElf = pg.inspectElf64(rPce.bytes);
  assert(pceElf && pceElf.wxStrict && pceElf.hasPce && pceElf.pceSize > 0, "PCE ELF64 missing W^X or .spar.proof");

  const rPceWasm = compiler.compilePce(gatePreset.code, 2, 1);
  assert(rPceWasm.ok, `risk_gate Wasm PCE failed: ${rPceWasm.rc}`);
  const pceWasmMod = new WebAssembly.Module(rPceWasm.bytes);
  assert(WebAssembly.Module.imports(pceWasmMod).length === 0, "PCE Wasm must have 0 imports");
  const pceWasmCustom = WebAssembly.Module.customSections(pceWasmMod, "spar.proof");
  assert(pceWasmCustom.length === 1 && pceWasmCustom[0].byteLength > 1000, "PCE Wasm missing spar.proof custom section");
  const pceWasmCic = pg.inspectCicProof(Buffer.from(pceWasmCustom[0]).toString("utf8"));
  assert(pceWasmCic.zeroAxiom && pceWasmCic.axioms === 0 && pceWasmCic.parseErrors === 0, "PCE Wasm embedded CIC proof invalid");
  const pceWasmInst = new WebAssembly.Instance(pceWasmMod, {});
  assert(pceWasmInst.exports.allow_tx(500n, 1000n, 1n) === 1n, "PCE Wasm live exec failed");

  const rPceMac = compiler.compilePce(gatePreset.code, 6, 1);
  assert(rPceMac.ok, `risk_gate macos-arm64 PCE failed: ${rPceMac.rc}`);
  const pceMo = pg.inspectMachO64(rPceMac.bytes);
  assert(pceMo && pceMo.wxStrict && pceMo.codeSig && pceMo.codeSig.valid && pceMo.pceNote && pceMo.pceNote.owner === "spar.proof" && pceMo.pceNote.size > 20348, "macOS ARM64 PCE missing LC_NOTE spar.proof or valid LC_CODE_SIGNATURE");

  const rPceWin64 = compiler.compilePce(gatePreset.code, 7, 1);
  assert(rPceWin64.ok, `risk_gate Win64 x64 PCE failed: ${rPceWin64.rc}`);
  const pcePe64 = pg.inspectPE64(rPceWin64.bytes);
  assert(pcePe64 && pcePe64.wxStrict && pcePe64.aslrDep && pcePe64.sections.some((s) => s.name === ".sproof" && s.perm === "R--"), "Win64 x64 PCE missing .sproof R--");

  const rPceWinA64 = compiler.compilePce(gatePreset.code, 8, 1);
  assert(rPceWinA64.ok, `risk_gate Win64 ARM64 PCE failed: ${rPceWinA64.rc}`);
  const pcePeA64 = pg.inspectPE64(rPceWinA64.bytes);
  assert(pcePeA64 && pcePeA64.wxStrict && pcePeA64.aslrDep && pcePeA64.arch.indexOf("ARM64") >= 0 && pcePeA64.sections.some((s) => s.name === ".sproof" && s.perm === "R--"), "Win64 ARM64 PCE missing .sproof R--");

  console.log(`  [PASS] Zero-Axiom CIC proofs & Universal 7/7 PCEs: ELF64 (${rPce.bytes.length} B), Wasm (${rPceWasm.bytes.length} B), macOS ARM64 (${rPceMac.bytes.length} B, LC_NOTE=${pceMo.pceNote.size} B, ${pceMo.codeSig.codeSlots} sig pages), Win64 x64 (${rPceWin64.bytes.length} B), Win64 ARM64 (${rPceWinA64.bytes.length} B)`);

  // 4. Verify O(1) constant-memory reclamation across 16 consecutive compiles
  const pagesBefore = compiler.getHeapPages();
  const stressArchs = [2, 6, 7, 8];
  for (let i = 0; i < 16; i++) {
    const r = compiler.compile(pg.PRESETS[i % pg.PRESETS.length].code, stressArchs[i % stressArchs.length], 1);
    assert(r.ok, `stress iter ${i} failed`);
  }
  const pagesAfter = compiler.getHeapPages();
  assert(pagesAfter === pagesBefore, `heap pages grew: ${pagesBefore} -> ${pagesAfter}`);
  console.log(`  [PASS] O(1) constant-memory loop: 16 compiles (wasm32/macos/win64/wina64), heap pages=${pagesBefore} -> ${pagesAfter} (0 growth)`);

  // 5. Verify fail-closed error paths & Red-Team regressions
  const rEmpty = compiler.compile("", 2, 1);
  assert(!rEmpty.ok && rEmpty.rc === 9300, `empty expected 9300 got ${rEmpty.rc}`);
  const rBad = compiler.compile("pure fn broken( { ???", 2, 1);
  assert(!rBad.ok && rBad.rc > 0, "broken syntax should fail");
  for (const badA of [-1, 9, 99]) {
    const rBadTgt = compiler.compile(gatePreset.code, badA, 1);
    assert(!rBadTgt.ok && rBadTgt.rc === 9301, `bad target ${badA} expected 9301 got ${rBadTgt.rc}`);
  }
  assert(!compiler.emitProof(gatePreset.code, 3, 1).ok && compiler.emitProof(gatePreset.code, 3, 1).rc === 9302, "spirv emitProof must fail 9302");
  assert(!compiler.compilePce(gatePreset.code, 5, 1).ok && compiler.compilePce(gatePreset.code, 5, 1).rc === 9302, "wgsl compilePce must fail 9302");
  assert(compiler.emitProof(gatePreset.code, 6, 1).ok, "macos-arm64 emitProof must succeed");
  assert(compiler.emitProof(gatePreset.code, 7, 1).ok, "windows-x86_64 emitProof must succeed");
  assert(compiler.emitProof(gatePreset.code, 8, 1).ok, "windows-arm64 emitProof must succeed");
  assert(pg.inspectMachO64(new Uint8Array(16)) === null && pg.inspectPE64(new Uint8Array(64)) === null, "truncated Mach-O/PE must return null");

  const baseMac = compiler.compile(gatePreset.code, 6, 1).bytes;
  const badMacSig = new Uint8Array(baseMac);
  const bmdv = new DataView(badMacSig.buffer);
  const baseMo = pg.inspectMachO64(baseMac);
  bmdv.setUint32(baseMo.codeSig.offset + 20 + 28, 0xFFFFFFFF, false);
  assert(pg.inspectMachO64(badMacSig) === null, "H2 forged Mach-O codeSlots must fail closed");
  const rweMac = new Uint8Array(baseMac);
  new DataView(rweMac.buffer).setUint32(32 + 72 + 60, 7, true);
  assert(pg.inspectMachO64(rweMac).wxStrict === false, "H3 Mach-O RWX segment must fail wxStrict");
  const badNoteMac = new Uint8Array(rPceMac.bytes);
  badNoteMac[0x3A8 + 15] = 0x41;
  assert(pg.inspectMachO64(badNoteMac).pceNote === null, "M2 LC_NOTE non-NUL owner tail must not match spar.proof");

  const basePe = compiler.compile(gatePreset.code, 7, 1).bytes;
  const stripPe = new Uint8Array(basePe);
  new DataView(stripPe.buffer).setUint16(0x40 + 22, 0x0023, true);
  assert(pg.inspectPE64(stripPe).aslrDep === false, "M1 PE32+ RELOCS_STRIPPED must clear aslrDep");
  const rwePe = new Uint8Array(basePe);
  new DataView(rwePe.buffer).setUint32(0x58 + 0xF0 + 36, 0xE0000020, true);
  assert(pg.inspectPE64(rwePe).wxStrict === false, "M5 PE32+ RWX section must fail wxStrict");
  const pe32 = new Uint8Array(basePe);
  new DataView(pe32.buffer).setUint16(0x58, 0x010B, true);
  assert(pg.inspectPE64(pe32) === null, "M5 PE32 (0x010B) must return null");
  const badIdtPe = new Uint8Array(basePe);
  new DataView(badIdtPe.buffer).setUint32(0x58 + 112 + 8, 0x9999000, true);
  assert(pg.inspectPE64(badIdtPe) === null, "H1 unmapped IDT RVA must fail closed");
  const ordPe = new Uint8Array(basePe);
  const ordDv = new DataView(ordPe.buffer);
  const idtRva0 = ordDv.getUint32(0x58 + 112 + 8, true);
  const iltRva0 = ordDv.getUint32(1024 + (idtRva0 - 0x2000), true);
  ordDv.setBigUint64(1024 + (iltRva0 - 0x2000), 0x800000000000002An, true);
  assert(pg.inspectPE64(ordPe).imports[0].symbols[0] === "#42", "H4 PE32+ ordinal import must decode as #42");

  const tRe0 = Date.now();
  const sigs = pg.parseFnSignatures("\n".repeat(50000) + "pure fn ok(x: int) bool {\n");
  assert((Date.now() - tRe0) < 100 && sigs.ok && sigs.ok.retType === "bool", "H2 ReDoS or parser failed");
  assert(sigs.toString === undefined && sigs.__proto__ === undefined, "M6 null-proto failed");

  const bypassCic = pg.inspectCicProof('{"meta":{"exporter":{"name":"x","version":"1"},"format":{"version":"3"}},"axiom":{"name":1}}\n{"thm":{"name":2}}\n');
  assert(bypassCic.axioms === 1 && !bypassCic.zeroAxiom, "H3 CIC partial-meta axiom bypass not blocked");
  const badJsonCic = pg.inspectCicProof('not-json\n{"thm":{"name":1}}\n');
  assert(badJsonCic.parseErrors === 1 && !badJsonCic.zeroAxiom, "H3 malformed JSON failed open");

  const truncElf = new Uint8Array(64);
  truncElf.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], 0);
  new DataView(truncElf.buffer).setUint16(54, 56, true);
  new DataView(truncElf.buffer).setUint16(56, 2, true);
  const tInfo = pg.inspectElf64(truncElf);
  assert(tInfo && !tInfo.wxStrict, "H4 truncated ELF64 failed open on wxStrict");
  const elf32 = new Uint8Array(64);
  elf32.set([0x7f, 0x45, 0x4c, 0x46, 1, 1, 1, 0], 0);
  assert(pg.inspectElf64(elf32) === null, "H4 ELF32 must return null");

  console.log("  [PASS] Fail-closed error paths & Red-Team regressions (C1, H2, H3, H4, M6, L10-L13) verified.");
}

async function main() {
  const mode = process.argv[2];
  if (mode === "demos" && process.argv.length === 6) {
    await verifyDemos(process.argv[3], process.argv[4], process.argv[5]);
    return;
  }
  if (mode === "compiler" && process.argv.length === 6) {
    await verifyCompiler(process.argv[3], process.argv[4], process.argv[5]);
    return;
  }
  console.error("Usage: verify_browser.js demos <mandelbrot.wasm> <petri.wasm> <vector.wasm>");
  console.error("   or: verify_browser.js compiler <spar2_web.wasm> <compiler.js> <compiler.html>");
  process.exit(2);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
