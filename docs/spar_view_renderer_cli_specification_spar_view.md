# Spar Toolchain Specification: `spar view` Renderer & CLI (v0.1 Draft)

**Command:** `spar view` (and `--view` flags on `spar run` / `spar test`)  
**Input Sources:** Live Local Socket/SHM, `.spartrace` Files, Remote `std/mesh` Streams  
**Language:** Spar (`sparlang`)  
**Design Posture:** Zero-Setup Visual Inspector, Notebook + Profiler + TUI

---

## 1. Role in the Spar Toolchain

`spar view` is the standalone visualization and inspection frontend shipped inside the `spar` toolchain binary. Because it consumes the binary `std/log` + `std/view` stream externally, compiled Spar programs stay tiny while developers get instant, zero-config visual debugging, notebook-style output, and performance profiling.

---

## 2. Attachment Modes

| Mode | Command Example | Transport |
| :--- | :--- | :--- |
| **Live Local Run** | `spar run --view pipeline.spar` | Spawns the binary connected via local Unix socket + shared memory (SHM) for zero-copy `Table`/`Tensor` previews. |
| **Attach to Running Process** | `spar view --pid 48210` | Connects to an already-running Spar binary's local trace socket on demand. |
| **Offline Replay** | `spar view run.spartrace` | Opens a recorded `.spartrace` file using its 64 KB chunk index for instant timeline scrubbing. |
| **Visual Testing** | `spar test --view` | Runs unit and `verify` suites, opening directly to failed assertions with side-by-side `view.diff` visuals. |
| **Remote Mesh Cluster** | `spar view --mesh spar.mesh.toml` | Streams live telemetry and stage topology from remote nodes over proposed `std/crypto/tls` *(shipped in `v0.9.5` as `std/tls` + `std/crypto`)* (ML-KEM + ML-DSA) QUIC. |

---

## 3. UI Modes: Native Inspector & Terminal TUI

`spar view` automatically adapts to the developer's environment:

1. **Interactive GUI Mode *(Default on Desktop)*:** Launches a lightweight native window (or local loopback webview with zero external network dependencies) featuring a three-pane layout:
   * **Left Pane:** Collapsible `view.section` outline (notebook table of contents) and `std/mesh` node selector.
   * **Center Pane:** Notebook-style vertical stream of sections, tables, tensor heatmaps, diffs, and Markdown notes.
   * **Bottom / Right Pane:** Synchronized nanosecond timeline showing call stacks, worker scheduling, channel backpressure, and streaming telemetry events.
2. **Terminal TUI Mode (`--tui` or automatic over SSH):** Renders collapsible sections, ASCII/Unicode table grids, sparklines, and call-stack trees directly in the terminal—ensuring full observability on headless Linux servers.

---

## 4. Built-In Visualizers

* **Notebook Section Cards:** Renders every `view.section(...)` as a clean card with execution duration, memory delta (Control Plane GC vs. Data Plane Arena), and nested child logs.
* **Call Stack & Concurrency Timeline:** Visualizes live and historical call stacks across all goroutines, highlighting channel stalls, lock contention, and compiler-fused SIMD loops.
* **Table & Quarantine Inspector:** Displays Arrow-backed `Table` samples with sortable columns, inline distribution histograms, and a one-click toggle to inspect rows routed to data-error quarantine tables.
* **Tensor Inspector:** Shows shape, dtype, NaN/Inf warnings, 1D sparklines, and interactive 2D heatmaps for embeddings, attention weights, or intermediate activations.
* **Visual Test Diffs:** On `spar test --view` failures, highlights exact row/column mismatches for `Table` assertions and element-wise error heatmaps for `Tensor` assertions alongside the failure call stack.

---

## 5. CLI Reference

```bash
# Run a program with live visual notebook & call-stack inspector
spar run --view pipeline.spar

# Run headless and record a seekable .spartrace file for later inspection
spar run --trace=dist/run.spartrace pipeline.spar

# Open a recorded trace in the GUI inspector
spar view dist/run.spartrace

# Open a recorded trace in Terminal TUI mode (ideal over SSH)
spar view --tui dist/run.spartrace

# Run tests and open visual diffs for any failures
spar test --view

# Attach to a live distributed std/mesh workflow
spar view --mesh spar.mesh.toml
```