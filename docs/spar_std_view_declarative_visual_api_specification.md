# Spar Standard Library Specification: `std/view` (v0.1 Draft)

**Package:** `std/view`  
**Transport:** `std/log` (`frame_kind = 0x10` ViewFrame)  
**Renderer:** `spar view` (external toolchain binary)  
**Language:** Spar (`sparlang`)  
**Design Posture:** Zero-GUI-Bloat, Declarative, Notebook-Ergonomic

---

## 1. Philosophy: Emit Semantics, Never Pixels

`std/view` gives any Spar program the ability to visualize its execution, data structures, call stacks, and model inference—without turning Spar into a web framework or linking GUI libraries into compiled binaries.

* **No Rendering Code in Your Binary:** `std/view` never draws windows, HTML, or GPU widgets. It simply serializes lightweight, typed visual frames onto the `std/log` stream.
* **Notebook-Style Structure from Plain `.spar` Files:** Using `view.section(...)`, developers get collapsible, notebook-style visual sections directly from clean, Git-friendly `.spar` source files—no `.ipynb` JSON artifacts required.
* **Zero-Overhead Production Builds:** When no viewer or `.spartrace` sink is attached, `view.*` calls short-circuit on a single atomic flag. Building with `spar build --release --strip-view` removes all `view.*` calls completely at compile time.

---

## 2. Core Visual Primitives

| Primitive | Purpose | Default Rendering in `spar view` |
| :--- | :--- | :--- |
| **`view.section(title, ...)`** | Groups all child logs, tables, tensors, and metrics within a lexical scope. Also emits a timed `std/log` span. | Collapsible notebook-style card with elapsed time and status badge. |
| **`view.table(title, df, opts)`** | Emits a zero-copy sample (or full Arrow IPC slice) of a `Table` along with column null/validity stats. | Scrollable columnar grid, per-column histograms, and a dedicated **Quarantine/Nulls** tab. |
| **`view.tensor(title, t, opts)`** | Emits shape, dtype, summary stats (`min`, `max`, `mean`, `std`, `nan_count`), and optional slice data. | Stat card + instant 1D sparkline, 2D heatmap, or distribution histogram. |
| **`view.stack(title)`** | Captures a snapshot of the current goroutine call stack and active channel states. | Interactive flame/call-stack tree linked to `.spar` source lines. |
| **`view.dag(title, nodes, edges)`** | Declares a lightweight directed graph (pipeline stages, `std/mesh` topology, or solver state). | Interactive node-edge diagram with live throughput/latency badges. |
| **`view.diff(title, expected, actual)`** | Compares two `Table`, `Tensor`, or `struct` values (heavily used in `spar test --view`). | Side-by-side table diff or element-wise tensor error-delta heatmap. |
| **`view.metric(name, val)`** | Streams a time-series scalar value scoped to the active section. | Live sparkline / line chart. |
| **`view.md(text)`** | Emits a Markdown explanation or summary note inside a section. | Rendered prose block (mirrors Markdown cells in notebooks). |

---

## 3. Automatic Runtime & AI Visuals

Even without explicit `view.*` calls, `std/view` hooks into Spar's runtime when tracing is enabled (`--view` or `--trace`):

* **Call Stack & Scheduler Frames:** Automatically records function spans, worker lifecycles, channel queue depth/backpressure, and fused SIMD kernel dispatches.
* **`std/mesh` Topology:** Automatically reports stage placement across machines and inter-node channel throughput.

---

## 4. Public Spar API (`std/view`)

```spar
package view

type Section struct:
    span_id u64

type TableOpts struct:
    sample  u32  = 100   # Max rows to stream (0 = full table)
    stats   bool = true  # Include per-column min/max/null counts

type TensorOpts struct:
    heatmap bool = true  # Emit downsampled 2D slice for visual heatmap
    check_nan bool = true

fn section(title string, fields ...Field) -> Section
fn (s Section) end()

fn table(title string, df Table, opts ...TableOpts)
fn tensor[T](title string, t Tensor[T], opts ...TensorOpts)
fn stack(title string)
fn diff[T](title string, expected T, actual T)
fn metric(name string, value f64)
fn md(markdown string)
```

### Example: Plain `.spar` File as an Interactive Visual Pipeline

```spar
import "std/log"
import "std/view"

fn run_pipeline(path string) -> error:
    # Acts as both a collapsible notebook section and a timed call-stack span
    defer view.section("Ingest & Normalize", path: path).end()

    df = load_parquet(path)?
    view.table("Raw Input", df, TableOpts{sample: 100})

    clean, bad = df.validate(strict: false)
    if bad.len() > 0:
        log.warn("quarantined malformed rows", count: bad.len())
        view.table("Quarantined Rows", bad)

    emb = embed_batch(clean)?
    view.tensor("Batch Embeddings", emb)
    return nil
```

---

## 5. Compile-Time Stripping

To guarantee zero binary size or runtime overhead in stripped production builds:

```bash
# Strips all std/view calls into dead code during AOT compilation
spar build --release --strip-view
```