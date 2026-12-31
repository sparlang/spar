# Spar Standard Library Specification: `std/log` & `.spartrace` (v0.1 Draft)

**Package:** `std/log`  
**Recording Format:** `.spartrace` (seekable binary event stream)  
**Language:** Spar (`sparlang`)  
**Design Posture:** Non-Blocking, Binary-First, Zero-Copy Data-Plane References

---

## 1. Philosophy & Role

`std/log` is Spar's unified, high-throughput event and telemetry stream. Rather than maintaining separate systems for text logging, distributed tracing, profiling spans, and visual debugging, `std/log` unifies them into a single lock-free binary stream.

* **Never Stall Compute:** Tight numerical loops, SIMD kernels, and goroutine pipelines emit events in nanoseconds without blocking on stdout locks, disk I/O, or JSON serialization.
* **Zero-Copy Data-Plane Support:** Streaming a `Table` or `Tensor` locally passes a read-only Copy-on-Write (CoW) buffer reference rather than copying gigabytes or formatting numbers into strings.
* **Runtime-Configured Sinks:** Application code emits semantic events; deployment flags or `spar.toml` decide where those events go (terminal, `.spartrace` file, live `spar view`, or remote `std/mesh` collector).

---

## 2. Architecture: Lock-Free Ring Buffers & Sinks

1. **Per-Thread / Per-Worker Ring Buffers:** Every OS worker thread in Spar's scheduler owns a fixed-size, lock-free ring buffer. Goroutines write compact binary frames directly into their local worker's ring buffer with zero cross-thread contention.
2. **Background Collector Thread:** A dedicated, low-priority collector drains the ring buffers, orders frames by monotonic nanosecond timestamps (`u64`), and dispatches them to active sinks.
3. **Backpressure Policies:** Configurable per stream or sink:
   * `drop_oldest` *(default for high-frequency telemetry & live UI)* — Overwrites the oldest unread frames if a sink falls behind; compute never stalls.
   * `block` *(default for audit logs & deterministic `spar test` traces)* — Applies backpressure so zero events are lost.

### Pluggable Sinks

| Sink | Transport / Format | Primary Use Case |
| :--- | :--- | :--- |
| **Terminal Sink** | Human-readable structured text (ANSI color) or compact JSONL | Local CLI runs, container stdout. |
| **File Sink (`.spartrace`)** | Zstd-compressed, chunk-indexed binary recording | Post-mortem crash replay, timeline scrubbing, CI test artifacts. |
| **Live Viewer Sink** | Local Unix domain socket + POSIX shared memory (SHM) | Real-time attachment by `spar view` with zero-copy Data-Plane frames. |
| **Mesh / Telemetry Sink** | Proposed `std/crypto/tls` *(shipped in `v0.9.5` as `std/tls` + `std/crypto`)* (ML-KEM + ML-DSA) encrypted QUIC stream / OTLP export | Distributed `std/mesh` cluster observability and production monitoring. |

---

## 3. The `.spartrace` Binary Frame Protocol

Every event emitted by `std/log`—whether a text log, a call-stack span, a goroutine state change, or a `std/view` visual frame—shares a fixed **32-byte little-endian frame header**:

| Offset | Size | Type | Field | Description |
| :--- | :--- | :--- | :--- | :--- |
| `0x00` | 8 | `u64` | `timestamp_ns` | Monotonic nanosecond timestamp. |
| `0x08` | 8 | `u64` | `span_id` | Active lexical span / section ID (`0` if root). |
| `0x10` | 4 | `u32` | `goroutine_id` | Emitting goroutine ID from Spar's runtime scheduler. |
| `0x14` | 2 | `u16` | `frame_kind` | `0x01=Log`, `0x02=SpanEnter`, `0x03=SpanExit`, `0x04=Metric`, `0x05=Scheduler`, `0x10=ViewFrame`, `0x20=InferTrace`. |
| `0x16` | 1 | `u8` | `level` | `0=Trace`, `1=Debug`, `2=Info`, `3=Warn`, `4=Error`, `5=Fatal`. |
| `0x17` | 1 | `u8` | `flags` | Bit 0: `HAS_SHM_REF` (zero-copy Data-Plane handle), Bit 1: `COMPRESSED`. |
| `0x18` | 4 | `u32` | `payload_len` | Byte length of the immediately following typed payload. |
| `0x1C` | 4 | `u32` | `source_loc_id` | Interned index into the compile-time `(file, line, fn)` table. |

### Chunk Indexing for Timeline Scrubbing
When written to a `.spartrace` file, frames are grouped into **64 KB Zstd-compressed chunks** with a trailing seek index (`[chunk_start_ns, file_offset]`). This allows `spar view` to scrub backward and forward across multi-gigabyte traces instantaneously.

---

## 4. Public Spar API (`std/log`)

```spar
package log

type Level enum:
    Trace, Debug, Info, Warn, Error, Fatal

type Span struct:
    id u64

fn trace(msg string, fields ...Field)
fn debug(msg string, fields ...Field)
fn info(msg string, fields ...Field)
fn warn(msg string, fields ...Field)
fn err(msg string, fields ...Field)

# Timed lexical span (also emits call-stack frames)
fn span(name string, fields ...Field) -> Span
fn (s Span) end()

# High-frequency numeric telemetry
fn metric(name string, value f64, tags ...Field)
```

### Example Usage

```spar
import "std/log"

fn ingest_file(path string) -> error:
    defer log.span("ingest_file", path: path).end()

    df = load_parquet(path)?
    log.info("loaded parquet", rows: df.len(), cols: df.width())
    log.metric("ingest.rows", f64(df.len()))

    return nil
```

---

## 5. Compile-Time Optimization

* **Static Source Interning:** File names, line numbers, and format keys are interned into a read-only table at compile time so runtime frames only emit integer IDs.
* **Level Stripping:** `spar build --log-min=info` eliminates `log.trace` and `log.debug` call sites completely during AOT compilation, leaving zero branch overhead in hot loops.