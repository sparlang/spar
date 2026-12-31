# AI, Data Science & Distributed Mesh Track (6 Steps)

This progressive track takes you from **Arrow-compatible data tables** and **native Tensors** through **HNSW vector search**, **deterministic distributed AI mesh replay**, **post-quantum provenance**, and **zero-pixel `.spartrace` visual notebooks** — all in 100% pure Spar with zero C, zero LLVM, and kernel-enforced `--sandbox`.

Run every command below from the repository root.

## 6-Step Progressive Track

| Step | File | Focus | What You'll Build | Try It |
| :--- | :--- | :--- | :--- | :--- |
| **1** | [`01_data_table_and_quarantine.spar`](01_data_table_and_quarantine.spar) | Data Analysis | `std/table` Arrow validity bitmaps, two-tier `CsvQuarantine` dead-letter routing, fused filters, and group-by aggregations | `./bin/spar run --sandbox examples/ai_data/01_data_table_and_quarantine.spar` |
| **2** | [`02_tensors_and_linear_algebra.spar`](02_tensors_and_linear_algebra.spar) | Data Science | Native `Tensor` (`tensor_zeros`, Copy-on-Write `tensor_clone`, elementwise ops, `@` matmul, `tensor_free`) for normalization + linear projection | `./bin/spar run --sandbox examples/ai_data/02_tensors_and_linear_algebra.spar` |
| **3** | [`03_vector_search_hnsw.spar`](03_vector_search_hnsw.spar) | AI Retrieval (RAG) | `std/vec` `HnswIndex` backed by contiguous `Tensor` embeddings for top-K cosine similarity search | `./bin/spar run --sandbox examples/ai_data/03_vector_search_hnsw.spar` |
| **4** | [`05_distributed_ai_mesh.spar`](05_distributed_ai_mesh.spar) | Distributed AI Mesh | `std/mesh` SPMS v2 HMAC-SHA256 authenticated gradient sync, chunked model broadcast, and deterministic `MeshSimPipe` fault replay | `./bin/spar run --sandbox examples/ai_data/05_distributed_ai_mesh.spar`<br>`./bin/spar sim --seed=42 --sandbox examples/ai_data/05_distributed_ai_mesh.spar` |
| **5** | [`06_auditable_ai_pipeline.spar`](06_auditable_ai_pipeline.spar) | Auditable AI Pipeline | `@schema` + `tool fn`, compile-time anti-leak `Secret`, NIST FIPS 204 `ML-DSA-65` signed `.sparprov.json` provenance (`std/provenance`), and `.spartrace` visual notebook (`std/view`) | `./bin/spar run --sandbox examples/ai_data/06_auditable_ai_pipeline.spar`<br>`./bin/spar doc --schema --json examples/ai_data/06_auditable_ai_pipeline.spar`<br>`./bin/spar view --tui /tmp/spar_ai_demo_audit.spartrace` |
| **6** | [`07_trace_notebook_and_error_catalog.spar`](07_trace_notebook_and_error_catalog.spar) | Visual Notebook & Error Catalog | 5-section `.spartrace` notebook showcasing causal `try ... with` + `err_root`/`err_json` + LIFO `defer`, typed `choice` errors + `T?` fallbacks, CSV quarantine, Tensor drift diffs + DAG, and tamper/mesh fault recovery | `./bin/spar run --sandbox examples/ai_data/07_trace_notebook_and_error_catalog.spar`<br>`./bin/spar sim --seed=42 --fault-rate=200 --sandbox examples/ai_data/07_trace_notebook_and_error_catalog.spar`<br>`./bin/spar view --tui /tmp/spar_error_notebook.spartrace`<br>`./bin/spar view --html=/tmp/spar_error_notebook.html /tmp/spar_error_notebook.spartrace` |

## Inspect, Format & Replay Commands

```bash
# Check canonical formatting across all 6 examples
./bin/spar fmt --check examples/ai_data/0*.spar

# Export JSON Schema & tool definitions from Step 6
./bin/spar doc --schema --json examples/ai_data/06_auditable_ai_pipeline.spar

# Render Step 7's binary trace as TUI, structured JSON, or standalone HTML5 notebook
./bin/spar view --tui /tmp/spar_error_notebook.spartrace
./bin/spar view --json /tmp/spar_error_notebook.spartrace
./bin/spar view --html=/tmp/spar_error_notebook.html /tmp/spar_error_notebook.spartrace
```

> **Note:** Steps 5 and 6 write temporary demo artifacts exclusively under `/tmp/` (`/tmp/spar_ai_demo_*` and `/tmp/spar_error_notebook.*`) so your repository working tree stays clean.

## Related Guides

- **Core Language Tutorial (8 Steps):** [Learn Spar in 8 Steps](../learn/README.md)
- **More Runnable Examples:** [`examples/`](../)
- **Production Recipes:** [`guide/`](../../guide/) (`./bin/spar guide list`)
- **Technical Reference:** [Technical Deep Dive](../../docs/TECHNICAL_DEEP_DIVE.md) · [Architecture](../../docs/ARCHITECTURE.md)
