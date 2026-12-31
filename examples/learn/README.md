# Learn Spar in 8 Steps

Welcome to Spar! This short, hands-on track walks through the core language from a 5-line Hello World up to memory arenas, kernel sandboxing, multi-core processing, and pure JSON — no external toolchain or setup needed.

Run every command below from the repository root.

## Progressive Learning Track

| Step | File | What You'll Learn | Try It |
| :--- | :--- | :--- | :--- |
| **1** | [`01_hello.spar`](01_hello.spar) | Minimal program structure and explicit `allow stdout` permissions | `./bin/spar run examples/learn/01_hello.spar` |
| **2** | [`02_variables_and_loops.spar`](02_variables_and_loops.spar) | Variables, numbers, strings, `if`/`elif`/`else`, `for i in 1..6`, and `{...}` interpolation | `./bin/spar run examples/learn/02_variables_and_loops.spar` |
| **3** | [`03_functions_and_tests.spar`](03_functions_and_tests.spar) | `fn`, `pure fn`, `given`/`ensure` contracts, and built-in `example` tests | `./bin/spar run examples/learn/03_functions_and_tests.spar`<br>`./bin/spar test examples/learn/03_functions_and_tests.spar` |
| **4** | [`04_lists_and_maps.spar`](04_lists_and_maps.spar) | Lists `[int]`, `push`, `for x in xs`, `{str: int}` maps, and `T?` optionals with `or` | `./bin/spar run examples/learn/04_lists_and_maps.spar` |
| **5** | [`05_records_and_ranges.spar`](05_records_and_ranges.spar) | `record` types, ranged fields (`50..90`), `check` invariants, and mutating methods | `./bin/spar run examples/learn/05_records_and_ranges.spar` |
| **6** | [`06_errors_and_choices.spar`](06_errors_and_choices.spar) | `choice` + exhaustive `match`, fallible `T ! str` functions (`fail`, `try ... with`, `catch`), and `defer` | `./bin/spar run examples/learn/06_errors_and_choices.spar` |
| **7** | [`07_arena_and_sandbox.spar`](07_arena_and_sandbox.spar) | Scoped `arena 65536 { ... }` memory reuse (`arena_used()`) and kernel-enforced `--sandbox` | `./bin/spar run --sandbox examples/learn/07_arena_and_sandbox.spar` |
| **8** | [`08_parallel_and_json.spar`](08_parallel_and_json.spar) | Multi-core `par_map` and pure `use std/json` encoding & decoding | `./bin/spar run examples/learn/08_parallel_and_json.spar` |

## Handy Next Commands

Once you've run through all 8 steps, try a few more built-in tools on these same files:

```bash
./bin/spar fmt --check examples/learn/0*.spar                    # Check canonical formatting
./bin/spar check --prove examples/learn/03_functions_and_tests.spar  # Verify contracts statically
./bin/spar repl                                                  # Experiment interactively
```

## Where to Go Next

- **More end-to-end programs:** Browse [`examples/`](../)
- **10 example recipes:** Explore [`guide/`](../../guide/) (`spar guide list`, or `./bin/spar guide list` on Linux ARM64)
- **Plain-English definitions:** Read the [Glossary](../../docs/GLOSSARY.md)
- **Full language reference:** Read the [Language Specification](../../docs/SPEC.md)
