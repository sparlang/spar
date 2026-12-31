SHELL := /usr/bin/env bash
.DEFAULT_GOAL := help

HOST_OS := $(shell uname -s)
HOST_ARCH := $(shell uname -m)
DEFAULT_SPAR := $(if $(filter Linux-aarch64 Linux-arm64,$(HOST_OS)-$(HOST_ARCH)),$(CURDIR)/bin/spar,$(or $(shell command -v spar 2>/dev/null),$(CURDIR)/bin/spar))
SPAR ?= $(if $(SPAR_BIN),$(SPAR_BIN),$(DEFAULT_SPAR))
SPAR_ABS = $(shell p="$$(command -v "$(SPAR)" 2>/dev/null || printf '%s' "$(SPAR)")"; d="$$(dirname "$$p")"; [ -d "$$d" ] && printf '%s/%s' "$$(cd "$$d" && pwd)" "$$(basename "$$p")" || printf '%s' "$$p")
STAGE1_SRC := stage1/spar1.spar

.PHONY: help sync test test-spar test-spar-only test-quick check-principles check-principles-spar bootstrap verify-bootstrap seeds spar-ci bench bench-stdlib bench-ai bench-standard ergonomics fmt-check llm-context llm-context-check playground playground-demos playground-compiler playground-check

help: ## Show available developer commands
	@echo "Spar Developer Commands"
	@echo "======================="
	@echo ""
	@echo "  make help              Show this command reference"
	@echo "  make sync              Pull/rebase origin/dev (or SYNC_BASE=main) and bootstrap native compiler"
	@echo "  make check-principles  Run fast (~2s) engineering principles & invariant gate"
	@echo "  make test              Run all comprehensive test suites"
	@echo "  make test-spar         Run all comprehensive test suites via pure-SparLang runner (tests/spar_test_runner.spar)"
	@echo "  make test-spar-only    Run native pure-SparLang test suites only (~50ms, zero Python)"
	@echo "  make test-quick        Run core regression + cross-platform matrix suites"
	@echo "  make bootstrap         3-stage fixed-point self-hosted build & atomic install (bin/spar on Linux ARM64; host seed elsewhere)"
	@echo "  make verify-bootstrap  Verify 3-stage fixed point WITHOUT modifying bin/spar (recommended for visitors/PRs)"
	@echo "  make seeds             Cross-compile x86_64, macOS ARM64, Windows x86_64 & Windows ARM64 seeds"
	@echo "  make spar-ci           Build standalone zero-C spar-ci runner -> bin/spar-ci & run KAT"
	@echo "  make fmt-check         Verify canonical formatting on reference examples"
	@echo "  make llm-context       Regenerate & verify compiler-backed LLM context + Agent Skill"
	@echo "  make playground        Build & verify Wasm playground demos + spar2_web.wasm (pure SparLang)"
	@echo "  make bench             Run the reproducible 7-language benchmark suite"
	@echo "  make bench-stdlib      Run the 5-language stdlib benchmark suite (math, stats, time, regex, csv, router)"
	@echo "  make bench-ai          Run the 6-runtime AI/ML benchmark suite (Tensor, std/vec, std/ml)"
	@echo "  make bench-standard    Run the 10-workload industry-standard suite (CLBG, kostya, Sharkbench, TechEmpower, TCP Proxy)"
	@echo "  make ergonomics        Run the 6-language readability & live 12-case footgun scorecard"
	@echo ""

check-principles: ## Verify core Spar engineering principles (~2s)
	@SPAR_BIN="$(SPAR_ABS)" bash scripts/check_principles.sh

check-principles-spar: ## Verify core Spar engineering principles via pure-SparLang verifier (~70ms, zero Python/Perl/Bash)
	@set -euo pipefail; \
	TMP_BIN="$$(mktemp "$${TMPDIR:-/tmp}/spar_principles_XXXXXX")"; \
	TMP_TST="$$(mktemp "$${TMPDIR:-/tmp}/spar_principles_test_XXXXXX")"; \
	trap 'rm -f "$$TMP_BIN" "$$TMP_TST"' EXIT; \
	$(SPAR) build tools/spar_principles.spar -o "$$TMP_BIN" && chmod +x "$$TMP_BIN"; \
	SPAR_BIN="$(SPAR_ABS)" "$$TMP_BIN"; \
	$(SPAR) build tests/test_spar_principles.spar -o "$$TMP_TST" && chmod +x "$$TMP_TST"; \
	SPAR_BIN="$(SPAR_ABS)" "$$TMP_TST"

test: ## Run all comprehensive test suites
	SPAR_BIN="$(SPAR_ABS)" python3 tests/run_all_comprehensive.py

test-spar: ## Run all comprehensive suites via pure-SparLang unified runner (tests/spar_test_runner.spar)
	@set -euo pipefail; \
	TMP_BIN="$$(mktemp "$${TMPDIR:-/tmp}/spar_test_runner_XXXXXX")"; \
	trap 'rm -f "$$TMP_BIN"' EXIT; \
	SPAR_RES="$$(command -v "$(SPAR)" 2>/dev/null || printf '%s' "$(SPAR)")"; \
	SPAR_ABS="$$(cd "$$(dirname "$$SPAR_RES")" && pwd)/$$(basename "$$SPAR_RES")"; \
	$(SPAR) build tests/spar_test_runner.spar -o "$$TMP_BIN" && chmod +x "$$TMP_BIN"; \
	"$$TMP_BIN" --quiet --root="$(CURDIR)" --spar="$$SPAR_ABS"

test-spar-only: ## Run native pure-SparLang test suites only (~50ms, zero Python)
	@set -euo pipefail; \
	TMP_BIN="$$(mktemp "$${TMPDIR:-/tmp}/spar_test_runner_XXXXXX")"; \
	trap 'rm -f "$$TMP_BIN"' EXIT; \
	SPAR_RES="$$(command -v "$(SPAR)" 2>/dev/null || printf '%s' "$(SPAR)")"; \
	SPAR_ABS="$$(cd "$$(dirname "$$SPAR_RES")" && pwd)/$$(basename "$$SPAR_RES")"; \
	$(SPAR) build tests/spar_test_runner.spar -o "$$TMP_BIN" && chmod +x "$$TMP_BIN"; \
	"$$TMP_BIN" --spar-only --quiet --root="$(CURDIR)" --spar="$$SPAR_ABS"

test-quick: ## Run core regression tests and cross-platform matrix
	SPAR_BIN="$(SPAR_ABS)" python3 tests/run_tests.py && SPAR_BIN="$(SPAR_ABS)" python3 tests/test_cross_platform_matrix.py

bootstrap: ## Run 3-stage fixed-point self-hosted build and atomically install bin/spar
	@set -euo pipefail; \
	HOST_OS="$$(uname -s)"; \
	HOST_ARCH="$$(uname -m)"; \
	TARGET_FLAG=""; \
	INSTALL_TARGET="bin/spar"; \
	if [[ "$$HOST_OS" == "Linux" && ( "$$HOST_ARCH" == "aarch64" || "$$HOST_ARCH" == "arm64" ) ]]; then \
		TARGET_FLAG=""; \
		INSTALL_TARGET="bin/spar"; \
	elif [[ "$$HOST_OS" == "Linux" && "$$HOST_ARCH" == "x86_64" ]]; then \
		TARGET_FLAG="--target=x86_64"; \
		INSTALL_TARGET="bin/spar-x86_64"; \
	elif [[ "$$HOST_OS" == "Darwin" && "$$HOST_ARCH" == "arm64" ]]; then \
		TARGET_FLAG="--target=macos-arm64"; \
		INSTALL_TARGET="bin/spar-macos-arm64"; \
	else \
		echo "[ERROR] Unsupported host for native bootstrap: $$HOST_OS $$HOST_ARCH" >&2; \
		exit 1; \
	fi; \
	sha256_file() { \
		if [[ "$$HOST_OS" == "Darwin" ]]; then \
			shasum -a 256 "$$1" | awk '{print $$1}'; \
		else \
			sha256sum "$$1" | awk '{print $$1}'; \
		fi; \
	}; \
	TMP_DIR="$$(mktemp -d "$${TMPDIR:-/tmp}/spar_bootstrap_XXXXXX")"; \
	TMP_INSTALL="$${INSTALL_TARGET}.tmp.$$$$"; \
	trap 'rm -f "$$TMP_INSTALL"; rm -rf "$$TMP_DIR"' EXIT; \
	S1="$$TMP_DIR/stage1"; \
	S2="$$TMP_DIR/stage2"; \
	S3="$$TMP_DIR/stage3"; \
	echo "[bootstrap] Host: $$HOST_OS $$HOST_ARCH (target: $${TARGET_FLAG:-default-aarch64})"; \
	$(SPAR) build $(STAGE1_SRC) $$TARGET_FLAG -o "$$S1" && chmod +x "$$S1"; \
	"$$S1" build $(STAGE1_SRC) $$TARGET_FLAG -o "$$S2" && chmod +x "$$S2"; \
	"$$S2" build $(STAGE1_SRC) $$TARGET_FLAG -o "$$S3" && chmod +x "$$S3"; \
	H1="$$(sha256_file "$$S1")"; \
	H2="$$(sha256_file "$$S2")"; \
	H3="$$(sha256_file "$$S3")"; \
	echo "[bootstrap] stage1 sha256: $$H1"; \
	echo "[bootstrap] stage2 sha256: $$H2"; \
	echo "[bootstrap] stage3 sha256: $$H3"; \
	INSTALL_SRC="$$S3"; \
	FINAL_HASH="$$H3"; \
	if [[ "$$H1" == "$$H2" && "$$H2" == "$$H3" ]]; then \
		echo "[bootstrap] PASS: exact 3-stage fixed point (stage1 == stage2 == stage3)"; \
	elif [[ "$$H2" == "$$H3" ]]; then \
		echo "[bootstrap] Codegen changed relative to previous bin/spar; running stage4 confirmation..."; \
		S4="$$TMP_DIR/stage4"; \
		"$$S3" build $(STAGE1_SRC) $$TARGET_FLAG -o "$$S4" && chmod +x "$$S4"; \
		H4="$$(sha256_file "$$S4")"; \
		echo "[bootstrap] stage4 sha256: $$H4"; \
		if [[ "$$H2" != "$$H4" ]]; then \
			echo "[ERROR] Bootstrap fixed point FAILED (stage2 != stage4)! bin/spar left untouched." >&2; \
			exit 1; \
		fi; \
		INSTALL_SRC="$$S4"; \
		FINAL_HASH="$$H4"; \
		echo "[bootstrap] PASS: exact 3-stage fixed point (stage2 == stage3 == stage4)"; \
	else \
		echo "[ERROR] 3-stage bootstrap fixed point FAILED! Hashes diverge; bin/spar left untouched." >&2; \
		exit 1; \
	fi; \
	mkdir -p bin && cp "$$INSTALL_SRC" "$$TMP_INSTALL" && chmod +x "$$TMP_INSTALL" && mv -f "$$TMP_INSTALL" "$$INSTALL_TARGET"; \
	echo "[bootstrap] Atomically installed $$INSTALL_TARGET (sha256=$$FINAL_HASH)"

verify-bootstrap: ## Verify 3-stage exact fixed point WITHOUT overwriting bin/spar
	@set -euo pipefail; \
	HOST_OS="$$(uname -s)"; \
	HOST_ARCH="$$(uname -m)"; \
	TARGET_FLAG=""; \
	if [[ "$$HOST_OS" == "Linux" && ( "$$HOST_ARCH" == "aarch64" || "$$HOST_ARCH" == "arm64" ) ]]; then \
		TARGET_FLAG=""; \
	elif [[ "$$HOST_OS" == "Linux" && "$$HOST_ARCH" == "x86_64" ]]; then \
		TARGET_FLAG="--target=x86_64"; \
	elif [[ "$$HOST_OS" == "Darwin" && "$$HOST_ARCH" == "arm64" ]]; then \
		TARGET_FLAG="--target=macos-arm64"; \
	else \
		echo "[ERROR] Unsupported host for verify-bootstrap: $$HOST_OS $$HOST_ARCH" >&2; \
		exit 1; \
	fi; \
	sha256_file() { \
		if [[ "$$HOST_OS" == "Darwin" ]]; then \
			shasum -a 256 "$$1" | awk '{print $$1}'; \
		else \
			sha256sum "$$1" | awk '{print $$1}'; \
		fi; \
	}; \
	TMP_DIR="$$(mktemp -d "$${TMPDIR:-/tmp}/spar_verify_boot_XXXXXX")"; \
	trap 'rm -rf "$$TMP_DIR"' EXIT; \
	S1="$$TMP_DIR/stage1"; \
	S2="$$TMP_DIR/stage2"; \
	S3="$$TMP_DIR/stage3"; \
	H0="$$(sha256_file "$(SPAR)")"; \
	echo "[verify-bootstrap] Host: $$HOST_OS $$HOST_ARCH (target: $${TARGET_FLAG:-default-aarch64})"; \
	$(SPAR) build $(STAGE1_SRC) $$TARGET_FLAG -o "$$S1" && chmod +x "$$S1"; \
	"$$S1" build $(STAGE1_SRC) $$TARGET_FLAG -o "$$S2" && chmod +x "$$S2"; \
	"$$S2" build $(STAGE1_SRC) $$TARGET_FLAG -o "$$S3" && chmod +x "$$S3"; \
	H1="$$(sha256_file "$$S1")"; \
	H2="$$(sha256_file "$$S2")"; \
	H3="$$(sha256_file "$$S3")"; \
	echo "[verify-bootstrap] $(SPAR) sha256: $$H0"; \
	echo "[verify-bootstrap] stage1   sha256: $$H1"; \
	echo "[verify-bootstrap] stage2   sha256: $$H2"; \
	echo "[verify-bootstrap] stage3   sha256: $$H3"; \
	if [[ "$$H1" == "$$H2" && "$$H2" == "$$H3" && "$$H3" == "$$H0" ]]; then \
		echo "[verify-bootstrap] PASS: exact 3-stage fixed point (stage1 == stage2 == stage3 == $(SPAR))"; \
	elif [[ "$$H2" == "$$H3" ]] && command -v git >/dev/null 2>&1 && [[ -n "$$(git status --porcelain stage1/ 2>/dev/null || true)" ]]; then \
		echo "[verify-bootstrap] PASS: stage2 == stage3 fixed point verified for modified stage1/ (run 'make bootstrap' on Linux ARM64 to update tracked bin/spar)"; \
	else \
		echo "[ERROR] 3-stage fixed-point verification FAILED!" >&2; \
		exit 1; \
	fi

seeds: ## Build cross-platform bootstrap seeds (x86_64 Linux, macOS ARM64, Windows x86_64 & ARM64 PE32+)
	@set -euo pipefail; \
	mkdir -p bin; \
	$(SPAR) build $(STAGE1_SRC) --target=x86_64 -o bin/spar-x86_64 && chmod +x bin/spar-x86_64; \
	$(SPAR) build $(STAGE1_SRC) --target=macos-arm64 -o bin/spar-macos-arm64 && chmod +x bin/spar-macos-arm64; \
	$(SPAR) build $(STAGE1_SRC) --target=windows-x86_64 -o bin/spar-windows-x86_64.exe; \
	$(SPAR) build $(STAGE1_SRC) --target=windows-arm64 -o bin/spar-windows-arm64.exe; \
	echo "[seeds] Built bin/spar-x86_64, bin/spar-macos-arm64, bin/spar-windows-x86_64.exe, and bin/spar-windows-arm64.exe"

spar-ci: ## Build standalone zero-C spar-ci fleet runner (outside bin/spar) and verify KAT
	@set -euo pipefail; \
	mkdir -p bin; \
	$(SPAR) build tools/spar_ci.spar -o bin/spar-ci && chmod +x bin/spar-ci; \
	./bin/spar-ci kat

bench: ## Run the reproducible 7-language benchmark suite
	python3 benchmarks/site_bench/run_all.py

bench-stdlib: ## Run the 5-language stdlib benchmark suite (SparLang vs Rust, Go, C, Python)
	python3 benchmarks/run_stdlib_bench.py --runs 5

bench-ai: ## Run the 6-runtime AI/ML benchmark suite (SparLang vs Rust, Go, C, NumPy, Python)
	python3 benchmarks/run_ai_ml_bench.py --runs 5

bench-standard: ## Run the 10-workload industry-standard suite (CLBG, kostya, Sharkbench, TechEmpower HTTP, TCP Proxy)
	python3 benchmarks/run_standard_bench.py --runs 5

ergonomics: ## Run the 6-language readability & live 12-case footgun scorecard
	python3 benchmarks/ergonomics/score_readability.py

fmt-check: ## Check canonical formatting on reference examples
	$(SPAR) fmt --check examples/hello.spar
	$(SPAR) fmt --check examples/algorithms.spar

llm-context: ## Regenerate and verify compiler-backed LLM context & Agent Skill files
	@set -eu; \
	TMP_DIR="$$(mktemp -d "$${TMPDIR:-/tmp}/spar_llm_ctx_XXXXXX")"; \
	trap 'rm -rf "$$TMP_DIR"' EXIT; \
	EXT=""; case "$$(uname -s)" in MINGW*|MSYS*|CYGWIN*) EXT=".exe" ;; esac; \
	TMP_BIN="$$TMP_DIR/spar_llm_context$$EXT"; \
	$(SPAR) build --sandbox tools/spar_llm_context.spar -o "$$TMP_BIN" && chmod +x "$$TMP_BIN"; \
	SPAR_BIN="$(SPAR)" "$$TMP_BIN" --verify-snippets

llm-context-check: ## Verify LLM context & Agent Skill files have zero drift from live compiler
	@set -eu; \
	TMP_DIR="$$(mktemp -d "$${TMPDIR:-/tmp}/spar_llm_ctx_XXXXXX")"; \
	trap 'rm -rf "$$TMP_DIR"' EXIT; \
	EXT=""; case "$$(uname -s)" in MINGW*|MSYS*|CYGWIN*) EXT=".exe" ;; esac; \
	TMP_BIN="$$TMP_DIR/spar_llm_context$$EXT"; \
	$(SPAR) build --sandbox tools/spar_llm_context.spar -o "$$TMP_BIN" && chmod +x "$$TMP_BIN"; \
	SPAR_BIN="$(SPAR)" "$$TMP_BIN" --check

define RUN_PLAYGROUND_BUILDER
	@set -euo pipefail; \
	BASE_TMP="$${TMPDIR:-$${TEMP:-/tmp}}"; \
	BASE_TMP="$${BASE_TMP%/}"; \
	TMP_DIR="$$(mktemp -d "$$BASE_TMP/spar_playground_XXXXXX")"; \
	trap 'rm -rf "$$TMP_DIR"' EXIT; \
	EXT=""; case "$$(uname -s)" in MINGW*|MSYS*|CYGWIN*) EXT=".exe" ;; esac; \
	TMP_BIN="$$TMP_DIR/build_playground$$EXT"; \
	BUILD_OUT="$$TMP_BIN"; \
	SPAR_ENV="$(SPAR)"; \
	if command -v cygpath >/dev/null 2>&1; then \
		BUILD_OUT="$$(cygpath -w "$$TMP_BIN")"; \
		SPAR_ENV="$$(cygpath -w "$(SPAR)")"; \
	fi; \
	"$(SPAR)" build playground/build_playground.spar -o "$$BUILD_OUT" && chmod +x "$$TMP_BIN"; \
	SPAR_BIN="$$SPAR_ENV" "$$TMP_BIN" $(1)
endef

playground: ## Build & verify Wasm playground demos + spar2_web.wasm using pure-SparLang build_playground.spar
	$(call RUN_PLAYGROUND_BUILDER,--all)

playground-demos: ## Build & verify the 3 pure 0-allow Wasm playground demos
	$(call RUN_PLAYGROUND_BUILDER,--demos)

playground-compiler: ## Build & verify the 0-import browser compiler (playground/dist/spar2_web.wasm)
	$(call RUN_PLAYGROUND_BUILDER,--compiler)

playground-check: ## Verify playground/dist/*.wasm artifacts match freshly built output byte-for-byte
	$(call RUN_PLAYGROUND_BUILDER,--all --check)

SYNC_BASE ?= dev

sync: ## Sync with origin/dev (or SYNC_BASE=main) and refresh native compiler if on Linux ARM64
	@set -euo pipefail; \
	git fetch origin; \
	git pull --rebase origin $(SYNC_BASE); \
	HOST_OS="$$(uname -s)"; \
	HOST_ARCH="$$(uname -m)"; \
	if [[ "$$HOST_OS" == "Linux" && ( "$$HOST_ARCH" == "aarch64" || "$$HOST_ARCH" == "arm64" ) ]]; then \
		$(MAKE) bootstrap; \
	else \
		echo "[sync] Rebased onto origin/$(SYNC_BASE) (non-ARM64 host: $$HOST_OS $$HOST_ARCH)."; \
		echo "[sync] Do NOT commit bin/spar from this host; rebuild your local native seed via scripts/bootstrap_*.sh."; \
	fi
