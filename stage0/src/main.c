#define _POSIX_C_SOURCE 200809L
#include "neo.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static char *read_file_all(const char *path) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return NULL;
    fseek(fp, 0, SEEK_END);
    long sz = ftell(fp);
    if (sz < 0) { fclose(fp); return NULL; }
    rewind(fp);
    char *buf = (char *)malloc((size_t)sz + 1);
    if (!buf) { fclose(fp); return NULL; }
    size_t n = fread(buf, 1, (size_t)sz, fp);
    buf[n] = '\0';
    fclose(fp);
    return buf;
}

static void print_usage(void) {
    fprintf(stderr,
        "NeoLang Stage-0 Compiler (neo0 — Native AArch64 Linux ELF64)\n"
        "Usage:\n"
        "  neo0 build <file.neo> [-o <out>] [--sandbox] [--target=aarch64|x86_64]\n"
        "  neo0 run <file.neo>                        Compile natively and execute\n"
        "  neo0 test <file.neo>                       Compile and run all `example` blocks\n"
        "  neo0 check [--diag=json] <file.neo>        Type, effect, safety & contract check\n"
        "  neo0 inspect [--json] <file.neo>           Inspect auto-packed layouts & effects\n"
        "  neo0 ir <file.neo> [--out <file.ncir>]     Print NeoIR and optionally emit .ncir\n");
}

static int run_binary(const char *path) {
    pid_t pid = fork();
    if (pid == 0) {
        execl(path, path, (char *)NULL);
        _exit(127);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) return 1;
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    return 1;
}

int main(int argc, char **argv) {
    if (argc < 3) {
        print_usage();
        return 2;
    }

    const char *cmd = argv[1];
    const char *src_path = NULL;
    const char *out_path = NULL;
    const char *target_arch = "aarch64";
    bool json_mode = false;
    bool sandbox_mode = false;

    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--diag=json") == 0 || strcmp(argv[i], "--json") == 0) {
            json_mode = true;
        } else if (strcmp(argv[i], "--sandbox") == 0) {
            sandbox_mode = true;
        } else if (strncmp(argv[i], "--target=", 9) == 0) {
            target_arch = argv[i] + 9;
        } else if ((strcmp(argv[i], "-o") == 0 || strcmp(argv[i], "--out") == 0) && i + 1 < argc) {
            out_path = argv[++i];
        } else if (!src_path) {
            src_path = argv[i];
        }
    }

    if (!src_path) {
        print_usage();
        return 2;
    }

    char *src = read_file_all(src_path);
    if (!src) {
        fprintf(stderr, "error: cannot read '%s'\n", src_path);
        return 2;
    }

    Arena arena;
    arena_init(&arena);
    DiagList diags;
    diag_init(&diags, &arena);

    TokenList tokens;
    Program prog;
    bool ok = lex_source(&arena, &diags, src_path, src, &tokens);
    if (ok) ok = parse_program(&arena, &diags, src_path, &tokens, &prog);
    if (ok) ok = sema_analyze(&arena, &diags, &prog);

    if (!ok) {
        if (json_mode) diag_print_json(&diags, stdout);
        else diag_print_human(&diags, src, stderr);
        arena_free(&arena);
        free(src);
        return 1;
    }

    int exit_code = 0;

    if (strcmp(cmd, "check") == 0) {
        if (json_mode) {
            printf("{\"ok\":true,\"file\":\"%s\",\"proven_checks\":%u,\"runtime_checks\":%u}\n",
                   src_path, prog.total_proven_checks, prog.total_runtime_checks);
        } else {
            printf("OK %s (%u proven check(s), %u runtime guard(s))\n",
                   src_path, prog.total_proven_checks, prog.total_runtime_checks);
        }
    } else if (strcmp(cmd, "inspect") == 0) {
        if (json_mode) inspect_print_json(&prog, stdout);
        else inspect_print_human(&prog, stdout);
    } else if (strcmp(cmd, "ir") == 0) {
        IrModule ir;
        ir_lower(&arena, &prog, false, &ir);
        ir_optimize(&ir);
        if (out_path) {
            size_t nb = 0;
            if (!ir_write_ncir(&ir, out_path, &nb)) {
                fprintf(stderr, "error: failed to write '%s'\n", out_path);
                exit_code = 1;
            } else {
                printf("Wrote %s (%zu bytes)\n", out_path, nb);
            }
        } else {
            ir_print_human(&ir, stdout);
        }
    } else if (strcmp(cmd, "build") == 0) {
        const char *target = out_path ? out_path : "a.out";
        IrModule ir;
        ir_lower(&arena, &prog, false, &ir);
        ir_optimize(&ir);
        size_t fsz = 0;
        bool emit_ok = false;
        if (strcmp(target_arch, "x86_64") == 0) {
            emit_ok = codegen_x86_64_elf(&ir, target, &fsz);
        } else {
            emit_ok = codegen_aarch64_elf(&ir, target, sandbox_mode, &fsz);
        }
        if (!emit_ok) {
            fprintf(stderr, "error: failed to emit ELF64 binary '%s'\n", target);
            exit_code = 1;
        } else {
            printf("Built %s (%zu bytes, standalone %s Linux ELF64%s)\n",
                   target, fsz, target_arch, sandbox_mode ? ", seccomp-bpf sandboxed" : "");
        }
    } else if (strcmp(cmd, "run") == 0 || strcmp(cmd, "test") == 0) {
        bool test_mode = (strcmp(cmd, "test") == 0);
        if (test_mode && prog.example_count == 0) {
            printf("No `example` blocks found in %s.\n", src_path);
        } else {
            char tmp_path[128];
            snprintf(tmp_path, sizeof(tmp_path), "/tmp/neo0_run_%d", (int)getpid());
            IrModule ir;
            ir_lower(&arena, &prog, test_mode, &ir);
            ir_optimize(&ir);
            if (!codegen_aarch64_elf(&ir, tmp_path, sandbox_mode, NULL)) {
                fprintf(stderr, "error: codegen failed\n");
                exit_code = 1;
            } else {
                exit_code = run_binary(tmp_path);
                unlink(tmp_path);
            }
        }
    } else {
        fprintf(stderr, "error: unknown command '%s'\n", cmd);
        print_usage();
        exit_code = 2;
    }

    arena_free(&arena);
    free(src);
    return exit_code;
}
