#include "neo.h"
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

/* =========================================================================
 * Direct Native x86_64 Machine-Code + Standalone Linux ELF64 Emitter
 * Zero external assembler (as), zero linker (ld), zero libc!
 * ========================================================================= */

#define X64_BASE_VADDR 0x400000ULL
#define X64_HDR_SIZE   64u
#define X64_PHDR_SIZE  56u
#define X64_TEXT_OFF   0x100u

static void xcb_init(CodeBuf *b) {
    b->cap = 8192;
    b->len = 0;
    b->data = (uint8_t *)malloc(b->cap);
}
static void xcb_free(CodeBuf *b) { free(b->data); b->data = NULL; b->len = b->cap = 0; }
static void xcb_reserve(CodeBuf *b, size_t extra) {
    if (b->len + extra > b->cap) {
        size_t ncap = b->cap ? b->cap * 2 : 8192;
        while (ncap < b->len + extra) ncap *= 2;
        b->data = (uint8_t *)realloc(b->data, ncap);
        b->cap = ncap;
    }
}
static void xb1(CodeBuf *b, uint8_t v) { xcb_reserve(b, 1); b->data[b->len++] = v; }
static void xb2(CodeBuf *b, uint8_t a, uint8_t c) { xb1(b, a); xb1(b, c); }
static void xb3(CodeBuf *b, uint8_t a, uint8_t c, uint8_t d) { xb1(b, a); xb1(b, c); xb1(b, d); }
static void xb4(CodeBuf *b, uint8_t a, uint8_t c, uint8_t d, uint8_t e) { xb1(b, a); xb1(b, c); xb1(b, d); xb1(b, e); }
static void xu32(CodeBuf *b, uint32_t v) {
    xcb_reserve(b, 4);
    b->data[b->len++] = (uint8_t)(v & 0xFFu);
    b->data[b->len++] = (uint8_t)((v >> 8) & 0xFFu);
    b->data[b->len++] = (uint8_t)((v >> 16) & 0xFFu);
    b->data[b->len++] = (uint8_t)((v >> 24) & 0xFFu);
}
static void xu64(CodeBuf *b, uint64_t v) { xu32(b, (uint32_t)v); xu32(b, (uint32_t)(v >> 32)); }
static void xpatch32(CodeBuf *b, size_t off, uint32_t v) {
    b->data[off + 0] = (uint8_t)(v & 0xFFu);
    b->data[off + 1] = (uint8_t)((v >> 8) & 0xFFu);
    b->data[off + 2] = (uint8_t)((v >> 16) & 0xFFu);
    b->data[off + 3] = (uint8_t)((v >> 24) & 0xFFu);
}
static void xpatch64(CodeBuf *b, size_t off, uint64_t v) {
    xpatch32(b, off, (uint32_t)v);
    xpatch32(b, off + 4, (uint32_t)(v >> 32));
}
static void xbytes(CodeBuf *b, const void *src, size_t n) {
    xcb_reserve(b, n);
    memcpy(b->data + b->len, src, n);
    b->len += n;
}

/* x86_64 helpers: movabs r64, imm64; load/store [rbp - (v+1)*8] */
static void x_mov_imm64(CodeBuf *b, int reg, uint64_t imm) {
    xb2(b, (uint8_t)(0x48u | ((reg >= 8) ? 1u : 0u)), (uint8_t)(0xB8u + (reg & 7)));
    xu64(b, imm);
}
static void x_load_vreg(CodeBuf *b, int reg, int32_t v) {
    int32_t disp = -((v + 1) * 8);
    xb3(b, (uint8_t)(0x48u | ((reg >= 8) ? 4u : 0u)), 0x8Bu, (uint8_t)(0x85u | ((reg & 7) << 3)));
    xu32(b, (uint32_t)disp);
}
static void x_store_vreg(CodeBuf *b, int reg, int32_t v) {
    int32_t disp = -((v + 1) * 8);
    xb3(b, (uint8_t)(0x48u | ((reg >= 8) ? 4u : 0u)), 0x89u, (uint8_t)(0x85u | ((reg & 7) << 3)));
    xu32(b, (uint32_t)disp);
}

/* System V AMD64 ABI arg registers: rdi(7), rsi(6), rdx(2), rcx(1), r8(8), r9(9) */
static const int X64_ARG_REGS[6] = {7, 6, 2, 1, 8, 9};

typedef struct XCallPatch { size_t off; int32_t target; } XCallPatch;
typedef struct XStrPatch  { size_t off; uint32_t str_id; } XStrPatch;
typedef struct XBrPatch   { size_t off; int32_t label; } XBrPatch;

enum { XRT_PRINT_STR = -1, XRT_PRINT_INT = -2, XRT_PRINT_NL = -3, XRT_TRAP = -4 };

/* _rt_print_str(rdi = {ptr, len}) -> SYS_write(1, [rdi], [rdi+8]) */
static void emit_xrt_print_str(CodeBuf *b) {
    xb4(b, 0x48, 0x8B, 0x77, 0x00); /* mov rsi, [rdi+0] */
    xb4(b, 0x48, 0x8B, 0x57, 0x08); /* mov rdx, [rdi+8] */
    x_mov_imm64(b, 7, 1);           /* mov rdi, 1 (stdout) */
    x_mov_imm64(b, 0, 1);           /* mov rax, 1 (SYS_write) */
    xb2(b, 0x0F, 0x05);             /* syscall */
    xb1(b, 0xC3);                   /* ret */
}

/* _rt_print_nl() */
static void emit_xrt_print_nl(CodeBuf *b) {
    xb4(b, 0x48, 0x83, 0xEC, 0x10); /* sub rsp, 16 */
    xb4(b, 0xC6, 0x04, 0x24, 0x0A); /* mov byte [rsp], '\n' */
    x_mov_imm64(b, 7, 1);           /* rdi = 1 */
    xb3(b, 0x48, 0x89, 0xE6);       /* mov rsi, rsp */
    x_mov_imm64(b, 2, 1);           /* rdx = 1 */
    x_mov_imm64(b, 0, 1);           /* rax = SYS_write */
    xb2(b, 0x0F, 0x05);             /* syscall */
    xb4(b, 0x48, 0x83, 0xC4, 0x10); /* add rsp, 16 */
    xb1(b, 0xC3);
}

/* _rt_print_int(rdi = int64) — stack base-10 formatter */
static void emit_xrt_print_int(CodeBuf *b) {
    xb4(b, 0x48, 0x83, 0xEC, 0x30); /* sub rsp, 48 */
    xb3(b, 0x48, 0x89, 0xF8);       /* mov rax, rdi */
    x_mov_imm64(b, 8, 0);           /* r8 = is_neg */
    xb4(b, 0x48, 0x8D, 0x74, 0x24); xb1(b, 0x28); /* lea rsi, [rsp+40] */
    xb3(b, 0x4C, 0x89, 0xF1);       /* (use r9=end): mov r9, rsi -> 49 89 F1 */
    b->len -= 3;
    xb3(b, 0x49, 0x89, 0xF1);       /* mov r9, rsi */
    x_mov_imm64(b, 10, 10);         /* r10 = 10 */
    /* test rax, rax; jge non_neg */
    xb3(b, 0x48, 0x85, 0xC0);
    xb2(b, 0x0F, 0x8D); size_t j_ge = b->len; xu32(b, 0);
    x_mov_imm64(b, 8, 1);
    xb3(b, 0x48, 0xF7, 0xD8);       /* neg rax */
    xpatch32(b, j_ge, (uint32_t)(b->len - (j_ge + 4)));
    /* loop: xor rdx, rdx; div r10; add dl, '0'; dec rsi; mov [rsi], dl; test rax, rax; jnz loop */
    size_t l_loop = b->len;
    xb3(b, 0x48, 0x31, 0xD2);       /* xor rdx, rdx */
    xb3(b, 0x49, 0xF7, 0xF2);       /* div r10 */
    xb3(b, 0x80, 0xC2, 0x30);       /* add dl, '0' */
    xb3(b, 0x48, 0xFF, 0xCE);       /* dec rsi */
    xb2(b, 0x88, 0x16);             /* mov [rsi], dl */
    xb3(b, 0x48, 0x85, 0xC0);       /* test rax, rax */
    xb2(b, 0x0F, 0x85); xu32(b, (uint32_t)((int32_t)l_loop - (int32_t)(b->len + 4)));
    /* if neg -> prepend '-' */
    xb3(b, 0x4D, 0x85, 0xC0);       /* test r8, r8 */
    xb2(b, 0x0F, 0x84); size_t j_ns = b->len; xu32(b, 0);
    xb3(b, 0x48, 0xFF, 0xCE);       /* dec rsi */
    xb3(b, 0xC6, 0x06, 0x2D);       /* mov byte [rsi], '-' */
    xpatch32(b, j_ns, (uint32_t)(b->len - (j_ns + 4)));
    /* SYS_write(1, rsi, r9 - rsi) */
    xb3(b, 0x4C, 0x89, 0xCA);       /* mov rdx, r9 */
    xb3(b, 0x48, 0x29, 0xF2);       /* sub rdx, rsi */
    x_mov_imm64(b, 7, 1);
    x_mov_imm64(b, 0, 1);
    xb2(b, 0x0F, 0x05);
    xb4(b, 0x48, 0x83, 0xC4, 0x30);
    xb1(b, 0xC3);
}

/* _rt_trap(rdi = code) -> SYS_exit_group(rdi) */
static void emit_xrt_trap(CodeBuf *b) {
    x_mov_imm64(b, 0, 231); /* SYS_exit_group */
    xb2(b, 0x0F, 0x05);
}

bool codegen_x86_64_elf(const IrModule *mod, const char *out_path,
                        size_t *out_file_size) {
    CodeBuf code;
    xcb_init(&code);

    size_t *fn_offs = (size_t *)calloc(mod->fn_count, sizeof(size_t));
    XCallPatch *cpatches = (XCallPatch *)calloc(4096, sizeof(XCallPatch)); size_t cp_cnt = 0;
    XStrPatch  *spatches = (XStrPatch *)calloc(2048, sizeof(XStrPatch));   size_t sp_cnt = 0;

    /* _start: call entry_fn; mov rdi, rax; mov rax, 231; syscall */
    size_t start_off = code.len;
    xb1(&code, 0xE8);
    cpatches[cp_cnt++] = (XCallPatch){code.len, mod->entry_fn};
    xu32(&code, 0);
    xb3(&code, 0x48, 0x89, 0xC7); /* mov rdi, rax */
    x_mov_imm64(&code, 0, 231);   /* SYS_exit_group */
    xb2(&code, 0x0F, 0x05);

    size_t rt_pstr = code.len; emit_xrt_print_str(&code);
    size_t rt_pnl  = code.len; emit_xrt_print_nl(&code);
    size_t rt_pint = code.len; emit_xrt_print_int(&code);
    size_t rt_trap = code.len; emit_xrt_trap(&code);

    size_t *lbl_offs = (size_t *)calloc(4096, sizeof(size_t));
    XBrPatch *bpatches = (XBrPatch *)calloc(8192, sizeof(XBrPatch));

    for (size_t fi = 0; fi < mod->fn_count; fi++) {
        const IrFunc *F = &mod->funcs[fi];
        fn_offs[fi] = code.len;
        uint32_t frame = ((F->num_vregs * 8u + F->stack_bytes) + 15u) & ~15u;
        if (frame < 16u) frame = 16u;

        /* Prologue: push rbp; mov rbp, rsp; sub rsp, frame */
        xb1(&code, 0x55);
        xb3(&code, 0x48, 0x89, 0xE5);
        xb3(&code, 0x48, 0x81, 0xEC); xu32(&code, frame);

        for (uint32_t p = 0; p < F->param_count && p < 6; p++) {
            x_store_vreg(&code, X64_ARG_REGS[p], (int32_t)p);
        }

        memset(lbl_offs, 0, 4096 * sizeof(size_t));
        size_t bp_cnt = 0;

        for (size_t i = 0; i < F->inst_count; i++) {
            const IrInst *ins = &F->insts[i];
            switch (ins->op) {
                case IR_LABEL:
                    if (ins->imm >= 0 && ins->imm < 4096) lbl_offs[ins->imm] = code.len;
                    break;
                case IR_CONST_INT:
                    x_mov_imm64(&code, 0, (uint64_t)ins->imm);
                    x_store_vreg(&code, 0, ins->dst);
                    break;
                case IR_CONST_STR:
                    xb2(&code, 0x48, 0xB8); /* movabs rax, imm64 */
                    spatches[sp_cnt++] = (XStrPatch){code.len, (uint32_t)ins->imm};
                    xu64(&code, 0);
                    x_store_vreg(&code, 0, ins->dst);
                    break;
                case IR_COPY:
                    x_load_vreg(&code, 0, ins->src1);
                    x_store_vreg(&code, 0, ins->dst);
                    break;
                case IR_ADD_CHK:
                case IR_ADD_WRAP:
                    x_load_vreg(&code, 0, ins->src1);
                    x_load_vreg(&code, 1, ins->src2);
                    xb3(&code, 0x48, 0x01, 0xC8); /* add rax, rcx */
                    if (ins->op == IR_ADD_CHK) {
                        xb2(&code, 0x0F, 0x81); size_t j_ok = code.len; xu32(&code, 0); /* jno ok */
                        x_mov_imm64(&code, 7, 101);
                        xb1(&code, 0xE8); cpatches[cp_cnt++] = (XCallPatch){code.len, XRT_TRAP}; xu32(&code, 0);
                        xpatch32(&code, j_ok, (uint32_t)(code.len - (j_ok + 4)));
                    }
                    x_store_vreg(&code, 0, ins->dst);
                    break;
                case IR_SUB_CHK:
                case IR_SUB_WRAP:
                    x_load_vreg(&code, 0, ins->src1);
                    x_load_vreg(&code, 1, ins->src2);
                    xb3(&code, 0x48, 0x29, 0xC8); /* sub rax, rcx */
                    if (ins->op == IR_SUB_CHK) {
                        xb2(&code, 0x0F, 0x81); size_t j_ok = code.len; xu32(&code, 0);
                        x_mov_imm64(&code, 7, 101);
                        xb1(&code, 0xE8); cpatches[cp_cnt++] = (XCallPatch){code.len, XRT_TRAP}; xu32(&code, 0);
                        xpatch32(&code, j_ok, (uint32_t)(code.len - (j_ok + 4)));
                    }
                    x_store_vreg(&code, 0, ins->dst);
                    break;
                case IR_MUL_CHK:
                case IR_MUL_WRAP:
                    x_load_vreg(&code, 0, ins->src1);
                    x_load_vreg(&code, 1, ins->src2);
                    xb4(&code, 0x48, 0x0F, 0xAF, 0xC1); /* imul rax, rcx */
                    if (ins->op == IR_MUL_CHK) {
                        xb2(&code, 0x0F, 0x81); size_t j_ok = code.len; xu32(&code, 0);
                        x_mov_imm64(&code, 7, 101);
                        xb1(&code, 0xE8); cpatches[cp_cnt++] = (XCallPatch){code.len, XRT_TRAP}; xu32(&code, 0);
                        xpatch32(&code, j_ok, (uint32_t)(code.len - (j_ok + 4)));
                    }
                    x_store_vreg(&code, 0, ins->dst);
                    break;
                case IR_DIV_CHK:
                case IR_MOD_CHK:
                    x_load_vreg(&code, 0, ins->src1);
                    x_load_vreg(&code, 1, ins->src2);
                    xb3(&code, 0x48, 0x85, 0xC9); /* test rcx, rcx */
                    xb2(&code, 0x0F, 0x85); size_t j_ok = code.len; xu32(&code, 0);
                    x_mov_imm64(&code, 7, 102);
                    xb1(&code, 0xE8); cpatches[cp_cnt++] = (XCallPatch){code.len, XRT_TRAP}; xu32(&code, 0);
                    xpatch32(&code, j_ok, (uint32_t)(code.len - (j_ok + 4)));
                    xb2(&code, 0x48, 0x99);       /* cqo */
                    xb3(&code, 0x48, 0xF7, 0xF9); /* idiv rcx */
                    x_store_vreg(&code, (ins->op == IR_MOD_CHK) ? 2 : 0, ins->dst);
                    break;
                case IR_NEG:
                    x_load_vreg(&code, 0, ins->src1);
                    xb3(&code, 0x48, 0xF7, 0xD8);
                    x_store_vreg(&code, 0, ins->dst);
                    break;
                case IR_CMP_EQ: case IR_CMP_NE: case IR_CMP_LT:
                case IR_CMP_LE: case IR_CMP_GT: case IR_CMP_GE: {
                    x_load_vreg(&code, 0, ins->src1);
                    x_load_vreg(&code, 1, ins->src2);
                    xb3(&code, 0x48, 0x39, 0xC8); /* cmp rax, rcx */
                    uint8_t cc = (ins->op == IR_CMP_EQ) ? 0x94 : (ins->op == IR_CMP_NE) ? 0x95 :
                                 (ins->op == IR_CMP_LT) ? 0x9C : (ins->op == IR_CMP_LE) ? 0x9E :
                                 (ins->op == IR_CMP_GT) ? 0x9F : 0x9D;
                    xb3(&code, 0x0F, cc, 0xC0);       /* setcc al */
                    xb4(&code, 0x48, 0x0F, 0xB6, 0xC0); /* movzx rax, al */
                    x_store_vreg(&code, 0, ins->dst);
                    break;
                }
                case IR_CALL:
                    for (uint32_t a = 0; a < ins->arg_count && a < 6; a++) {
                        x_load_vreg(&code, X64_ARG_REGS[a], ins->args[a]);
                    }
                    xb1(&code, 0xE8);
                    cpatches[cp_cnt++] = (XCallPatch){code.len, (int32_t)ins->imm};
                    xu32(&code, 0);
                    if (ins->dst >= 0) x_store_vreg(&code, 0, ins->dst);
                    break;
                case IR_PRINT_STR:
                    x_load_vreg(&code, 7, ins->src1);
                    xb1(&code, 0xE8); cpatches[cp_cnt++] = (XCallPatch){code.len, XRT_PRINT_STR}; xu32(&code, 0);
                    break;
                case IR_PRINT_INT:
                    x_load_vreg(&code, 7, ins->src1);
                    xb1(&code, 0xE8); cpatches[cp_cnt++] = (XCallPatch){code.len, XRT_PRINT_INT}; xu32(&code, 0);
                    break;
                case IR_PRINT_NL:
                    xb1(&code, 0xE8); cpatches[cp_cnt++] = (XCallPatch){code.len, XRT_PRINT_NL}; xu32(&code, 0);
                    break;
                case IR_JMP:
                    xb1(&code, 0xE9);
                    bpatches[bp_cnt++] = (XBrPatch){code.len, (int32_t)ins->imm};
                    xu32(&code, 0);
                    break;
                case IR_JZ:
                    x_load_vreg(&code, 0, ins->src1);
                    xb3(&code, 0x48, 0x85, 0xC0);
                    xb2(&code, 0x0F, 0x84);
                    bpatches[bp_cnt++] = (XBrPatch){code.len, (int32_t)ins->imm};
                    xu32(&code, 0);
                    break;
                case IR_JNZ:
                    x_load_vreg(&code, 0, ins->src1);
                    xb3(&code, 0x48, 0x85, 0xC0);
                    xb2(&code, 0x0F, 0x85);
                    bpatches[bp_cnt++] = (XBrPatch){code.len, (int32_t)ins->imm};
                    xu32(&code, 0);
                    break;
                case IR_EXIT:
                    x_load_vreg(&code, 7, ins->src1);
                    x_mov_imm64(&code, 0, 231);
                    xb2(&code, 0x0F, 0x05);
                    break;
                case IR_RET:
                    if (ins->src1 >= 0) x_load_vreg(&code, 0, ins->src1);
                    xb3(&code, 0x48, 0x89, 0xEC); /* mov rsp, rbp */
                    xb1(&code, 0x5D);             /* pop rbp */
                    xb1(&code, 0xC3);             /* ret */
                    break;
                default:
                    break;
            }
        }

        for (size_t bp = 0; bp < bp_cnt; bp++) {
            int32_t rel = (int32_t)lbl_offs[bpatches[bp].label] - (int32_t)(bpatches[bp].off + 4);
            xpatch32(&code, bpatches[bp].off, (uint32_t)rel);
        }
    }

    for (size_t c = 0; c < cp_cnt; c++) {
        size_t tgt = 0;
        int32_t t = cpatches[c].target;
        if (t >= 0) tgt = fn_offs[t];
        else if (t == XRT_PRINT_STR) tgt = rt_pstr;
        else if (t == XRT_PRINT_INT) tgt = rt_pint;
        else if (t == XRT_PRINT_NL)  tgt = rt_pnl;
        else if (t == XRT_TRAP)      tgt = rt_trap;
        int32_t rel = (int32_t)tgt - (int32_t)(cpatches[c].off + 4);
        xpatch32(&code, cpatches[c].off, (uint32_t)rel);
    }

    /* Emit .rodata strings */
    while (code.len & 7u) xb1(&code, 0);
    uint64_t *saddrs = (uint64_t *)calloc(mod->str_count ? mod->str_count : 1, sizeof(uint64_t));
    for (size_t s = 0; s < mod->str_count; s++) {
        uint64_t dv = X64_BASE_VADDR + X64_TEXT_OFF + code.len;
        xbytes(&code, mod->strings[s].data, mod->strings[s].len);
        xb1(&code, 0);
        while (code.len & 7u) xb1(&code, 0);
        saddrs[s] = X64_BASE_VADDR + X64_TEXT_OFF + code.len;
        xu64(&code, dv);
        xu64(&code, mod->strings[s].len);
    }
    for (size_t p = 0; p < sp_cnt; p++) {
        xpatch64(&code, spatches[p].off, saddrs[spatches[p].str_id]);
    }

    /* Assemble standalone Linux ELF64 Executable (EM_X86_64 = 62, W^X RX) */
    uint64_t total_size = X64_TEXT_OFF + code.len;
    uint8_t hdr[X64_TEXT_OFF];
    memset(hdr, 0, sizeof(hdr));
    hdr[0] = 0x7F; hdr[1] = 'E'; hdr[2] = 'L'; hdr[3] = 'F';
    hdr[4] = 2; hdr[5] = 1; hdr[6] = 1; hdr[7] = 0;
    *(uint16_t *)(hdr + 16) = 2;    /* ET_EXEC */
    *(uint16_t *)(hdr + 18) = 62;   /* EM_X86_64 */
    *(uint32_t *)(hdr + 20) = 1;
    *(uint64_t *)(hdr + 24) = X64_BASE_VADDR + X64_TEXT_OFF + start_off;
    *(uint64_t *)(hdr + 32) = X64_HDR_SIZE;
    *(uint16_t *)(hdr + 52) = X64_HDR_SIZE;
    *(uint16_t *)(hdr + 54) = X64_PHDR_SIZE;
    *(uint16_t *)(hdr + 56) = 1;

    uint8_t *ph = hdr + X64_HDR_SIZE;
    *(uint32_t *)(ph + 0)  = 1;     /* PT_LOAD */
    *(uint32_t *)(ph + 4)  = 5;     /* PF_R | PF_X (strict W^X) */
    *(uint64_t *)(ph + 8)  = 0;
    *(uint64_t *)(ph + 16) = X64_BASE_VADDR;
    *(uint64_t *)(ph + 24) = X64_BASE_VADDR;
    *(uint64_t *)(ph + 32) = total_size;
    *(uint64_t *)(ph + 40) = total_size;
    *(uint64_t *)(ph + 48) = 0x1000ULL;

    FILE *fp = fopen(out_path, "wb");
    if (!fp) {
        free(saddrs); free(lbl_offs); free(bpatches); free(fn_offs);
        free(cpatches); free(spatches); xcb_free(&code);
        return false;
    }
    fwrite(hdr, 1, X64_TEXT_OFF, fp);
    fwrite(code.data, 1, code.len, fp);
    fclose(fp);
    chmod(out_path, 0755);
    if (out_file_size) *out_file_size = (size_t)total_size;

    free(saddrs); free(lbl_offs); free(bpatches); free(fn_offs);
    free(cpatches); free(spatches); xcb_free(&code);
    return true;
}
