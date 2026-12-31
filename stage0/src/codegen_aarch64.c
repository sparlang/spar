#include "neo.h"
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

/* =========================================================================
 * Direct Native AArch64 Machine-Code + Standalone Linux ELF64 Emitter
 * Zero external assembler (as), zero external linker (ld), zero libc!
 * ========================================================================= */

#define ELF_BASE_VADDR 0x400000ULL
#define ELF_HDR_SIZE   64u
#define ELF_PHDR_SIZE  56u
#define ELF_TEXT_OFF   0x100u  /* Code starts cleanly right after ELF + 1 Phdr */

static void cb_init(CodeBuf *b) {
    b->cap = 8192;
    b->len = 0;
    b->data = (uint8_t *)malloc(b->cap);
}

static void cb_free(CodeBuf *b) {
    free(b->data);
    b->data = NULL;
    b->len = b->cap = 0;
}

static void cb_reserve(CodeBuf *b, size_t extra) {
    if (b->len + extra > b->cap) {
        size_t ncap = b->cap ? b->cap * 2 : 8192;
        while (ncap < b->len + extra) ncap *= 2;
        b->data = (uint8_t *)realloc(b->data, ncap);
        b->cap = ncap;
    }
}

static void emit32(CodeBuf *b, uint32_t insn) {
    cb_reserve(b, 4);
    b->data[b->len + 0] = (uint8_t)(insn & 0xFFu);
    b->data[b->len + 1] = (uint8_t)((insn >> 8) & 0xFFu);
    b->data[b->len + 2] = (uint8_t)((insn >> 16) & 0xFFu);
    b->data[b->len + 3] = (uint8_t)((insn >> 24) & 0xFFu);
    b->len += 4;
}

static void patch32(CodeBuf *b, size_t off, uint32_t insn) {
    b->data[off + 0] = (uint8_t)(insn & 0xFFu);
    b->data[off + 1] = (uint8_t)((insn >> 8) & 0xFFu);
    b->data[off + 2] = (uint8_t)((insn >> 16) & 0xFFu);
    b->data[off + 3] = (uint8_t)((insn >> 24) & 0xFFu);
}

static void emit_bytes(CodeBuf *b, const void *src, size_t n) {
    cb_reserve(b, n);
    memcpy(b->data + b->len, src, n);
    b->len += n;
}

static void emit_u64(CodeBuf *b, uint64_t v) {
    uint8_t tmp[8];
    for (int i = 0; i < 8; i++) tmp[i] = (uint8_t)((v >> (i * 8)) & 0xFFu);
    emit_bytes(b, tmp, 8);
}

/* =========================================================================
 * AArch64 Instruction Encoders (ARMv8-A 64-bit)
 * ========================================================================= */

enum {
    COND_EQ = 0, COND_NE = 1, COND_HS = 2, COND_LO = 3,
    COND_VS = 6, COND_VC = 7, COND_HI = 8, COND_LS = 9,
    COND_GE = 10, COND_LT = 11, COND_GT = 12, COND_LE = 13
};

static uint32_t a64_movz(int rd, uint16_t imm, int hw) {
    return 0xD2800000u | ((uint32_t)hw << 21) | ((uint32_t)imm << 5) | (uint32_t)rd;
}
static uint32_t a64_movk(int rd, uint16_t imm, int hw) {
    return 0xF2800000u | ((uint32_t)hw << 21) | ((uint32_t)imm << 5) | (uint32_t)rd;
}
static uint32_t a64_movn(int rd, uint16_t imm, int hw) {
    return 0x92800000u | ((uint32_t)hw << 21) | ((uint32_t)imm << 5) | (uint32_t)rd;
}
static void emit_mov_imm64(CodeBuf *b, int rd, uint64_t val) {
    if (val <= 0xFFFFULL) {
        emit32(b, a64_movz(rd, (uint16_t)val, 0));
        return;
    }
    if ((int64_t)val < 0 && (int64_t)val >= -65536LL) {
        emit32(b, a64_movn(rd, (uint16_t)(~val), 0));
        return;
    }
    emit32(b, a64_movz(rd, (uint16_t)(val & 0xFFFFu), 0));
    if ((val >> 16) & 0xFFFFu) emit32(b, a64_movk(rd, (uint16_t)((val >> 16) & 0xFFFFu), 1));
    if ((val >> 32) & 0xFFFFu) emit32(b, a64_movk(rd, (uint16_t)((val >> 32) & 0xFFFFu), 2));
    if ((val >> 48) & 0xFFFFu) emit32(b, a64_movk(rd, (uint16_t)((val >> 48) & 0xFFFFu), 3));
}
static void emit_mov_imm64_fixed4(CodeBuf *b, int rd, uint64_t val) {
    /* Always 4 instructions (16 bytes) so it can be patched cleanly with final vaddr */
    emit32(b, a64_movz(rd, (uint16_t)(val & 0xFFFFu), 0));
    emit32(b, a64_movk(rd, (uint16_t)((val >> 16) & 0xFFFFu), 1));
    emit32(b, a64_movk(rd, (uint16_t)((val >> 32) & 0xFFFFu), 2));
    emit32(b, a64_movk(rd, (uint16_t)((val >> 48) & 0xFFFFu), 3));
}
static void patch_mov_imm64_fixed4(CodeBuf *b, size_t off, int rd, uint64_t val) {
    patch32(b, off + 0,  a64_movz(rd, (uint16_t)(val & 0xFFFFu), 0));
    patch32(b, off + 4,  a64_movk(rd, (uint16_t)((val >> 16) & 0xFFFFu), 1));
    patch32(b, off + 8,  a64_movk(rd, (uint16_t)((val >> 32) & 0xFFFFu), 2));
    patch32(b, off + 12, a64_movk(rd, (uint16_t)((val >> 48) & 0xFFFFu), 3));
}

static uint32_t a64_mov_reg(int rd, int rm) { return 0xAA0003E0u | ((uint32_t)rm << 16) | (uint32_t)rd; }
static uint32_t a64_add_imm(int rd, int rn, uint32_t imm12) { return 0x91000000u | ((imm12 & 0xFFFu) << 10) | ((uint32_t)rn << 5) | (uint32_t)rd; }
static uint32_t a64_sub_imm(int rd, int rn, uint32_t imm12) { return 0xD1000000u | ((imm12 & 0xFFFu) << 10) | ((uint32_t)rn << 5) | (uint32_t)rd; }
static uint32_t a64_add_sp_reg(int rd, int rm) { return 0x8B206000u | ((uint32_t)rm << 16) | (31u << 5) | (uint32_t)rd; }
static uint32_t a64_sub_sp_reg(int rm) { return 0xCB206000u | ((uint32_t)rm << 16) | (31u << 5) | 31u; }
static uint32_t a64_add(int rd, int rn, int rm)  { return 0x8B000000u | ((uint32_t)rm << 16) | ((uint32_t)rn << 5) | (uint32_t)rd; }
static uint32_t a64_adds(int rd, int rn, int rm) { return 0xAB000000u | ((uint32_t)rm << 16) | ((uint32_t)rn << 5) | (uint32_t)rd; }
static uint32_t a64_sub(int rd, int rn, int rm)  { return 0xCB000000u | ((uint32_t)rm << 16) | ((uint32_t)rn << 5) | (uint32_t)rd; }
static uint32_t a64_subs(int rd, int rn, int rm) { return 0xEB000000u | ((uint32_t)rm << 16) | ((uint32_t)rn << 5) | (uint32_t)rd; }
static uint32_t a64_cmp(int rn, int rm)          { return a64_subs(31, rn, rm); }
static uint32_t a64_cmp_imm(int rn, uint32_t i12){ return 0xF100001Fu | ((i12 & 0xFFFu) << 10) | ((uint32_t)rn << 5); }
static uint32_t a64_cmp_asr63(int rn, int rm)    { return 0xEB80FC1Fu | ((uint32_t)rm << 16) | ((uint32_t)rn << 5); }
static uint32_t a64_mul(int rd, int rn, int rm)  { return 0x9B007C00u | ((uint32_t)rm << 16) | ((uint32_t)rn << 5) | (uint32_t)rd; }
static uint32_t a64_smulh(int rd, int rn, int rm){ return 0x9B407C00u | ((uint32_t)rm << 16) | ((uint32_t)rn << 5) | (uint32_t)rd; }
static uint32_t a64_sdiv(int rd, int rn, int rm) { return 0x9AC00C00u | ((uint32_t)rm << 16) | ((uint32_t)rn << 5) | (uint32_t)rd; }
static uint32_t a64_udiv(int rd, int rn, int rm) { return 0x9AC00800u | ((uint32_t)rm << 16) | ((uint32_t)rn << 5) | (uint32_t)rd; }
static uint32_t a64_msub(int rd, int rn, int rm, int ra) {
    return 0x9B008000u | ((uint32_t)rm << 16) | ((uint32_t)ra << 10) | ((uint32_t)rn << 5) | (uint32_t)rd;
}
static uint32_t a64_and(int rd, int rn, int rm)  { return 0x8A000000u | ((uint32_t)rm << 16) | ((uint32_t)rn << 5) | (uint32_t)rd; }
static uint32_t a64_orr(int rd, int rn, int rm)  { return 0xAA000000u | ((uint32_t)rm << 16) | ((uint32_t)rn << 5) | (uint32_t)rd; }
static uint32_t a64_eor(int rd, int rn, int rm)  { return 0xCA000000u | ((uint32_t)rm << 16) | ((uint32_t)rn << 5) | (uint32_t)rd; }
static uint32_t a64_mvn(int rd, int rm)          { return 0xAA2003E0u | ((uint32_t)rm << 16) | (uint32_t)rd; }
static uint32_t a64_lslv(int rd, int rn, int rm) { return 0x9AC02000u | ((uint32_t)rm << 16) | ((uint32_t)rn << 5) | (uint32_t)rd; }
static uint32_t a64_asrv(int rd, int rn, int rm) { return 0x9AC02800u | ((uint32_t)rm << 16) | ((uint32_t)rn << 5) | (uint32_t)rd; }
static uint32_t a64_cset(int rd, int cond)       { return 0x9A9F07E0u | ((uint32_t)(cond ^ 1) << 12) | (uint32_t)rd; }
static uint32_t a64_ldr64(int rt, int rn, uint32_t off) { return 0xF9400000u | (((off / 8u) & 0xFFFu) << 10) | ((uint32_t)rn << 5) | (uint32_t)rt; }
static uint32_t a64_str64(int rt, int rn, uint32_t off) { return 0xF9000000u | (((off / 8u) & 0xFFFu) << 10) | ((uint32_t)rn << 5) | (uint32_t)rt; }
static uint32_t a64_ldr32(int rt, int rn, uint32_t off) { return 0xB9400000u | (((off / 4u) & 0xFFFu) << 10) | ((uint32_t)rn << 5) | (uint32_t)rt; }
static uint32_t a64_ldrsw(int rt, int rn, uint32_t off) { return 0xB9800000u | (((off / 4u) & 0xFFFu) << 10) | ((uint32_t)rn << 5) | (uint32_t)rt; }
static uint32_t a64_str32(int rt, int rn, uint32_t off) { return 0xB9000000u | (((off / 4u) & 0xFFFu) << 10) | ((uint32_t)rn << 5) | (uint32_t)rt; }
static uint32_t a64_ldrh(int rt, int rn, uint32_t off)  { return 0x79400000u | (((off / 2u) & 0xFFFu) << 10) | ((uint32_t)rn << 5) | (uint32_t)rt; }
static uint32_t a64_ldrsh(int rt, int rn, uint32_t off) { return 0x79800000u | (((off / 2u) & 0xFFFu) << 10) | ((uint32_t)rn << 5) | (uint32_t)rt; }
static uint32_t a64_strh(int rt, int rn, uint32_t off)  { return 0x79000000u | (((off / 2u) & 0xFFFu) << 10) | ((uint32_t)rn << 5) | (uint32_t)rt; }
static uint32_t a64_ldrb(int rt, int rn, uint32_t off)  { return 0x39400000u | ((off & 0xFFFu) << 10) | ((uint32_t)rn << 5) | (uint32_t)rt; }
static uint32_t a64_ldrsb(int rt, int rn, uint32_t off) { return 0x39800000u | ((off & 0xFFFu) << 10) | ((uint32_t)rn << 5) | (uint32_t)rt; }
static uint32_t a64_strb(int rt, int rn, uint32_t off)  { return 0x39000000u | ((off & 0xFFFu) << 10) | ((uint32_t)rn << 5) | (uint32_t)rt; }
static uint32_t a64_ldr64_idx(int rt, int rn, int rm)   { return 0xF8607800u | ((uint32_t)rm << 16) | ((uint32_t)rn << 5) | (uint32_t)rt; }
static uint32_t a64_str64_idx(int rt, int rn, int rm)   { return 0xF8207800u | ((uint32_t)rm << 16) | ((uint32_t)rn << 5) | (uint32_t)rt; }
static uint32_t a64_b(int32_t imm26)     { return 0x14000000u | ((uint32_t)imm26 & 0x03FFFFFFu); }
static uint32_t a64_bl(int32_t imm26)    { return 0x94000000u | ((uint32_t)imm26 & 0x03FFFFFFu); }
static uint32_t a64_bcond(int cond, int32_t imm19) { return 0x54000000u | (((uint32_t)imm19 & 0x7FFFFu) << 5) | (uint32_t)cond; }
static uint32_t a64_cbz(int rt, int32_t imm19)     { return 0xB4000000u | (((uint32_t)imm19 & 0x7FFFFu) << 5) | (uint32_t)rt; }
static uint32_t a64_cbnz(int rt, int32_t imm19)    { return 0xB5000000u | (((uint32_t)imm19 & 0x7FFFFu) << 5) | (uint32_t)rt; }
static uint32_t a64_ret(void)            { return 0xD65F03C0u; }
static uint32_t a64_blr(int rn)          { return 0xD63F0000u | ((uint32_t)rn << 5); }
static uint32_t a64_svc0(void)           { return 0xD4000001u; }
static uint32_t a64_ldar_w(int rt, int rn){ return 0x88DFFC00u | ((uint32_t)rn << 5) | (uint32_t)rt; }
static uint32_t a64_stlr_w(int rt, int rn){ return 0x889FFC00u | ((uint32_t)rn << 5) | (uint32_t)rt; }
static uint32_t a64_stp_fp_lr_pre(void)  { return 0xA9BF7BFDu; } /* stp x29, x30, [sp, #-16]! */
static uint32_t a64_ldp_fp_lr_post(void) { return 0xA8C17BFDu; } /* ldp x29, x30, [sp], #16 */
static uint32_t a64_stp_sp(int rt1, int rt2, uint32_t off) {
    return 0xA90003E0u | (((off / 8u) & 0x7Fu) << 15) | ((uint32_t)rt2 << 10) | (uint32_t)rt1;
}
static uint32_t a64_ldp_sp(int rt1, int rt2, uint32_t off) {
    return 0xA94003E0u | (((off / 8u) & 0x7Fu) << 15) | ((uint32_t)rt2 << 10) | (uint32_t)rt1;
}

/* Double-precision IEEE-754 floating point */
static uint32_t a64_fmov_dx(int dd, int xn) { return 0x9E670000u | ((uint32_t)xn << 5) | (uint32_t)dd; }
static uint32_t a64_fmov_xd(int xd, int dn) { return 0x9E660000u | ((uint32_t)dn << 5) | (uint32_t)xd; }
static uint32_t a64_fadd(int dd, int dn, int dm) { return 0x1E602800u | ((uint32_t)dm << 16) | ((uint32_t)dn << 5) | (uint32_t)dd; }
static uint32_t a64_fsub(int dd, int dn, int dm) { return 0x1E603800u | ((uint32_t)dm << 16) | ((uint32_t)dn << 5) | (uint32_t)dd; }
static uint32_t a64_fmul(int dd, int dn, int dm) { return 0x1E600800u | ((uint32_t)dm << 16) | ((uint32_t)dn << 5) | (uint32_t)dd; }
static uint32_t a64_fdiv(int dd, int dn, int dm) { return 0x1E601800u | ((uint32_t)dm << 16) | ((uint32_t)dn << 5) | (uint32_t)dd; }
static uint32_t a64_fneg(int dd, int dn)         { return 0x1E614000u | ((uint32_t)dn << 5) | (uint32_t)dd; }
static uint32_t a64_fcmp(int dn, int dm)         { return 0x1E602000u | ((uint32_t)dm << 16) | ((uint32_t)dn << 5); }
static uint32_t a64_scvtf(int dd, int xn)        { return 0x9E620000u | ((uint32_t)xn << 5) | (uint32_t)dd; }
static uint32_t a64_fcvtzs(int xd, int dn)       { return 0x9E780000u | ((uint32_t)dn << 5) | (uint32_t)xd; }

/* Helpers for vreg load/store relative to SP (with optional register allocation) */
static void emit_load_vreg_off(CodeBuf *b, int rt, int32_t vreg, uint32_t base_off, const int *vreg_reg) {
    if (vreg_reg && vreg >= 0 && vreg_reg[vreg] >= 0) {
        if (vreg_reg[vreg] != rt) emit32(b, a64_mov_reg(rt, vreg_reg[vreg]));
        return;
    }
    uint32_t off = base_off + (uint32_t)vreg * 8u;
    if (off <= 32760u) {
        emit32(b, a64_ldr64(rt, 31, off));
    } else {
        emit_mov_imm64(b, 16, off);
        emit32(b, a64_add_sp_reg(16, 16));
        emit32(b, a64_ldr64(rt, 16, 0));
    }
}

static void emit_store_vreg_off(CodeBuf *b, int rt, int32_t vreg, uint32_t base_off, const int *vreg_reg) {
    if (vreg_reg && vreg >= 0 && vreg_reg[vreg] >= 0) {
        if (vreg_reg[vreg] != rt) emit32(b, a64_mov_reg(vreg_reg[vreg], rt));
        return;
    }
    uint32_t off = base_off + (uint32_t)vreg * 8u;
    if (off <= 32760u) {
        emit32(b, a64_str64(rt, 31, off));
    } else {
        emit_mov_imm64(b, 16, off);
        emit32(b, a64_add_sp_reg(16, 16));
        emit32(b, a64_str64(rt, 16, 0));
    }
}

static int get_vreg_in(CodeBuf *b, int32_t vreg, int scratch, uint32_t base_off, const int *vreg_reg) {
    if (vreg_reg && vreg >= 0 && vreg_reg[vreg] >= 0) return vreg_reg[vreg];
    emit_load_vreg_off(b, scratch, vreg, base_off, NULL);
    return scratch;
}

/* =========================================================================
 * Relocation Records for Calls, Branches & String Pool Addresses
 * ========================================================================= */

typedef struct CallPatch {
    size_t off;
    int32_t target_fn; /* >=0 user fn, <0 runtime helper */
} CallPatch;

typedef struct StrPatch {
    size_t off;
    int reg;
    uint32_t str_id;
} StrPatch;

typedef struct FnAddrPatch {
    size_t off;
    int reg;
    int32_t fn_idx;
} FnAddrPatch;

typedef struct BranchPatch {
    size_t off;
    int32_t label;
    int kind; /* 0=B, 1=CBZ, 2=CBNZ, 3=B.cond */
    int reg;
} BranchPatch;

enum {
    RT_PRINT_STR = -1,
    RT_PRINT_INT = -2,
    RT_PRINT_BOOL = -3,
    RT_PRINT_FLOAT = -4,
    RT_PRINT_NL = -5,
    RT_TRAP = -6,
    RT_ARG_AT = -7,
    RT_BYTES_NEW = -8,
    RT_INTS_NEW = -9,
    RT_FS_READ = -10,
    RT_FS_WRITE_EXEC = -11,
    RT_SYS_CORES = -12,
    RT_SYS_RAM_MB = -13,
    RT_SUM_AUTO = -14,
    RT_PAR_MAP = -15,
    RT_PAR_SPAWN = -16,
    RT_PAR_JOIN = -17,
    RT_MAP_NEW = -18,
    RT_MAP_GET = -19,
    RT_MAP_SET = -20,
    RT_MAP_HAS = -21,
    RT_SEQ_NEW = -22,
    RT_RANGE_SUM_NEON = -23
};

/* =========================================================================
 * Built-in Zero-Libc Linux AArch64 Syscall Runtime Helpers
 * ========================================================================= */

typedef struct RtOffsets {
    size_t start;
    size_t print_str;
    size_t print_int;
    size_t print_bool;
    size_t print_float;
    size_t print_nl;
    size_t trap;
    size_t arg_at;
    size_t bytes_new;
    size_t ints_new;
    size_t fs_read;
    size_t fs_write_exec;
    size_t sys_cores;
    size_t sys_ram_mb;
    size_t sum_neon;
    size_t sum_auto;
    size_t range_sum_neon;
    size_t par_map;
    size_t par_spawn;
    size_t par_join;
    size_t map_new;
    size_t map_find;
    size_t map_get;
    size_t map_set;
    size_t map_has;
    size_t seq_new;
    /* rodata offsets for built-in strings */
    uint64_t str_true_vaddr;
    uint64_t str_false_vaddr;
    uint64_t str_nl_vaddr;
    uint64_t str_trap_ovf_vaddr;
    uint64_t str_trap_div_vaddr;
    uint64_t str_trap_bnd_vaddr;
    uint64_t str_trap_ctr_vaddr;
    uint64_t str_trap_rng_vaddr;
    uint64_t str_trap_ex_vaddr;
} RtOffsets;

/* Emit _rt_print_str(x0 = ptr to {char* ptr, uint64_t len}) */
static void emit_rt_print_str(CodeBuf *b) {
    emit32(b, a64_ldr64(1, 0, 0));      /* x1 = data ptr */
    emit32(b, a64_ldr64(2, 0, 8));      /* x2 = len */
    emit_mov_imm64(b, 0, 1);            /* x0 = fd 1 (stdout) */
    emit_mov_imm64(b, 8, 64);           /* x8 = SYS_write (64) */
    emit32(b, a64_svc0());
    emit32(b, a64_ret());
}

/* Emit _rt_print_nl() */
static void emit_rt_print_nl(CodeBuf *b) {
    emit32(b, a64_stp_fp_lr_pre());
    emit32(b, a64_sub_imm(31, 31, 16));
    emit_mov_imm64(b, 9, '\n');
    emit32(b, a64_strb(9, 31, 0));
    emit_mov_imm64(b, 0, 1);            /* fd = stdout */
    emit32(b, a64_add_imm(1, 31, 0));   /* buf = sp */
    emit_mov_imm64(b, 2, 1);            /* len = 1 */
    emit_mov_imm64(b, 8, 64);           /* SYS_write */
    emit32(b, a64_svc0());
    emit32(b, a64_add_imm(31, 31, 16));
    emit32(b, a64_ldp_fp_lr_post());
    emit32(b, a64_ret());
}

/* Emit _rt_print_int(x0 = signed int64) — zero heap, pure stack base-10 */
static void emit_rt_print_int(CodeBuf *b) {
    emit32(b, a64_stp_fp_lr_pre());
    emit32(b, a64_sub_imm(31, 31, 48)); /* 48-byte stack buffer */
    /* x9 = value, x10 = is_neg, x11 = end ptr (sp + 32), x12 = cur ptr, x13 = 10 */
    emit32(b, a64_mov_reg(9, 0));
    emit_mov_imm64(b, 10, 0);
    emit32(b, a64_add_imm(11, 31, 32));
    emit32(b, a64_mov_reg(12, 11));
    emit_mov_imm64(b, 13, 10);

    /* Check negative */
    emit32(b, a64_cmp_imm(9, 0));
    size_t b_ge = b->len;
    emit32(b, 0); /* b.ge non_neg */
    emit_mov_imm64(b, 10, 1);
    emit32(b, a64_sub(9, 31, 9)); /* wait: xzr is 31 in SUB reg! Let's use SUB x9, xzr, x9 */
    /* NOTE: a64_sub(9, 31, 9) IS `sub x9, xzr, x9` because shifted-reg SUB treats rn=31 as XZR! */

    size_t lbl_non_neg = b->len;
    patch32(b, b_ge, a64_bcond(COND_GE, (int32_t)((lbl_non_neg - b_ge) / 4)));

    /* Loop: do { q = x9 / 10; rem = x9 - q*10; *--x12 = '0' + rem; x9 = q; } while (x9 != 0) */
    size_t lbl_loop = b->len;
    emit32(b, a64_udiv(14, 9, 13));           /* x14 = x9 / 10 (unsigned handles INT64_MIN!) */
    emit32(b, a64_msub(15, 14, 13, 9));       /* x15 = x9 - x14 * 10 */
    emit32(b, a64_add_imm(15, 15, '0'));
    emit32(b, a64_sub_imm(12, 12, 1));
    emit32(b, a64_strb(15, 12, 0));
    emit32(b, a64_mov_reg(9, 14));
    emit32(b, a64_cbnz(9, (int32_t)(((int64_t)lbl_loop - (int64_t)b->len) / 4)));

    /* If negative, prepend '-' */
    size_t b_notneg = b->len;
    emit32(b, 0); /* cbz x10, done_sign */
    emit_mov_imm64(b, 15, '-');
    emit32(b, a64_sub_imm(12, 12, 1));
    emit32(b, a64_strb(15, 12, 0));

    size_t lbl_done_sign = b->len;
    patch32(b, b_notneg, a64_cbz(10, (int32_t)((lbl_done_sign - b_notneg) / 4)));

    /* SYS_write(1, x12, x11 - x12) */
    emit_mov_imm64(b, 0, 1);
    emit32(b, a64_mov_reg(1, 12));
    emit32(b, a64_sub(2, 11, 12));
    emit_mov_imm64(b, 8, 64);
    emit32(b, a64_svc0());

    emit32(b, a64_add_imm(31, 31, 48));
    emit32(b, a64_ldp_fp_lr_post());
    emit32(b, a64_ret());
}

/* Emit _rt_print_bool(x0 = 0 or 1) */
static void emit_rt_print_bool(CodeBuf *b) {
    emit32(b, a64_stp_fp_lr_pre());
    emit32(b, a64_sub_imm(31, 31, 16));
    size_t b_false = b->len;
    emit32(b, 0); /* cbz x0, is_false */
    /* "true" = 0x65757274 */
    emit_mov_imm64(b, 9, 0x65757274ULL);
    emit32(b, a64_str32(9, 31, 0));
    emit_mov_imm64(b, 2, 4);
    size_t b_write = b->len;
    emit32(b, 0);
    size_t lbl_false = b->len;
    patch32(b, b_false, a64_cbz(0, (int32_t)((lbl_false - b_false) / 4)));
    /* "false" = 0x65736C6166ULL */
    emit_mov_imm64(b, 9, 0x65736C6166ULL);
    emit32(b, a64_str64(9, 31, 0));
    emit_mov_imm64(b, 2, 5);
    size_t lbl_write = b->len;
    patch32(b, b_write, a64_b((int32_t)((lbl_write - b_write) / 4)));

    emit_mov_imm64(b, 0, 1);
    emit32(b, a64_add_imm(1, 31, 0));
    emit_mov_imm64(b, 8, 64);
    emit32(b, a64_svc0());
    emit32(b, a64_add_imm(31, 31, 16));
    emit32(b, a64_ldp_fp_lr_post());
    emit32(b, a64_ret());
}

/* Emit _rt_print_float(x0 = f64 bits) — prints integer + 4 decimal places cleanly */
static void emit_rt_print_float(CodeBuf *b, size_t print_int_off) {
    emit32(b, a64_stp_fp_lr_pre());
    emit32(b, a64_sub_imm(31, 31, 48)); /* save x19/x20 or use stack slots */
    emit32(b, a64_fmov_dx(0, 0));       /* d0 = input double */
    /* Check sign bit (bit 63 of x0) */
    emit_mov_imm64(b, 9, 0);
    emit32(b, a64_cmp(0, 9));
    size_t b_pos = b->len;
    emit32(b, 0); /* b.ge positive */
    /* Print '-' and negate d0 */
    emit32(b, a64_fneg(0, 0));
    emit32(b, a64_fmov_xd(9, 0));
    emit32(b, a64_str64(9, 31, 0));
    emit_mov_imm64(b, 10, '-');
    emit32(b, a64_strb(10, 31, 16));
    emit_mov_imm64(b, 0, 1);
    emit32(b, a64_add_imm(1, 31, 16));
    emit_mov_imm64(b, 2, 1);
    emit_mov_imm64(b, 8, 64);
    emit32(b, a64_svc0());
    emit32(b, a64_ldr64(9, 31, 0));
    emit32(b, a64_fmov_dx(0, 9));

    size_t lbl_pos = b->len;
    patch32(b, b_pos, a64_bcond(COND_GE, (int32_t)((lbl_pos - b_pos) / 4)));

    /* Multiply by 10000 and round: scaled = (int64)(d0 * 10000.0 + 0.5) */
    emit_mov_imm64(b, 9, 10000);
    emit32(b, a64_scvtf(1, 9));
    emit32(b, a64_fmul(0, 0, 1));
    emit_mov_imm64(b, 9, 0x3FE0000000000000ULL); /* 0.5 in IEEE-754 double */
    emit32(b, a64_fmov_dx(1, 9));
    emit32(b, a64_fadd(0, 0, 1));
    emit32(b, a64_fcvtzs(9, 0));       /* x9 = scaled */
    emit_mov_imm64(b, 10, 10000);
    emit32(b, a64_udiv(0, 9, 10));     /* x0 = whole part */
    emit32(b, a64_msub(11, 0, 10, 9)); /* x11 = frac part (0..9999) */
    emit32(b, a64_str64(11, 31, 8));   /* save frac on stack */

    /* Call _rt_print_int(whole) */
    emit32(b, a64_bl((int32_t)(((int64_t)print_int_off - (int64_t)b->len) / 4)));

    /* Format ".dddd" (trim trailing zeros keeping at least 1 digit) */
    emit32(b, a64_ldr64(11, 31, 8));
    emit_mov_imm64(b, 10, '.');
    emit32(b, a64_strb(10, 31, 16));
    emit_mov_imm64(b, 13, 10);
    /* Write 4 digits at sp+20 down to sp+17 */
    for (int d = 3; d >= 0; d--) {
        emit32(b, a64_udiv(14, 11, 13));
        emit32(b, a64_msub(15, 14, 13, 11));
        emit32(b, a64_add_imm(15, 15, '0'));
        emit32(b, a64_strb(15, 31, (uint32_t)(17 + d)));
        emit32(b, a64_mov_reg(11, 14));
    }
    /* Trim trailing '0's down to at least 2 bytes (".0") */
    emit_mov_imm64(b, 2, 5); /* len = 5 (".dddd") */
    size_t lbl_trim = b->len;
    emit32(b, a64_cmp_imm(2, 2));
    size_t b_trim_done1 = b->len; emit32(b, 0); /* b.le done */
    emit32(b, a64_add_imm(1, 31, 16));
    emit32(b, a64_sub_imm(14, 2, 1));
    emit32(b, a64_add(14, 1, 14));
    emit32(b, a64_ldrb(15, 14, 0));
    emit32(b, a64_cmp_imm(15, '0'));
    size_t b_trim_done2 = b->len; emit32(b, 0); /* b.ne done */
    emit32(b, a64_sub_imm(2, 2, 1));
    emit32(b, a64_b((int32_t)(((int64_t)lbl_trim - (int64_t)b->len) / 4)));
    size_t lbl_trim_done = b->len;
    patch32(b, b_trim_done1, a64_bcond(COND_LE, (int32_t)((lbl_trim_done - b_trim_done1) / 4)));
    patch32(b, b_trim_done2, a64_bcond(COND_NE, (int32_t)((lbl_trim_done - b_trim_done2) / 4)));

    emit_mov_imm64(b, 0, 1);
    emit32(b, a64_add_imm(1, 31, 16));
    emit_mov_imm64(b, 8, 64);
    emit32(b, a64_svc0());

    emit32(b, a64_add_imm(31, 31, 48));
    emit32(b, a64_ldp_fp_lr_post());
    emit32(b, a64_ret());
}

/* Emit _rt_trap(x0 = trap code 101..106) -> prints diagnostic to stderr & exit_group(x0) */
static void emit_rt_trap(CodeBuf *b, size_t *patch_msg_offs, size_t *patch_len_offs) {
    /* Save trap code in x19 (we never return, so clobbering x19 is fine!) */
    emit32(b, a64_mov_reg(19, 0));
    /* Default message = index 0 */
    size_t done_patches[6];
    for (int k = 0; k < 6; k++) {
        int code = 101 + k;
        emit32(b, a64_cmp_imm(19, (uint32_t)code));
        size_t b_ne = b->len;
        emit32(b, 0);
        patch_msg_offs[k] = b->len;
        emit_mov_imm64_fixed4(b, 1, 0); /* x1 = msg ptr (patched later) */
        patch_len_offs[k] = b->len;
        emit_mov_imm64_fixed4(b, 2, 0); /* x2 = msg len (patched later) */
        done_patches[k] = b->len;
        emit32(b, 0); /* b do_write */
        size_t next = b->len;
        patch32(b, b_ne, a64_bcond(COND_NE, (int32_t)((next - b_ne) / 4)));
    }
    size_t lbl_write = b->len;
    for (int k = 0; k < 6; k++) {
        patch32(b, done_patches[k], a64_b((int32_t)((lbl_write - done_patches[k]) / 4)));
    }
    emit_mov_imm64(b, 0, 2);        /* fd = 2 (stderr) */
    emit_mov_imm64(b, 8, 64);       /* SYS_write */
    emit32(b, a64_svc0());
    emit32(b, a64_mov_reg(0, 19));  /* exit code = trap code */
    emit_mov_imm64(b, 8, 94);       /* SYS_exit_group (94) */
    emit32(b, a64_svc0());
}

/* Emit _rt_arg_at(x0 = index) -> str* {ptr, len} (reads argv from x28) */
static void emit_rt_arg_at(CodeBuf *b, size_t trap_off) {
    emit32(b, a64_stp_fp_lr_pre());
    emit32(b, a64_sub_imm(31, 31, 32));
    emit32(b, a64_stp_sp(19, 20, 0));
    /* Bounds check index < argc */
    emit32(b, a64_ldr64(9, 28, 0));
    emit32(b, a64_cmp(0, 9));
    size_t b_ok = b->len; emit32(b, 0);
    emit_mov_imm64(b, 0, 103);
    emit32(b, a64_bl((int32_t)(((int64_t)trap_off - (int64_t)b->len) / 4)));
    patch32(b, b_ok, a64_bcond(COND_LO, (int32_t)((b->len - b_ok) / 4)));
    /* x19 = argv[index] = *(x28 + 8 + index*8) */
    emit32(b, a64_add_imm(9, 28, 8));
    emit32(b, a64_ldr64_idx(19, 9, 0));
    /* Compute strlen -> x20 */
    emit_mov_imm64(b, 20, 0);
    size_t lbl_sl = b->len;
    emit32(b, a64_add(9, 19, 20));
    emit32(b, a64_ldrb(10, 9, 0));
    size_t b_done = b->len; emit32(b, 0);
    emit32(b, a64_add_imm(20, 20, 1));
    emit32(b, a64_b((int32_t)(((int64_t)lbl_sl - (int64_t)b->len) / 4)));
    patch32(b, b_done, a64_cbz(10, (int32_t)((b->len - b_done) / 4)));
    /* mmap(NULL, 4096, 3, 0x22, -1, 0) for {ptr, len} descriptor */
    emit_mov_imm64(b, 0, 0);
    emit_mov_imm64(b, 1, 4096);
    emit_mov_imm64(b, 2, 3);
    emit_mov_imm64(b, 3, 0x22);
    emit_mov_imm64(b, 4, (uint64_t)-1);
    emit_mov_imm64(b, 5, 0);
    emit_mov_imm64(b, 8, 222);
    emit32(b, a64_svc0());
    emit32(b, a64_str64(19, 0, 0));
    emit32(b, a64_str64(20, 0, 8));
    emit32(b, a64_ldp_sp(19, 20, 0));
    emit32(b, a64_add_imm(31, 31, 32));
    emit32(b, a64_ldp_fp_lr_post());
    emit32(b, a64_ret());
}

/* Emit _rt_bytes_new(x0 = cap) -> bytes* {ptr, len=0, cap} */
static void emit_rt_bytes_new(CodeBuf *b) {
    emit32(b, a64_stp_fp_lr_pre());
    emit32(b, a64_sub_imm(31, 31, 32));
    emit32(b, a64_stp_sp(19, 20, 0));
    emit32(b, a64_mov_reg(19, 0));
    emit32(b, a64_add_imm(1, 0, 64)); /* mmap size = cap + 64 */
    emit_mov_imm64(b, 0, 0);
    emit_mov_imm64(b, 2, 3);
    emit_mov_imm64(b, 3, 0x22);
    emit_mov_imm64(b, 4, (uint64_t)-1);
    emit_mov_imm64(b, 5, 0);
    emit_mov_imm64(b, 8, 222);
    emit32(b, a64_svc0());
    emit32(b, a64_add_imm(9, 0, 24));
    emit_mov_imm64(b, 10, 0);
    emit32(b, a64_str64(9, 0, 0));   /* ptr */
    emit32(b, a64_str64(10, 0, 8));  /* len = 0 */
    emit32(b, a64_str64(19, 0, 16)); /* cap */
    emit32(b, a64_ldp_sp(19, 20, 0));
    emit32(b, a64_add_imm(31, 31, 32));
    emit32(b, a64_ldp_fp_lr_post());
    emit32(b, a64_ret());
}

/* Emit _rt_ints_new(x0 = n) -> [int] {len=n, zeros...} */
static void emit_rt_ints_new(CodeBuf *b) {
    emit32(b, a64_stp_fp_lr_pre());
    emit32(b, a64_sub_imm(31, 31, 32));
    emit32(b, a64_stp_sp(19, 20, 0));
    emit32(b, a64_mov_reg(19, 0));
    emit32(b, a64_add_imm(1, 0, 1));
    emit_mov_imm64(b, 9, 8);
    emit32(b, a64_mul(1, 1, 9));
    emit_mov_imm64(b, 0, 0);
    emit_mov_imm64(b, 2, 3);
    emit_mov_imm64(b, 3, 0x22);
    emit_mov_imm64(b, 4, (uint64_t)-1);
    emit_mov_imm64(b, 5, 0);
    emit_mov_imm64(b, 8, 222);
    emit32(b, a64_svc0());
    emit32(b, a64_str64(19, 0, 0));
    emit32(b, a64_ldp_sp(19, 20, 0));
    emit32(b, a64_add_imm(31, 31, 32));
    emit32(b, a64_ldp_fp_lr_post());
    emit32(b, a64_ret());
}

/* Emit _rt_fs_read(x0 = path str*) -> bytes* (len = -1 on open failure) */
static void emit_rt_fs_read(CodeBuf *b) {
    emit32(b, a64_stp_fp_lr_pre());
    emit32(b, a64_sub_imm(31, 31, 48));
    emit32(b, a64_stp_sp(19, 20, 0));
    emit32(b, a64_stp_sp(21, 22, 16));
    /* openat(AT_FDCWD=-100, path.ptr, O_RDONLY=0, 0) */
    emit32(b, a64_ldr64(1, 0, 0));
    emit_mov_imm64(b, 0, (uint64_t)-100LL);
    emit_mov_imm64(b, 2, 0);
    emit_mov_imm64(b, 3, 0);
    emit_mov_imm64(b, 8, 56); /* SYS_openat */
    emit32(b, a64_svc0());
    emit32(b, a64_mov_reg(19, 0)); /* x19 = fd */
    emit32(b, a64_cmp_imm(19, 0));
    size_t b_ok = b->len; emit32(b, 0); /* b.ge ok */
    /* Open failed: allocate descriptor with len = -1 */
    emit_mov_imm64(b, 0, 0);
    emit_mov_imm64(b, 1, 64);
    emit_mov_imm64(b, 2, 3);
    emit_mov_imm64(b, 3, 0x22);
    emit_mov_imm64(b, 4, (uint64_t)-1);
    emit_mov_imm64(b, 5, 0);
    emit_mov_imm64(b, 8, 222);
    emit32(b, a64_svc0());
    emit_mov_imm64(b, 9, (uint64_t)-1LL);
    emit32(b, a64_str64(9, 0, 8));
    size_t b_ret_err = b->len; emit32(b, 0);

    patch32(b, b_ok, a64_bcond(COND_GE, (int32_t)((b->len - b_ok) / 4)));
    /* lseek(fd, 0, SEEK_END=2) -> size in x20 */
    emit32(b, a64_mov_reg(0, 19));
    emit_mov_imm64(b, 1, 0);
    emit_mov_imm64(b, 2, 2);
    emit_mov_imm64(b, 8, 62); /* SYS_lseek */
    emit32(b, a64_svc0());
    emit32(b, a64_mov_reg(20, 0));
    /* Handle virtual files (/proc, /sys) where lseek(SEEK_END) <= 0 */
    emit32(b, a64_cmp_imm(20, 0));
    size_t b_has_sz = b->len; emit32(b, 0); /* b.gt has_sz */
    emit_mov_imm64(b, 20, 65536);
    patch32(b, b_has_sz, a64_bcond(COND_GT, (int32_t)((b->len - b_has_sz) / 4)));
    /* lseek(fd, 0, SEEK_SET=0) */
    emit32(b, a64_mov_reg(0, 19));
    emit_mov_imm64(b, 1, 0);
    emit_mov_imm64(b, 2, 0);
    emit_mov_imm64(b, 8, 62);
    emit32(b, a64_svc0());
    /* mmap(NULL, size + 64, 3, 0x22, -1, 0) -> x21 */
    emit_mov_imm64(b, 0, 0);
    emit32(b, a64_add_imm(1, 20, 64));
    emit_mov_imm64(b, 2, 3);
    emit_mov_imm64(b, 3, 0x22);
    emit_mov_imm64(b, 4, (uint64_t)-1);
    emit_mov_imm64(b, 5, 0);
    emit_mov_imm64(b, 8, 222);
    emit32(b, a64_svc0());
    emit32(b, a64_mov_reg(21, 0));
    emit32(b, a64_add_imm(9, 21, 24));
    emit32(b, a64_str64(9, 21, 0));
    emit32(b, a64_str64(20, 21, 8));
    emit32(b, a64_str64(20, 21, 16));
    /* read loop: x22 = offset */
    emit_mov_imm64(b, 22, 0);
    size_t lbl_rd = b->len;
    emit32(b, a64_cmp(22, 20));
    size_t b_rd_done = b->len; emit32(b, 0); /* b.ge done */
    emit32(b, a64_mov_reg(0, 19));
    emit32(b, a64_add_imm(1, 21, 24));
    emit32(b, a64_add(1, 1, 22));
    emit32(b, a64_sub(2, 20, 22));
    emit_mov_imm64(b, 8, 63); /* SYS_read */
    emit32(b, a64_svc0());
    emit32(b, a64_cmp_imm(0, 0));
    size_t b_rd_eof = b->len; emit32(b, 0); /* b.le done */
    emit32(b, a64_add(22, 22, 0));
    emit32(b, a64_b((int32_t)(((int64_t)lbl_rd - (int64_t)b->len) / 4)));
    size_t lbl_rd_done = b->len;
    patch32(b, b_rd_done, a64_bcond(COND_GE, (int32_t)((lbl_rd_done - b_rd_done) / 4)));
    patch32(b, b_rd_eof, a64_bcond(COND_LE, (int32_t)((lbl_rd_done - b_rd_eof) / 4)));
    emit32(b, a64_str64(22, 21, 8)); /* store actual bytes read! */
    /* close(fd) */
    emit32(b, a64_mov_reg(0, 19));
    emit_mov_imm64(b, 8, 57); /* SYS_close */
    emit32(b, a64_svc0());
    emit32(b, a64_mov_reg(0, 21));

    size_t lbl_exit = b->len;
    patch32(b, b_ret_err, a64_b((int32_t)((lbl_exit - b_ret_err) / 4)));
    emit32(b, a64_ldp_sp(21, 22, 16));
    emit32(b, a64_ldp_sp(19, 20, 0));
    emit32(b, a64_add_imm(31, 31, 48));
    emit32(b, a64_ldp_fp_lr_post());
    emit32(b, a64_ret());
}

/* Emit _rt_fs_write_exec(x0 = path str*, x1 = bytes*) -> int (0 ok, -1 err) */
static void emit_rt_fs_write_exec(CodeBuf *b) {
    emit32(b, a64_stp_fp_lr_pre());
    emit32(b, a64_sub_imm(31, 31, 48));
    emit32(b, a64_stp_sp(19, 20, 0));
    emit32(b, a64_stp_sp(21, 22, 16));
    emit32(b, a64_ldr64(19, 1, 0)); /* data ptr */
    emit32(b, a64_ldr64(20, 1, 8)); /* data len */
    /* openat(-100, path.ptr, 0x241, 0755=493) */
    emit32(b, a64_ldr64(1, 0, 0));
    emit_mov_imm64(b, 0, (uint64_t)-100LL);
    emit_mov_imm64(b, 2, 0x241);
    emit_mov_imm64(b, 3, 493);
    emit_mov_imm64(b, 8, 56); /* SYS_openat */
    emit32(b, a64_svc0());
    emit32(b, a64_mov_reg(21, 0)); /* fd */
    emit32(b, a64_cmp_imm(21, 0));
    size_t b_ok = b->len; emit32(b, 0);
    emit_mov_imm64(b, 0, (uint64_t)-1LL);
    size_t b_err = b->len; emit32(b, 0);

    patch32(b, b_ok, a64_bcond(COND_GE, (int32_t)((b->len - b_ok) / 4)));
    emit_mov_imm64(b, 22, 0);
    size_t lbl_wr = b->len;
    emit32(b, a64_cmp(22, 20));
    size_t b_done = b->len; emit32(b, 0);
    emit32(b, a64_mov_reg(0, 21));
    emit32(b, a64_add(1, 19, 22));
    emit32(b, a64_sub(2, 20, 22));
    emit_mov_imm64(b, 8, 64); /* SYS_write */
    emit32(b, a64_svc0());
    emit32(b, a64_cmp_imm(0, 0));
    size_t b_werr = b->len; emit32(b, 0);
    emit32(b, a64_add(22, 22, 0));
    emit32(b, a64_b((int32_t)(((int64_t)lbl_wr - (int64_t)b->len) / 4)));
    size_t lbl_done = b->len;
    patch32(b, b_done, a64_bcond(COND_GE, (int32_t)((lbl_done - b_done) / 4)));
    patch32(b, b_werr, a64_bcond(COND_LE, (int32_t)((lbl_done - b_werr) / 4)));
    /* fchmod(fd, 0755=493) + close(fd) */
    emit32(b, a64_mov_reg(0, 21));
    emit_mov_imm64(b, 1, 493);
    emit_mov_imm64(b, 8, 52);
    emit32(b, a64_svc0());
    emit32(b, a64_mov_reg(0, 21));
    emit_mov_imm64(b, 8, 57);
    emit32(b, a64_svc0());
    emit_mov_imm64(b, 0, 0);

    size_t lbl_ret = b->len;
    patch32(b, b_err, a64_b((int32_t)((lbl_ret - b_err) / 4)));
    emit32(b, a64_ldp_sp(21, 22, 16));
    emit32(b, a64_ldp_sp(19, 20, 0));
    emit32(b, a64_add_imm(31, 31, 48));
    emit32(b, a64_ldp_fp_lr_post());
    emit32(b, a64_ret());
}

/* Emit _rt_sys_cores() -> available Linux CPU cores via sched_getaffinity(0, 128, sp) */
static void emit_rt_sys_cores(CodeBuf *b) {
    emit32(b, a64_stp_fp_lr_pre());
    emit32(b, a64_sub_imm(31, 31, 128));
    /* Zero 128-byte affinity mask */
    emit_mov_imm64(b, 9, 0);
    for (uint32_t off = 0; off < 128; off += 8) emit32(b, a64_str64(9, 31, off));
    emit_mov_imm64(b, 0, 0);          /* pid = 0 (current process) */
    emit_mov_imm64(b, 1, 128);        /* cpusetsize */
    emit32(b, a64_add_imm(2, 31, 0)); /* mask = sp */
    emit_mov_imm64(b, 8, 123);        /* SYS_sched_getaffinity */
    emit32(b, a64_svc0());
    /* Count set bits across 16 x 64-bit words */
    emit_mov_imm64(b, 0, 0);          /* count = 0 */
    emit_mov_imm64(b, 9, 0);          /* word index 0..15 */
    size_t lbl_word = b->len;
    emit32(b, a64_cmp_imm(9, 16));
    size_t b_wdone = b->len; emit32(b, 0);
    emit32(b, a64_add_imm(12, 31, 0));
    emit32(b, a64_ldr64_idx(10, 12, 9));
    size_t lbl_pop = b->len;
    size_t b_pzero = b->len; emit32(b, 0); /* cbz x10, next_word */
    emit32(b, a64_sub_imm(11, 10, 1));
    emit32(b, a64_and(10, 10, 11));
    emit32(b, a64_add_imm(0, 0, 1));
    emit32(b, a64_b((int32_t)(((int64_t)lbl_pop - (int64_t)b->len) / 4)));
    patch32(b, b_pzero, a64_cbz(10, (int32_t)((b->len - b_pzero) / 4)));
    emit32(b, a64_add_imm(9, 9, 1));
    emit32(b, a64_b((int32_t)(((int64_t)lbl_word - (int64_t)b->len) / 4)));
    patch32(b, b_wdone, a64_bcond(COND_GE, (int32_t)((b->len - b_wdone) / 4)));
    /* Clamp >= 1 */
    size_t b_nz = b->len; emit32(b, 0);
    emit_mov_imm64(b, 0, 1);
    patch32(b, b_nz, a64_cbnz(0, (int32_t)((b->len - b_nz) / 4)));
    emit32(b, a64_add_imm(31, 31, 128));
    emit32(b, a64_ldp_fp_lr_post());
    emit32(b, a64_ret());
}

/* Emit _rt_sys_ram_mb() -> host total RAM in MB via SYS_sysinfo(179) */
static void emit_rt_sys_ram_mb(CodeBuf *b) {
    emit32(b, a64_stp_fp_lr_pre());
    emit32(b, a64_sub_imm(31, 31, 128));
    emit32(b, a64_add_imm(0, 31, 0));
    emit_mov_imm64(b, 8, 179); /* SYS_sysinfo */
    emit32(b, a64_svc0());
    emit32(b, a64_ldr64(9, 31, 32));   /* totalram */
    emit32(b, a64_ldr32(10, 31, 104)); /* mem_unit */
    emit32(b, a64_mul(9, 9, 10));
    emit_mov_imm64(b, 11, 20);
    emit32(b, a64_asrv(0, 9, 11));     /* >> 20 -> MB */
    emit32(b, a64_add_imm(31, 31, 128));
    emit32(b, a64_ldp_fp_lr_post());
    emit32(b, a64_ret());
}

/* Emit _rt_sum_neon(x0 = int64* ptr, x1 = count) -> 128-bit ARM64 NEON 4-wide sum */
static void emit_rt_sum_neon(CodeBuf *b) {
    emit32(b, a64_mov_reg(9, 0));
    emit32(b, a64_mov_reg(10, 1));
    emit32(b, 0x6F00E400u); /* movi v0.2d, #0 */
    emit32(b, 0x6F00E401u); /* movi v1.2d, #0 */
    size_t lbl_vec = b->len;
    emit32(b, a64_cmp_imm(10, 4));
    size_t b_vdone = b->len; emit32(b, 0); /* b.lt tail */
    emit32(b, 0xACC10D22u); /* ldp q2, q3, [x9], #32 (4 x int64!) */
    emit32(b, 0x4EE28400u); /* add v0.2d, v0.2d, v2.2d */
    emit32(b, 0x4EE38421u); /* add v1.2d, v1.2d, v3.2d */
    emit32(b, a64_sub_imm(10, 10, 4));
    emit32(b, a64_b((int32_t)(((int64_t)lbl_vec - (int64_t)b->len) / 4)));
    patch32(b, b_vdone, a64_bcond(COND_LT, (int32_t)((b->len - b_vdone) / 4)));
    emit32(b, 0x4EE18400u); /* add v0.2d, v0.2d, v1.2d */
    emit32(b, 0x5EF1B800u); /* addp d0, v0.2d */
    emit32(b, 0x9E660000u); /* fmov x0, d0 */
    /* Scalar tail for remaining 0..3 elements */
    size_t lbl_tail = b->len;
    size_t b_tdone = b->len; emit32(b, 0); /* cbz x10, done */
    emit32(b, a64_ldr64(11, 9, 0));
    emit32(b, a64_add(0, 0, 11));
    emit32(b, a64_add_imm(9, 9, 8));
    emit32(b, a64_sub_imm(10, 10, 1));
    emit32(b, a64_b((int32_t)(((int64_t)lbl_tail - (int64_t)b->len) / 4)));
    patch32(b, b_tdone, a64_cbz(10, (int32_t)((b->len - b_tdone) / 4)));
    emit32(b, a64_ret());
}

/* Emit _rt_range_sum_neon(x0 = start, x1 = end) -> 8-wide ARM64 NEON SIMD wrapping sum */
static void emit_rt_range_sum_neon(CodeBuf *b) {
    emit32(b, a64_subs(10, 1, 0));
    size_t b_empty = b->len; emit32(b, 0); /* b.le ret_zero */
    emit32(b, a64_mov_reg(9, 0));
    emit32(b, a64_add_imm(10, 9, 1));
    emit32(b, a64_add_imm(11, 9, 2));
    emit32(b, a64_add_imm(12, 9, 3));
    emit32(b, a64_add_imm(13, 9, 4));
    emit32(b, a64_add_imm(14, 9, 5));
    emit32(b, a64_add_imm(15, 9, 6));
    emit32(b, a64_add_imm(16, 9, 7));
    emit_mov_imm64(b, 17, 8);
    /* v0..v3 = 0; v4..v7 = {i..i+7}; v16 = {8, 8} (all caller-saved NEON regs!) */
    emit32(b, 0x6F00E400u); /* movi v0.2d, #0 */
    emit32(b, 0x6F00E401u); /* movi v1.2d, #0 */
    emit32(b, 0x6F00E402u); /* movi v2.2d, #0 */
    emit32(b, 0x6F00E403u); /* movi v3.2d, #0 */
    emit32(b, 0x4E081D24u); /* mov v4.d[0], x9 */
    emit32(b, 0x4E181D44u); /* mov v4.d[1], x10 */
    emit32(b, 0x4E081D65u); /* mov v5.d[0], x11 */
    emit32(b, 0x4E181D85u); /* mov v5.d[1], x12 */
    emit32(b, 0x4E081DA6u); /* mov v6.d[0], x13 */
    emit32(b, 0x4E181DC6u); /* mov v6.d[1], x14 */
    emit32(b, 0x4E081DE7u); /* mov v7.d[0], x15 */
    emit32(b, 0x4E181E07u); /* mov v7.d[1], x16 */
    emit32(b, 0x4E080E30u); /* dup v16.2d, x17 */

    emit32(b, a64_sub(14, 1, 0)); /* x14 = remaining count */
    emit32(b, a64_cmp_imm(14, 8));
    size_t b_tail0 = b->len; emit32(b, 0);

    size_t lbl_vec = b->len;
    emit32(b, 0x4EE48400u); /* add v0.2d, v0.2d, v4.2d */
    emit32(b, 0x4EE58421u); /* add v1.2d, v1.2d, v5.2d */
    emit32(b, 0x4EE68442u); /* add v2.2d, v2.2d, v6.2d */
    emit32(b, 0x4EE78463u); /* add v3.2d, v3.2d, v7.2d */
    emit32(b, 0x4EF08484u); /* add v4.2d, v4.2d, v16.2d */
    emit32(b, 0x4EF084A5u); /* add v5.2d, v5.2d, v16.2d */
    emit32(b, 0x4EF084C6u); /* add v6.2d, v6.2d, v16.2d */
    emit32(b, 0x4EF084E7u); /* add v7.2d, v7.2d, v16.2d */
    emit32(b, a64_sub_imm(14, 14, 8));
    emit32(b, a64_cmp_imm(14, 8));
    emit32(b, a64_bcond(COND_GE, (int32_t)(((int64_t)lbl_vec - (int64_t)b->len) / 4)));

    patch32(b, b_tail0, a64_bcond(COND_LT, (int32_t)((b->len - b_tail0) / 4)));
    emit32(b, 0x4EE18400u); /* add v0.2d, v0.2d, v1.2d */
    emit32(b, 0x4EE38442u); /* add v2.2d, v2.2d, v3.2d */
    emit32(b, 0x4EE28400u); /* add v0.2d, v0.2d, v2.2d */
    emit32(b, 0x5EF1B800u); /* addp d0, v0.2d */
    emit32(b, 0x9E660000u); /* fmov x0, d0 */
    /* Tail: last 0..7 elements ending at x1 */
    emit32(b, a64_sub(9, 1, 14));
    size_t lbl_t = b->len;
    size_t b_td = b->len; emit32(b, 0);
    emit32(b, a64_add(0, 0, 9));
    emit32(b, a64_add_imm(9, 9, 1));
    emit32(b, a64_sub_imm(14, 14, 1));
    emit32(b, a64_b((int32_t)(((int64_t)lbl_t - (int64_t)b->len) / 4)));
    patch32(b, b_td, a64_cbz(14, (int32_t)((b->len - b_td) / 4)));
    emit32(b, a64_ret());

    patch32(b, b_empty, a64_bcond(COND_LE, (int32_t)((b->len - b_empty) / 4)));
    emit_mov_imm64(b, 0, 0);
    emit32(b, a64_ret());
}

#define POOL_VADDR 0x480000ULL

/* Emit _rt_sum_auto(x0 = seq*) -> Persistent Multi-Core NEON Worker Pool (zero per-call clone!) */
static void emit_rt_sum_auto(CodeBuf *b, size_t sum_neon_off, size_t sys_cores_off) {
    emit32(b, a64_stp_fp_lr_pre());
    emit32(b, a64_sub_imm(31, 31, 80));
    emit32(b, a64_stp_sp(19, 20, 0));
    emit32(b, a64_stp_sp(21, 22, 16));
    emit32(b, a64_stp_sp(23, 24, 32));
    emit32(b, a64_stp_sp(25, 26, 48));

    emit32(b, a64_add_imm(19, 0, 8)); /* x19 = data_ptr */
    emit32(b, a64_ldr64(20, 0, 0));   /* x20 = n */

    /* If n < 262144: run single-thread ARM64 NEON directly */
    emit_mov_imm64(b, 9, 262144);
    emit32(b, a64_cmp(20, 9));
    size_t b_par = b->len; emit32(b, 0);
    size_t lbl_single = b->len;
    emit32(b, a64_mov_reg(0, 19));
    emit32(b, a64_mov_reg(1, 20));
    emit32(b, a64_bl((int32_t)(((int64_t)sum_neon_off - (int64_t)b->len) / 4)));
    size_t b_ret1 = b->len; emit32(b, 0);

    patch32(b, b_par, a64_bcond(COND_GE, (int32_t)((b->len - b_par) / 4)));
    emit_mov_imm64(b, 24, POOL_VADDR); /* x24 = persistent pool base */
    emit32(b, a64_ldr64(9, 24, 0));    /* initialized? */
    size_t b_already_init = b->len; emit32(b, 0);

    /* One-time pool initialization: probe cores, clamp W = min(cores, 8), spawn W-1 persistent threads */
    emit32(b, a64_bl((int32_t)(((int64_t)sys_cores_off - (int64_t)b->len) / 4)));
    emit32(b, a64_mov_reg(21, 0));
    emit32(b, a64_cmp_imm(21, 8));
    size_t b_okw = b->len; emit32(b, 0);
    emit_mov_imm64(b, 21, 8);
    patch32(b, b_okw, a64_bcond(COND_LE, (int32_t)((b->len - b_okw) / 4)));
    emit32(b, a64_str64(21, 24, 8));  /* pool.W = W */
    emit_mov_imm64(b, 9, 1);
    emit32(b, a64_str64(9, 24, 0));   /* pool.initialized = 1 */
    emit32(b, a64_cmp_imm(21, 1));
    emit32(b, a64_bcond(COND_LE, (int32_t)(((int64_t)lbl_single - (int64_t)b->len) / 4)));

    /* Allocate persistent stacks for W-1 workers ONCE */
    emit_mov_imm64(b, 9, 16384);
    emit32(b, a64_mul(1, 21, 9));
    emit_mov_imm64(b, 0, 0);
    emit_mov_imm64(b, 2, 3);
    emit_mov_imm64(b, 3, 0x22);
    emit_mov_imm64(b, 4, (uint64_t)-1);
    emit_mov_imm64(b, 5, 0);
    emit_mov_imm64(b, 8, 222); /* SYS_mmap */
    emit32(b, a64_svc0());
    emit32(b, a64_mov_reg(23, 0)); /* x23 = stacks base */

    emit_mov_imm64(b, 25, 1); /* worker id k = 1..W-1 */
    size_t lbl_spawn = b->len;
    emit32(b, a64_cmp(25, 21));
    size_t b_sdone = b->len; emit32(b, 0);
    emit_mov_imm64(b, 9, 16384);
    emit32(b, a64_mul(10, 25, 9));
    emit32(b, a64_add(1, 23, 10));
    emit_mov_imm64(b, 9, 16368);
    emit32(b, a64_add(1, 1, 9));
    emit32(b, a64_str64(25, 1, 0)); /* [child_sp + 0] = worker_id k */
    emit32(b, a64_str64(24, 1, 8)); /* [child_sp + 8] = pool_vaddr */
    emit_mov_imm64(b, 0, 0x10F00);
    emit_mov_imm64(b, 2, 0);
    emit_mov_imm64(b, 3, 0);
    emit_mov_imm64(b, 4, 0);
    emit_mov_imm64(b, 8, 220); /* SYS_clone */
    emit32(b, a64_svc0());
    size_t b_parent = b->len; emit32(b, 0);

    /* === PERSISTENT WORKER LOOP (never exits, sleeps on futex between jobs!) === */
    emit32(b, a64_ldr64(19, 31, 0)); /* x19 = worker_id k */
    emit32(b, a64_ldr64(20, 31, 8)); /* x20 = pool */
    emit_mov_imm64(b, 21, 0);        /* x21 = last_seen_epoch = 0 */
    /* x22 = my_slot = pool + 64 + k * 64 (cache-line isolated!) */
    emit_mov_imm64(b, 9, 64);
    emit32(b, a64_mul(22, 19, 9));
    emit32(b, a64_add_imm(22, 22, 64));
    emit32(b, a64_add(22, 20, 22));

    size_t lbl_wloop = b->len;
    emit32(b, a64_add_imm(23, 20, 16)); /* &pool.epoch */
    /* Spin briefly then futex_wait until pool.epoch != last_seen_epoch */
    emit_mov_imm64(b, 24, 256);
    size_t lbl_wspin = b->len;
    emit32(b, a64_ldar_w(9, 23));
    emit32(b, a64_cmp(9, 21));
    size_t b_gotjob = b->len; emit32(b, 0); /* b.ne got_job */
    emit32(b, 0xD503203Fu); /* yield */
    emit32(b, a64_sub_imm(24, 24, 1));
    emit32(b, a64_cbnz(24, (int32_t)(((int64_t)lbl_wspin - (int64_t)b->len) / 4)));
    emit32(b, a64_mov_reg(0, 23));
    emit_mov_imm64(b, 1, 0); /* FUTEX_WAIT */
    emit32(b, a64_mov_reg(2, 21));
    emit_mov_imm64(b, 3, 0);
    emit_mov_imm64(b, 4, 0);
    emit_mov_imm64(b, 5, 0);
    emit_mov_imm64(b, 8, 98); /* SYS_futex */
    emit32(b, a64_svc0());
    emit32(b, a64_b((int32_t)(((int64_t)lbl_wloop - (int64_t)b->len) / 4)));

    patch32(b, b_gotjob, a64_bcond(COND_NE, (int32_t)((b->len - b_gotjob) / 4)));
    emit32(b, a64_mov_reg(21, 9)); /* last_seen_epoch = cur_epoch */
    /* Compute chunk for worker k: start = k * chunk; count = (k==W-1)?(n-start):chunk */
    emit32(b, a64_ldr64(10, 20, 8));  /* W */
    emit32(b, a64_ldr64(11, 20, 24)); /* data_ptr */
    emit32(b, a64_ldr64(12, 20, 32)); /* n */
    emit32(b, a64_ldr64(13, 20, 40)); /* chunk */
    emit32(b, a64_mul(14, 19, 13));   /* start */
    emit32(b, a64_sub_imm(15, 10, 1));
    emit32(b, a64_cmp(19, 15));
    size_t b_wlast = b->len; emit32(b, 0);
    emit32(b, a64_mov_reg(1, 13));
    size_t b_wcntok = b->len; emit32(b, 0);
    patch32(b, b_wlast, a64_bcond(COND_EQ, (int32_t)((b->len - b_wlast) / 4)));
    emit32(b, a64_sub(1, 12, 14));
    patch32(b, b_wcntok, a64_b((int32_t)((b->len - b_wcntok) / 4)));
    emit_mov_imm64(b, 15, 8);
    emit32(b, a64_mul(14, 14, 15));
    emit32(b, a64_add(0, 11, 14));    /* x0 = chunk ptr */
    emit32(b, a64_bl((int32_t)(((int64_t)sum_neon_off - (int64_t)b->len) / 4)));
    emit32(b, a64_str64(0, 22, 0));   /* store partial sum */
    emit32(b, a64_add_imm(0, 22, 8)); /* &done_epoch */
    emit32(b, a64_stlr_w(21, 0));     /* release-store done_epoch = epoch */
    emit_mov_imm64(b, 1, 1);          /* FUTEX_WAKE */
    emit_mov_imm64(b, 2, 1);
    emit_mov_imm64(b, 3, 0);
    emit_mov_imm64(b, 4, 0);
    emit_mov_imm64(b, 5, 0);
    emit_mov_imm64(b, 8, 98);
    emit32(b, a64_svc0());
    emit32(b, a64_b((int32_t)(((int64_t)lbl_wloop - (int64_t)b->len) / 4)));

    patch32(b, b_parent, a64_cbnz(0, (int32_t)((b->len - b_parent) / 4)));
    emit32(b, a64_add_imm(25, 25, 1));
    emit32(b, a64_b((int32_t)(((int64_t)lbl_spawn - (int64_t)b->len) / 4)));
    patch32(b, b_sdone, a64_bcond(COND_GE, (int32_t)((b->len - b_sdone) / 4)));

    /* === DISPATCH JOB TO PERSISTENT POOL (FAST PATH: ZERO CLONE/MMAP!) === */
    patch32(b, b_already_init, a64_cbnz(9, (int32_t)((b->len - b_already_init) / 4)));
    emit32(b, a64_ldr64(21, 24, 8));  /* W */
    emit32(b, a64_cmp_imm(21, 1));
    emit32(b, a64_bcond(COND_LE, (int32_t)(((int64_t)lbl_single - (int64_t)b->len) / 4)));

    emit32(b, a64_udiv(22, 20, 21));  /* chunk = n / W */
    emit32(b, a64_str64(19, 24, 24)); /* pool.data_ptr */
    emit32(b, a64_str64(20, 24, 32)); /* pool.n */
    emit32(b, a64_str64(22, 24, 40)); /* pool.chunk */
    /* Increment pool.epoch with release semantics & wake all W-1 workers */
    emit32(b, a64_add_imm(0, 24, 16));
    emit32(b, a64_ldr32(23, 0, 0));
    emit32(b, a64_add_imm(23, 23, 1)); /* x23 = new_epoch */
    emit32(b, a64_stlr_w(23, 0));
    emit_mov_imm64(b, 1, 1);           /* FUTEX_WAKE */
    emit32(b, a64_mov_reg(2, 21));     /* wake W */
    emit_mov_imm64(b, 3, 0);
    emit_mov_imm64(b, 4, 0);
    emit_mov_imm64(b, 5, 0);
    emit_mov_imm64(b, 8, 98);
    emit32(b, a64_svc0());

    /* Main thread computes chunk 0 with NEON concurrently! */
    emit32(b, a64_mov_reg(0, 19));
    emit32(b, a64_mov_reg(1, 22));
    emit32(b, a64_bl((int32_t)(((int64_t)sum_neon_off - (int64_t)b->len) / 4)));
    emit32(b, a64_mov_reg(26, 0)); /* total */

    /* Collect partial sums from workers 1..W-1 */
    emit_mov_imm64(b, 25, 1);
    size_t lbl_join = b->len;
    emit32(b, a64_cmp(25, 21));
    size_t b_jdone = b->len; emit32(b, 0);
    emit_mov_imm64(b, 9, 64);
    emit32(b, a64_mul(10, 25, 9));
    emit32(b, a64_add_imm(10, 10, 64));
    emit32(b, a64_add(10, 24, 10));     /* slot */
    emit32(b, a64_add_imm(11, 10, 8));  /* &done_epoch */
    size_t lbl_wait = b->len;
    emit_mov_imm64(b, 14, 512);
    size_t lbl_spin = b->len;
    emit32(b, a64_ldar_w(12, 11));
    emit32(b, a64_cmp(12, 23));
    size_t b_ready = b->len; emit32(b, 0); /* b.eq ready */
    emit32(b, 0xD503203Fu); /* yield */
    emit32(b, a64_sub_imm(14, 14, 1));
    emit32(b, a64_cbnz(14, (int32_t)(((int64_t)lbl_spin - (int64_t)b->len) / 4)));
    emit32(b, a64_mov_reg(0, 11));
    emit_mov_imm64(b, 1, 0); /* FUTEX_WAIT */
    emit32(b, a64_mov_reg(2, 12));
    emit_mov_imm64(b, 3, 0);
    emit_mov_imm64(b, 4, 0);
    emit_mov_imm64(b, 5, 0);
    emit_mov_imm64(b, 8, 98);
    emit32(b, a64_svc0());
    emit32(b, a64_b((int32_t)(((int64_t)lbl_wait - (int64_t)b->len) / 4)));
    patch32(b, b_ready, a64_bcond(COND_EQ, (int32_t)((b->len - b_ready) / 4)));
    emit32(b, a64_ldr64(13, 10, 0));
    emit32(b, a64_add(26, 26, 13));
    emit32(b, a64_add_imm(25, 25, 1));
    emit32(b, a64_b((int32_t)(((int64_t)lbl_join - (int64_t)b->len) / 4)));
    patch32(b, b_jdone, a64_bcond(COND_GE, (int32_t)((b->len - b_jdone) / 4)));
    emit32(b, a64_mov_reg(0, 26));

    patch32(b, b_ret1, a64_b((int32_t)((b->len - b_ret1) / 4)));
    emit32(b, a64_ldp_sp(25, 26, 48));
    emit32(b, a64_ldp_sp(23, 24, 32));
    emit32(b, a64_ldp_sp(21, 22, 16));
    emit32(b, a64_ldp_sp(19, 20, 0));
    emit32(b, a64_add_imm(31, 31, 80));
    emit32(b, a64_ldp_fp_lr_post());
    emit32(b, a64_ret());
}

/* Emit _rt_par_spawn(x0=fn_vaddr, x1=arg0, x2=arg1) -> slot_ptr */
static void emit_rt_par_spawn(CodeBuf *b) {
    emit32(b, a64_stp_fp_lr_pre());
    emit32(b, a64_sub_imm(31, 31, 48));
    emit32(b, a64_stp_sp(19, 20, 0));
    emit32(b, a64_stp_sp(21, 22, 16));
    emit32(b, a64_mov_reg(19, 0));
    emit32(b, a64_mov_reg(20, 1));
    emit32(b, a64_mov_reg(21, 2));

    /* Allocate 64KB thread stack + slot header */
    emit_mov_imm64(b, 0, 0);
    emit_mov_imm64(b, 1, 65536);
    emit_mov_imm64(b, 2, 3);
    emit_mov_imm64(b, 3, 0x22);
    emit_mov_imm64(b, 4, (uint64_t)-1);
    emit_mov_imm64(b, 5, 0);
    emit_mov_imm64(b, 8, 222);
    emit32(b, a64_svc0());
    emit32(b, a64_mov_reg(22, 0)); /* slot */
    emit32(b, a64_str64(19, 22, 0));
    emit32(b, a64_str64(20, 22, 8));
    emit32(b, a64_str64(21, 22, 16));
    emit_mov_imm64(b, 9, 0);
    emit32(b, a64_str64(9, 22, 24));
    emit32(b, a64_str64(9, 22, 32));

    emit_mov_imm64(b, 9, 65520);
    emit32(b, a64_add(1, 22, 9));
    emit32(b, a64_str64(22, 1, 0));
    emit_mov_imm64(b, 0, 0x10F00);
    emit_mov_imm64(b, 2, 0);
    emit_mov_imm64(b, 3, 0);
    emit_mov_imm64(b, 4, 0);
    emit_mov_imm64(b, 8, 220);
    emit32(b, a64_svc0());
    size_t b_par = b->len; emit32(b, 0);

    /* Worker thread */
    emit32(b, a64_ldr64(19, 31, 0));
    emit32(b, a64_ldr64(20, 19, 0));
    emit32(b, a64_ldr64(0, 19, 8));
    emit32(b, a64_ldr64(1, 19, 16));
    emit32(b, a64_blr(20));
    emit32(b, a64_str64(0, 19, 24));
    emit_mov_imm64(b, 9, 1);
    emit32(b, a64_add_imm(0, 19, 32));
    emit32(b, a64_stlr_w(9, 0));
    emit_mov_imm64(b, 1, 1);
    emit_mov_imm64(b, 2, 1);
    emit_mov_imm64(b, 3, 0);
    emit_mov_imm64(b, 4, 0);
    emit_mov_imm64(b, 5, 0);
    emit_mov_imm64(b, 8, 98);
    emit32(b, a64_svc0());
    emit_mov_imm64(b, 0, 0);
    emit_mov_imm64(b, 8, 93);
    emit32(b, a64_svc0());

    patch32(b, b_par, a64_cbnz(0, (int32_t)((b->len - b_par) / 4)));
    emit32(b, a64_mov_reg(0, 22));
    emit32(b, a64_ldp_sp(21, 22, 16));
    emit32(b, a64_ldp_sp(19, 20, 0));
    emit32(b, a64_add_imm(31, 31, 48));
    emit32(b, a64_ldp_fp_lr_post());
    emit32(b, a64_ret());
}

/* Emit _rt_par_join(x0 = slot_ptr) -> result */
static void emit_rt_par_join(CodeBuf *b) {
    emit32(b, a64_stp_fp_lr_pre());
    emit32(b, a64_sub_imm(31, 31, 32));
    emit32(b, a64_stp_sp(19, 20, 0));
    emit32(b, a64_mov_reg(19, 0));
    emit32(b, a64_add_imm(20, 19, 32));
    size_t lbl_w = b->len;
    emit32(b, a64_ldar_w(9, 20));
    size_t b_ok = b->len; emit32(b, 0);
    emit32(b, a64_mov_reg(0, 20));
    emit_mov_imm64(b, 1, 0);
    emit_mov_imm64(b, 2, 0);
    emit_mov_imm64(b, 3, 0);
    emit_mov_imm64(b, 4, 0);
    emit_mov_imm64(b, 5, 0);
    emit_mov_imm64(b, 8, 98);
    emit32(b, a64_svc0());
    emit32(b, a64_b((int32_t)(((int64_t)lbl_w - (int64_t)b->len) / 4)));
    patch32(b, b_ok, a64_cbnz(9, (int32_t)((b->len - b_ok) / 4)));
    emit32(b, a64_ldr64(20, 19, 24)); /* result */
    emit32(b, a64_mov_reg(0, 19));
    emit_mov_imm64(b, 1, 65536);
    emit_mov_imm64(b, 8, 215); /* munmap */
    emit32(b, a64_svc0());
    emit32(b, a64_mov_reg(0, 20));
    emit32(b, a64_ldp_sp(19, 20, 0));
    emit32(b, a64_add_imm(31, 31, 32));
    emit32(b, a64_ldp_fp_lr_post());
    emit32(b, a64_ret());
}

/* Emit _rt_par_map(x0 = xs*, x1 = fn_vaddr) -> out [int] (auto-parallel across cores!) */
static void emit_rt_par_map(CodeBuf *b, size_t ints_new_off, size_t sys_cores_off) {
    emit32(b, a64_stp_fp_lr_pre());
    emit32(b, a64_sub_imm(31, 31, 80));
    emit32(b, a64_stp_sp(19, 20, 0));
    emit32(b, a64_stp_sp(21, 22, 16));
    emit32(b, a64_stp_sp(23, 24, 32));
    emit32(b, a64_stp_sp(25, 26, 48));

    emit32(b, a64_mov_reg(19, 0));    /* xs */
    emit32(b, a64_mov_reg(20, 1));    /* fn_vaddr */
    emit32(b, a64_ldr64(21, 19, 0));  /* n */
    emit32(b, a64_mov_reg(0, 21));
    emit32(b, a64_bl((int32_t)(((int64_t)ints_new_off - (int64_t)b->len) / 4)));
    emit32(b, a64_mov_reg(22, 0));    /* out */

    /* If n < 4096 -> inline scalar loop */
    emit_mov_imm64(b, 9, 4096);
    emit32(b, a64_cmp(21, 9));
    size_t b_par = b->len; emit32(b, 0);
    size_t lbl_seq = b->len;
    emit_mov_imm64(b, 23, 0);
    size_t lbl_sl = b->len;
    emit32(b, a64_cmp(23, 21));
    size_t b_sd = b->len; emit32(b, 0);
    emit32(b, a64_add_imm(9, 19, 8));
    emit32(b, a64_ldr64_idx(0, 9, 23));
    emit32(b, a64_blr(20));
    emit32(b, a64_add_imm(9, 22, 8));
    emit32(b, a64_str64_idx(0, 9, 23));
    emit32(b, a64_add_imm(23, 23, 1));
    emit32(b, a64_b((int32_t)(((int64_t)lbl_sl - (int64_t)b->len) / 4)));
    patch32(b, b_sd, a64_bcond(COND_GE, (int32_t)((b->len - b_sd) / 4)));
    size_t b_ret1 = b->len; emit32(b, 0);

    patch32(b, b_par, a64_bcond(COND_GE, (int32_t)((b->len - b_par) / 4)));
    emit32(b, a64_bl((int32_t)(((int64_t)sys_cores_off - (int64_t)b->len) / 4)));
    emit32(b, a64_mov_reg(23, 0)); /* W */
    emit32(b, a64_cmp_imm(23, 1));
    emit32(b, a64_bcond(COND_LE, (int32_t)(((int64_t)lbl_seq - (int64_t)b->len) / 4)));
    emit32(b, a64_cmp_imm(23, 8));
    size_t b_okw = b->len; emit32(b, 0);
    emit_mov_imm64(b, 23, 8);
    patch32(b, b_okw, a64_bcond(COND_LE, (int32_t)((b->len - b_okw) / 4)));

    /* x24 = chunk = n / W; mmap W * 32768 */
    emit32(b, a64_udiv(24, 21, 23));
    emit_mov_imm64(b, 9, 32768);
    emit32(b, a64_mul(1, 23, 9));
    emit_mov_imm64(b, 0, 0);
    emit_mov_imm64(b, 2, 3);
    emit_mov_imm64(b, 3, 0x22);
    emit_mov_imm64(b, 4, (uint64_t)-1);
    emit_mov_imm64(b, 5, 0);
    emit_mov_imm64(b, 8, 222);
    emit32(b, a64_svc0());
    emit32(b, a64_mov_reg(25, 0)); /* base */

    emit_mov_imm64(b, 26, 1); /* k = 1..W-1 */
    size_t lbl_sp = b->len;
    emit32(b, a64_cmp(26, 23));
    size_t b_spdone = b->len; emit32(b, 0);
    emit_mov_imm64(b, 9, 32768);
    emit32(b, a64_mul(10, 26, 9));
    emit32(b, a64_add(10, 25, 10)); /* slot */
    emit32(b, a64_mul(11, 26, 24)); /* start */
    emit32(b, a64_sub_imm(12, 23, 1));
    emit32(b, a64_cmp(26, 12));
    size_t b_lst = b->len; emit32(b, 0);
    emit32(b, a64_add(13, 11, 24)); /* end = start + chunk */
    size_t b_eok = b->len; emit32(b, 0);
    patch32(b, b_lst, a64_bcond(COND_EQ, (int32_t)((b->len - b_lst) / 4)));
    emit32(b, a64_mov_reg(13, 21)); /* end = n */
    patch32(b, b_eok, a64_b((int32_t)((b->len - b_eok) / 4)));
    /* slot: [0]=xs, [8]=out, [16]=fn, [24]=start, [32]=end, [40]=done */
    emit32(b, a64_str64(19, 10, 0));
    emit32(b, a64_str64(22, 10, 8));
    emit32(b, a64_str64(20, 10, 16));
    emit32(b, a64_str64(11, 10, 24));
    emit32(b, a64_str64(13, 10, 32));
    emit_mov_imm64(b, 14, 0);
    emit32(b, a64_str64(14, 10, 40));
    emit_mov_imm64(b, 9, 32752);
    emit32(b, a64_add(1, 10, 9));
    emit32(b, a64_str64(10, 1, 0));
    emit_mov_imm64(b, 0, 0x10F00);
    emit_mov_imm64(b, 2, 0);
    emit_mov_imm64(b, 3, 0);
    emit_mov_imm64(b, 4, 0);
    emit_mov_imm64(b, 8, 220);
    emit32(b, a64_svc0());
    size_t b_par2 = b->len; emit32(b, 0);

    /* Worker body */
    emit32(b, a64_ldr64(19, 31, 0));  /* slot */
    emit32(b, a64_ldr64(20, 19, 0));  /* xs */
    emit32(b, a64_ldr64(21, 19, 8));  /* out */
    emit32(b, a64_ldr64(22, 19, 16)); /* fn */
    emit32(b, a64_ldr64(23, 19, 24)); /* i = start */
    emit32(b, a64_ldr64(24, 19, 32)); /* end */
    size_t lbl_wl = b->len;
    emit32(b, a64_cmp(23, 24));
    size_t b_wd = b->len; emit32(b, 0);
    emit32(b, a64_add_imm(9, 20, 8));
    emit32(b, a64_ldr64_idx(0, 9, 23));
    emit32(b, a64_blr(22));
    emit32(b, a64_add_imm(9, 21, 8));
    emit32(b, a64_str64_idx(0, 9, 23));
    emit32(b, a64_add_imm(23, 23, 1));
    emit32(b, a64_b((int32_t)(((int64_t)lbl_wl - (int64_t)b->len) / 4)));
    patch32(b, b_wd, a64_bcond(COND_GE, (int32_t)((b->len - b_wd) / 4)));
    emit_mov_imm64(b, 9, 1);
    emit32(b, a64_add_imm(0, 19, 40));
    emit32(b, a64_stlr_w(9, 0));
    emit_mov_imm64(b, 1, 1);
    emit_mov_imm64(b, 2, 1);
    emit_mov_imm64(b, 3, 0);
    emit_mov_imm64(b, 4, 0);
    emit_mov_imm64(b, 5, 0);
    emit_mov_imm64(b, 8, 98);
    emit32(b, a64_svc0());
    emit_mov_imm64(b, 0, 0);
    emit_mov_imm64(b, 8, 93);
    emit32(b, a64_svc0());

    patch32(b, b_par2, a64_cbnz(0, (int32_t)((b->len - b_par2) / 4)));
    emit32(b, a64_add_imm(26, 26, 1));
    emit32(b, a64_b((int32_t)(((int64_t)lbl_sp - (int64_t)b->len) / 4)));
    patch32(b, b_spdone, a64_bcond(COND_GE, (int32_t)((b->len - b_spdone) / 4)));

    /* Main thread processes chunk 0: [0..chunk) */
    emit_mov_imm64(b, 26, 0);
    size_t lbl_m0 = b->len;
    emit32(b, a64_cmp(26, 24));
    size_t b_m0d = b->len; emit32(b, 0);
    emit32(b, a64_add_imm(9, 19, 8));
    emit32(b, a64_ldr64_idx(0, 9, 26));
    emit32(b, a64_blr(20));
    emit32(b, a64_add_imm(9, 22, 8));
    emit32(b, a64_str64_idx(0, 9, 26));
    emit32(b, a64_add_imm(26, 26, 1));
    emit32(b, a64_b((int32_t)(((int64_t)lbl_m0 - (int64_t)b->len) / 4)));
    patch32(b, b_m0d, a64_bcond(COND_GE, (int32_t)((b->len - b_m0d) / 4)));

    /* Join workers 1..W-1 */
    emit_mov_imm64(b, 26, 1);
    size_t lbl_j = b->len;
    emit32(b, a64_cmp(26, 23));
    size_t b_jd = b->len; emit32(b, 0);
    emit_mov_imm64(b, 9, 32768);
    emit32(b, a64_mul(10, 26, 9));
    emit32(b, a64_add(10, 25, 10));
    emit32(b, a64_add_imm(11, 10, 40));
    size_t lbl_jw = b->len;
    emit32(b, a64_ldar_w(12, 11));
    size_t b_jr = b->len; emit32(b, 0);
    emit32(b, a64_mov_reg(0, 11));
    emit_mov_imm64(b, 1, 0);
    emit_mov_imm64(b, 2, 0);
    emit_mov_imm64(b, 3, 0);
    emit_mov_imm64(b, 4, 0);
    emit_mov_imm64(b, 5, 0);
    emit_mov_imm64(b, 8, 98);
    emit32(b, a64_svc0());
    emit32(b, a64_b((int32_t)(((int64_t)lbl_jw - (int64_t)b->len) / 4)));
    patch32(b, b_jr, a64_cbnz(12, (int32_t)((b->len - b_jr) / 4)));
    emit32(b, a64_add_imm(26, 26, 1));
    emit32(b, a64_b((int32_t)(((int64_t)lbl_j - (int64_t)b->len) / 4)));
    patch32(b, b_jd, a64_bcond(COND_GE, (int32_t)((b->len - b_jd) / 4)));

    /* munmap scratch */
    emit32(b, a64_mov_reg(0, 25));
    emit_mov_imm64(b, 9, 32768);
    emit32(b, a64_mul(1, 23, 9));
    emit_mov_imm64(b, 8, 215);
    emit32(b, a64_svc0());

    patch32(b, b_ret1, a64_b((int32_t)((b->len - b_ret1) / 4)));
    emit32(b, a64_mov_reg(0, 22));
    emit32(b, a64_ldp_sp(25, 26, 48));
    emit32(b, a64_ldp_sp(23, 24, 32));
    emit32(b, a64_ldp_sp(21, 22, 16));
    emit32(b, a64_ldp_sp(19, 20, 0));
    emit32(b, a64_add_imm(31, 31, 80));
    emit32(b, a64_ldp_fp_lr_post());
    emit32(b, a64_ret());
}

typedef struct BpfInsn {
    uint16_t code;
    uint8_t jt;
    uint8_t jf;
    uint32_t k;
} BpfInsn;

/* Emit _rt_seq_new(x0 = cap) -> growable [int] with pre-header [ptr-8]=cap, [ptr+0]=len=0 */
static void emit_rt_seq_new(CodeBuf *b) {
    emit32(b, a64_stp_fp_lr_pre());
    emit32(b, a64_sub_imm(31, 31, 32));
    emit32(b, a64_stp_sp(19, 20, 0));
    emit32(b, a64_mov_reg(19, 0));    /* cap */
    emit32(b, a64_add_imm(1, 0, 2));  /* (cap + 2) * 8 bytes */
    emit_mov_imm64(b, 9, 8);
    emit32(b, a64_mul(1, 1, 9));
    emit_mov_imm64(b, 0, 0);
    emit_mov_imm64(b, 2, 3);
    emit_mov_imm64(b, 3, 0x22);
    emit_mov_imm64(b, 4, (uint64_t)-1);
    emit_mov_imm64(b, 5, 0);
    emit_mov_imm64(b, 8, 222);
    emit32(b, a64_svc0());
    emit32(b, a64_str64(19, 0, 0));   /* [base+0] = cap */
    emit_mov_imm64(b, 9, 0);
    emit32(b, a64_str64(9, 0, 8));    /* [base+8] = len = 0 */
    emit32(b, a64_add_imm(0, 0, 8));  /* return base+8 so [seq+0]=len! */
    emit32(b, a64_ldp_sp(19, 20, 0));
    emit32(b, a64_add_imm(31, 31, 32));
    emit32(b, a64_ldp_fp_lr_post());
    emit32(b, a64_ret());
}

/* Emit _rt_map_new(x0 = key_is_str) -> map* {cap=256, len=0, key_is_str, entries_ptr} */
static void emit_rt_map_new(CodeBuf *b) {
    emit32(b, a64_stp_fp_lr_pre());
    emit32(b, a64_sub_imm(31, 31, 32));
    emit32(b, a64_stp_sp(19, 20, 0));
    emit32(b, a64_mov_reg(19, 0));
    /* Allocate 32B header + 256 * 24B entries = 6176B (rounded up by mmap to 8192B) */
    emit_mov_imm64(b, 0, 0);
    emit_mov_imm64(b, 1, 8192);
    emit_mov_imm64(b, 2, 3);
    emit_mov_imm64(b, 3, 0x22);
    emit_mov_imm64(b, 4, (uint64_t)-1);
    emit_mov_imm64(b, 5, 0);
    emit_mov_imm64(b, 8, 222);
    emit32(b, a64_svc0());
    emit_mov_imm64(b, 9, 256);
    emit_mov_imm64(b, 10, 0);
    emit32(b, a64_add_imm(11, 0, 32));
    emit32(b, a64_str64(9, 0, 0));    /* cap = 256 */
    emit32(b, a64_str64(10, 0, 8));   /* len = 0 */
    emit32(b, a64_str64(19, 0, 16));  /* key_is_str */
    emit32(b, a64_str64(11, 0, 24));  /* entries ptr */
    emit32(b, a64_ldp_sp(19, 20, 0));
    emit32(b, a64_add_imm(31, 31, 32));
    emit32(b, a64_ldp_fp_lr_post());
    emit32(b, a64_ret());
}

/* Emit _rt_map_find(x0 = map*, x1 = key) -> x0 = slot_ptr (state=1 if found, 0 if empty) */
static void emit_rt_map_find(CodeBuf *b) {
    /* x9=entries, x10=cap-1(mask), x11=key_is_str, x12=idx(hash) */
    emit32(b, a64_ldr64(10, 0, 0));
    emit32(b, a64_sub_imm(10, 10, 1));
    emit32(b, a64_ldr64(11, 0, 16));
    emit32(b, a64_ldr64(9, 0, 24));

    /* Hash key into x12 */
    size_t b_str_hash = b->len; emit32(b, 0); /* cbnz x11, str_hash */
    emit_mov_imm64(b, 13, 0x9E3779B97F4A7C15ULL);
    emit32(b, a64_mul(12, 1, 13));
    emit_mov_imm64(b, 14, 56);
    emit32(b, a64_asrv(12, 12, 14));
    emit32(b, a64_and(12, 12, 10));
    size_t b_probe = b->len; emit32(b, 0);

    patch32(b, b_str_hash, a64_cbnz(11, (int32_t)((b->len - b_str_hash) / 4)));
    /* FNV-1a over str {ptr, len} */
    emit32(b, a64_ldr64(13, 1, 0)); /* ptr */
    emit32(b, a64_ldr64(14, 1, 8)); /* len */
    emit_mov_imm64(b, 12, 2166136261ULL);
    emit_mov_imm64(b, 15, 0);
    size_t lbl_sh = b->len;
    emit32(b, a64_cmp(15, 14));
    size_t b_shd = b->len; emit32(b, 0);
    emit32(b, a64_add(16, 13, 15));
    emit32(b, a64_ldrb(16, 16, 0));
    emit32(b, a64_eor(12, 12, 16));
    emit_mov_imm64(b, 16, 16777619ULL);
    emit32(b, a64_mul(12, 12, 16));
    emit32(b, a64_add_imm(15, 15, 1));
    emit32(b, a64_b((int32_t)(((int64_t)lbl_sh - (int64_t)b->len) / 4)));
    patch32(b, b_shd, a64_bcond(COND_GE, (int32_t)((b->len - b_shd) / 4)));
    emit32(b, a64_and(12, 12, 10));

    /* Linear probe loop */
    patch32(b, b_probe, a64_b((int32_t)((b->len - b_probe) / 4)));
    size_t lbl_pr = b->len;
    emit_mov_imm64(b, 13, 24);
    emit32(b, a64_mul(14, 12, 13));
    emit32(b, a64_add(0, 9, 14));    /* x0 = slot_ptr */
    emit32(b, a64_ldr64(15, 0, 0));  /* state */
    size_t b_empty = b->len; emit32(b, 0); /* cbz x15, ret_slot */
    emit32(b, a64_ldr64(16, 0, 8));  /* slot.key */

    /* Compare slot.key (x16) with key (x1) */
    size_t b_scmp = b->len; emit32(b, 0); /* cbnz x11, str_cmp */
    emit32(b, a64_cmp(16, 1));
    size_t b_eq1 = b->len; emit32(b, 0);
    size_t b_next1 = b->len; emit32(b, 0);

    patch32(b, b_scmp, a64_cbnz(11, (int32_t)((b->len - b_scmp) / 4)));
    /* String compare x16 vs x1 */
    emit32(b, a64_ldr64(2, 16, 8));  /* len1 */
    emit32(b, a64_ldr64(3, 1, 8));   /* len2 */
    emit32(b, a64_cmp(2, 3));
    size_t b_sne = b->len; emit32(b, 0);
    emit32(b, a64_ldr64(4, 16, 0));  /* p1 */
    emit32(b, a64_ldr64(5, 1, 0));   /* p2 */
    emit_mov_imm64(b, 6, 0);
    size_t lbl_sc = b->len;
    emit32(b, a64_cmp(6, 2));
    size_t b_seq = b->len; emit32(b, 0); /* b.ge match! */
    emit32(b, a64_add(7, 4, 6)); emit32(b, a64_ldrb(7, 7, 0));
    emit32(b, a64_add(15, 5, 6)); emit32(b, a64_ldrb(15, 15, 0));
    emit32(b, a64_cmp(7, 15));
    size_t b_sne2 = b->len; emit32(b, 0);
    emit32(b, a64_add_imm(6, 6, 1));
    emit32(b, a64_b((int32_t)(((int64_t)lbl_sc - (int64_t)b->len) / 4)));

    size_t lbl_next = b->len;
    patch32(b, b_next1, a64_b((int32_t)((lbl_next - b_next1) / 4)));
    patch32(b, b_sne, a64_bcond(COND_NE, (int32_t)((lbl_next - b_sne) / 4)));
    patch32(b, b_sne2, a64_bcond(COND_NE, (int32_t)((lbl_next - b_sne2) / 4)));
    emit32(b, a64_add_imm(12, 12, 1));
    emit32(b, a64_and(12, 12, 10));
    emit32(b, a64_b((int32_t)(((int64_t)lbl_pr - (int64_t)b->len) / 4)));

    size_t lbl_ret = b->len;
    patch32(b, b_empty, a64_cbz(15, (int32_t)((lbl_ret - b_empty) / 4)));
    patch32(b, b_eq1, a64_bcond(COND_EQ, (int32_t)((lbl_ret - b_eq1) / 4)));
    patch32(b, b_seq, a64_bcond(COND_GE, (int32_t)((lbl_ret - b_seq) / 4)));
    emit32(b, a64_ret());
}

/* _rt_map_get(x0 = map*, x1 = key) -> val or NONE_SENTINEL */
static void emit_rt_map_get(CodeBuf *b, size_t find_off) {
    emit32(b, a64_stp_fp_lr_pre());
    emit32(b, a64_bl((int32_t)(((int64_t)find_off - (int64_t)b->len) / 4)));
    emit32(b, a64_ldr64(9, 0, 0)); /* state */
    size_t b_miss = b->len; emit32(b, 0);
    emit32(b, a64_ldr64(0, 0, 16));
    size_t b_done = b->len; emit32(b, 0);
    patch32(b, b_miss, a64_cbz(9, (int32_t)((b->len - b_miss) / 4)));
    emit_mov_imm64(b, 0, 0x8000000000000000ULL);
    patch32(b, b_done, a64_b((int32_t)((b->len - b_done) / 4)));
    emit32(b, a64_ldp_fp_lr_post());
    emit32(b, a64_ret());
}

/* _rt_map_has(x0 = map*, x1 = key) -> bool */
static void emit_rt_map_has(CodeBuf *b, size_t find_off) {
    emit32(b, a64_stp_fp_lr_pre());
    emit32(b, a64_bl((int32_t)(((int64_t)find_off - (int64_t)b->len) / 4)));
    emit32(b, a64_ldr64(0, 0, 0)); /* 0 or 1 */
    emit32(b, a64_ldp_fp_lr_post());
    emit32(b, a64_ret());
}

/* _rt_map_set(x0 = map*, x1 = key, x2 = val) */
static void emit_rt_map_set(CodeBuf *b, size_t find_off) {
    emit32(b, a64_stp_fp_lr_pre());
    emit32(b, a64_sub_imm(31, 31, 32));
    emit32(b, a64_stp_sp(19, 20, 0));
    emit32(b, a64_str64(21, 31, 16));
    emit32(b, a64_mov_reg(19, 0)); /* map */
    emit32(b, a64_mov_reg(20, 1)); /* key */
    emit32(b, a64_mov_reg(21, 2)); /* val */
    emit32(b, a64_bl((int32_t)(((int64_t)find_off - (int64_t)b->len) / 4)));
    emit32(b, a64_ldr64(9, 0, 0));
    size_t b_exists = b->len; emit32(b, 0);
    emit_mov_imm64(b, 10, 1);
    emit32(b, a64_str64(10, 0, 0));
    emit32(b, a64_str64(20, 0, 8));
    emit32(b, a64_ldr64(11, 19, 8));
    emit32(b, a64_add_imm(11, 11, 1));
    emit32(b, a64_str64(11, 19, 8));
    patch32(b, b_exists, a64_cbnz(9, (int32_t)((b->len - b_exists) / 4)));
    emit32(b, a64_str64(21, 0, 16));
    emit32(b, a64_ldr64(21, 31, 16));
    emit32(b, a64_ldp_sp(19, 20, 0));
    emit32(b, a64_add_imm(31, 31, 32));
    emit32(b, a64_ldp_fp_lr_post());
    emit32(b, a64_ret());
}

/* =========================================================================
 * Compile Entire NeoIR Module -> AArch64 Machine Code + Linux ELF64 Binary
 * ========================================================================= */

bool codegen_aarch64_elf(const IrModule *mod, const char *out_path,
                         bool sandbox, size_t *out_file_size) {
    CodeBuf code;
    cb_init(&code);

    size_t *fn_offs = (size_t *)calloc(mod->fn_count, sizeof(size_t));
    CallPatch *call_patches = NULL;     size_t call_cnt = 0, call_cap = 0;
    StrPatch *str_patches = NULL;       size_t str_cnt = 0, str_cap = 0;
    FnAddrPatch *fnaddr_patches = NULL; size_t fnaddr_cnt = 0, fnaddr_cap = 0;

    #define ADD_FNADDR_PATCH(o, r, fi) do { \
        if (fnaddr_cnt >= fnaddr_cap) { \
            fnaddr_cap = fnaddr_cap ? fnaddr_cap * 2 : 32; \
            fnaddr_patches = (FnAddrPatch *)realloc(fnaddr_patches, fnaddr_cap * sizeof(FnAddrPatch)); \
        } \
        fnaddr_patches[fnaddr_cnt].off = (o); \
        fnaddr_patches[fnaddr_cnt].reg = (r); \
        fnaddr_patches[fnaddr_cnt].fn_idx = (fi); \
        fnaddr_cnt++; \
    } while (0)

    #define ADD_CALL_PATCH(o, t) do { \
        if (call_cnt >= call_cap) { \
            call_cap = call_cap ? call_cap * 2 : 64; \
            call_patches = (CallPatch *)realloc(call_patches, call_cap * sizeof(CallPatch)); \
        } \
        call_patches[call_cnt].off = (o); \
        call_patches[call_cnt].target_fn = (t); \
        call_cnt++; \
    } while (0)

    #define ADD_STR_PATCH(o, r, id) do { \
        if (str_cnt >= str_cap) { \
            str_cap = str_cap ? str_cap * 2 : 64; \
            str_patches = (StrPatch *)realloc(str_patches, str_cap * sizeof(StrPatch)); \
        } \
        str_patches[str_cnt].off = (o); \
        str_patches[str_cnt].reg = (r); \
        str_patches[str_cnt].str_id = (id); \
        str_cnt++; \
    } while (0)

    /* 1. Emit _start entry stub */
    RtOffsets rt;
    memset(&rt, 0, sizeof(rt));
    rt.start = code.len;
    emit32(&code, a64_add_imm(28, 31, 0)); /* x28 = initial Linux SP (argc/argv) */
    size_t seccomp_fprog_patch_off = 0;
    if (sandbox) {
        /* prctl(PR_SET_NO_NEW_PRIVS=38, 1, 0, 0, 0) */
        emit_mov_imm64(&code, 0, 38);
        emit_mov_imm64(&code, 1, 1);
        emit_mov_imm64(&code, 2, 0);
        emit_mov_imm64(&code, 3, 0);
        emit_mov_imm64(&code, 4, 0);
        emit_mov_imm64(&code, 8, 167); /* SYS_prctl */
        emit32(&code, a64_svc0());
        /* prctl(PR_SET_SECCOMP=22, SECCOMP_MODE_FILTER=2, &fprog, 0, 0) */
        emit_mov_imm64(&code, 0, 22);
        emit_mov_imm64(&code, 1, 2);
        seccomp_fprog_patch_off = code.len;
        emit_mov_imm64_fixed4(&code, 2, 0); /* patched to fprog vaddr in .rodata */
        emit_mov_imm64(&code, 3, 0);
        emit_mov_imm64(&code, 4, 0);
        emit_mov_imm64(&code, 8, 167); /* SYS_prctl */
        emit32(&code, a64_svc0());
    }
    ADD_CALL_PATCH(code.len, mod->entry_fn);
    emit32(&code, 0);               /* bl entry_fn */
    /* x0 holds exit code -> SYS_exit_group(x0) */
    emit_mov_imm64(&code, 8, 94);
    emit32(&code, a64_svc0());

    /* 2. Tree-shake runtime helpers: only emit helpers actually used by this binary! */
    bool need_pstr = false, need_pnl = false, need_pint = false, need_pbool = false, need_pflt = false;
    bool need_arg = false, need_bnew = false, need_inew = false, need_fsr = false, need_fsw = false;
    bool need_cores = false, need_ram = false, need_sum = false, need_rsum = false, need_pmap = false, need_pspawn = false;
    bool need_map = false, need_snew = false;
    for (size_t f = 0; f < mod->fn_count; f++) {
        for (size_t i = 0; i < mod->funcs[f].inst_count; i++) {
            switch (mod->funcs[f].insts[i].op) {
                case IR_PRINT_STR: need_pstr = true; break;
                case IR_PRINT_NL: need_pnl = true; break;
                case IR_PRINT_INT: need_pint = true; break;
                case IR_PRINT_BOOL: need_pbool = true; break;
                case IR_PRINT_FLOAT: need_pflt = true; need_pint = true; break;
                case IR_ARG_AT: need_arg = true; break;
                case IR_BYTES_NEW: need_bnew = true; break;
                case IR_INTS_NEW: need_inew = true; break;
                case IR_FS_READ: need_fsr = true; break;
                case IR_FS_WRITE_EXEC: need_fsw = true; break;
                case IR_SYS_CORES: need_cores = true; break;
                case IR_SYS_RAM_MB: need_ram = true; break;
                case IR_SEQ_SUM_AUTO: need_sum = true; need_cores = true; break;
                case IR_RANGE_SUM_NEON: need_rsum = true; break;
                case IR_PAR_MAP: need_pmap = true; need_inew = true; need_cores = true; break;
                case IR_PAR_SPAWN: case IR_PAR_JOIN: need_pspawn = true; break;
                case IR_MAP_NEW: case IR_MAP_GET: case IR_MAP_SET: case IR_MAP_HAS: need_map = true; break;
                case IR_SEQ_NEW: need_snew = true; break;
                default: break;
            }
        }
    }

    if (need_pstr)  { rt.print_str = code.len;   emit_rt_print_str(&code); }
    if (need_pnl)   { rt.print_nl = code.len;    emit_rt_print_nl(&code); }
    if (need_pint)  { rt.print_int = code.len;   emit_rt_print_int(&code); }
    if (need_pbool) { rt.print_bool = code.len;  emit_rt_print_bool(&code); }
    if (need_pflt)  { rt.print_float = code.len; emit_rt_print_float(&code, rt.print_int); }

    size_t trap_msg_offs[6], trap_len_offs[6];
    rt.trap = code.len;
    emit_rt_trap(&code, trap_msg_offs, trap_len_offs);

    if (need_arg)    { rt.arg_at = code.len;        emit_rt_arg_at(&code, rt.trap); }
    if (need_bnew)   { rt.bytes_new = code.len;     emit_rt_bytes_new(&code); }
    if (need_inew)   { rt.ints_new = code.len;      emit_rt_ints_new(&code); }
    if (need_fsr)    { rt.fs_read = code.len;       emit_rt_fs_read(&code); }
    if (need_fsw)    { rt.fs_write_exec = code.len; emit_rt_fs_write_exec(&code); }
    if (need_cores)  { rt.sys_cores = code.len;     emit_rt_sys_cores(&code); }
    if (need_ram)    { rt.sys_ram_mb = code.len;    emit_rt_sys_ram_mb(&code); }
    if (need_sum)    { rt.sum_neon = code.len;      emit_rt_sum_neon(&code);
                       rt.sum_auto = code.len;      emit_rt_sum_auto(&code, rt.sum_neon, rt.sys_cores); }
    if (need_rsum)   { rt.range_sum_neon = code.len; emit_rt_range_sum_neon(&code); }
    if (need_pmap)   { rt.par_map = code.len;       emit_rt_par_map(&code, rt.ints_new, rt.sys_cores); }
    if (need_pspawn) { rt.par_spawn = code.len;     emit_rt_par_spawn(&code);
                       rt.par_join = code.len;      emit_rt_par_join(&code); }
    if (need_map)    { rt.map_new = code.len;       emit_rt_map_new(&code);
                       rt.map_find = code.len;      emit_rt_map_find(&code);
                       rt.map_get = code.len;       emit_rt_map_get(&code, rt.map_find);
                       rt.map_set = code.len;       emit_rt_map_set(&code, rt.map_find);
                       rt.map_has = code.len;       emit_rt_map_has(&code, rt.map_find); }
    if (need_snew)   { rt.seq_new = code.len;       emit_rt_seq_new(&code); }

    size_t *label_offs = (size_t *)calloc(8192, sizeof(size_t));
    BranchPatch *bpatches = (BranchPatch *)calloc(16384, sizeof(BranchPatch));

    /* 3. Emit each NeoIR function */
    for (size_t fi = 0; fi < mod->fn_count; fi++) {
        const IrFunc *F = &mod->funcs[fi];
        fn_offs[fi] = code.len;

        /* Shrink-Wrapped Accumulator-TCO + 1-Level Self-Inlining for pure binary additive self-recursion! */
        if (F->has_add_tco && F->tco_base_hi >= 0 && F->tco_base_hi <= 4095 &&
            F->tco_step1 > 0 && F->tco_step1 <= 4095 && F->tco_step2 > 0 && F->tco_step2 <= 4095) {
            uint32_t K = (uint32_t)F->tco_base_hi;
            uint32_t d1 = (uint32_t)F->tco_step1;
            uint32_t d2 = (uint32_t)F->tco_step2;
            emit32(&code, a64_cmp_imm(0, K));
            size_t b_base = code.len; emit32(&code, 0); /* b.le ret_leaf (ZERO stack!) */
            emit32(&code, 0xA9BE7BFDu);                 /* stp x29, x30, [sp, #-32]! */
            emit32(&code, a64_stp_sp(19, 20, 16));
            emit32(&code, a64_mov_reg(19, 0));          /* x19 = n */
            emit_mov_imm64(&code, 20, 0);               /* x20 = acc = 0 */

            size_t lbl_tco = code.len;
            /* Inline 1 level: m = n - d1; if m <= K { acc += m } else { expand f(m-d1) + f(m-d2) } */
            emit32(&code, a64_sub_imm(9, 19, d1));      /* x9 = m = n - d1 */
            emit32(&code, a64_cmp_imm(9, K));
            size_t b_m_rec = code.len; emit32(&code, 0); /* b.gt m_recurse */
            emit32(&code, a64_adds(20, 20, 9));          /* acc += m (zero BL!) */
            size_t b_ok_m0 = code.len; emit32(&code, 0);
            emit_mov_imm64(&code, 0, 101);
            ADD_CALL_PATCH(code.len, RT_TRAP); emit32(&code, 0);
            patch32(&code, b_ok_m0, a64_bcond(COND_VC, (int32_t)((code.len - b_ok_m0) / 4)));
            size_t b_after_m = code.len; emit32(&code, 0);

            patch32(&code, b_m_rec, a64_bcond(COND_GT, (int32_t)((code.len - b_m_rec) / 4)));
            /* Expand f(m) = f(m - d1) + f(m - d2), avoiding BL whenever either sub-arg <= K! */
            /* Branch A: a1 = m - d1 */
            emit32(&code, a64_sub_imm(0, 9, d1));
            emit32(&code, a64_cmp_imm(0, K));
            size_t b_a1_leaf = code.len; emit32(&code, 0);
            emit32(&code, a64_bl((int32_t)(((int64_t)fn_offs[fi] - (int64_t)code.len) / 4)));
            patch32(&code, b_a1_leaf, a64_bcond(COND_LE, (int32_t)((code.len - b_a1_leaf) / 4)));
            emit32(&code, a64_adds(20, 20, 0));
            size_t b_ok1 = code.len; emit32(&code, 0);
            emit_mov_imm64(&code, 0, 101);
            ADD_CALL_PATCH(code.len, RT_TRAP); emit32(&code, 0);
            patch32(&code, b_ok1, a64_bcond(COND_VC, (int32_t)((code.len - b_ok1) / 4)));

            /* Branch B: a2 = (n - d1) - d2 */
            emit32(&code, a64_sub_imm(0, 19, d1 + d2));
            emit32(&code, a64_cmp_imm(0, K));
            size_t b_a2_leaf = code.len; emit32(&code, 0);
            emit32(&code, a64_bl((int32_t)(((int64_t)fn_offs[fi] - (int64_t)code.len) / 4)));
            patch32(&code, b_a2_leaf, a64_bcond(COND_LE, (int32_t)((code.len - b_a2_leaf) / 4)));
            emit32(&code, a64_adds(20, 20, 0));
            size_t b_ok2 = code.len; emit32(&code, 0);
            emit_mov_imm64(&code, 0, 101);
            ADD_CALL_PATCH(code.len, RT_TRAP); emit32(&code, 0);
            patch32(&code, b_ok2, a64_bcond(COND_VC, (int32_t)((code.len - b_ok2) / 4)));

            patch32(&code, b_after_m, a64_b((int32_t)((code.len - b_after_m) / 4)));
            emit32(&code, a64_sub_imm(19, 19, d2));
            emit32(&code, a64_cmp_imm(19, K));
            emit32(&code, a64_bcond(COND_GT, (int32_t)(((int64_t)lbl_tco - (int64_t)code.len) / 4)));

            emit32(&code, a64_adds(0, 20, 19));         /* overflow-checked! */
            size_t b_ok3 = code.len; emit32(&code, 0);
            emit_mov_imm64(&code, 0, 101);
            ADD_CALL_PATCH(code.len, RT_TRAP); emit32(&code, 0);
            patch32(&code, b_ok3, a64_bcond(COND_VC, (int32_t)((code.len - b_ok3) / 4)));
            emit32(&code, a64_ldp_sp(19, 20, 16));
            emit32(&code, 0xA8C27BFDu);                 /* ldp x29, x30, [sp], #32 */
            patch32(&code, b_base, a64_bcond(COND_LE, (int32_t)((code.len - b_base) / 4)));
            emit32(&code, a64_ret());
            continue;
        }

        /* Loop-weighted Register Allocation into callee-saved x19..x26 (8 regs) */
        int *vreg_reg = (int *)malloc((F->num_vregs ? F->num_vregs : 1) * sizeof(int));
        uint64_t *scores = (uint64_t *)calloc(F->num_vregs ? F->num_vregs : 1, sizeof(uint64_t));
        for (uint32_t v = 0; v < F->num_vregs; v++) vreg_reg[v] = -1;

        /* Identify instructions inside backward-branch loops */
        uint8_t *in_loop = (uint8_t *)calloc(F->inst_count ? F->inst_count : 1, 1);
        int32_t *lbl_pos = (int32_t *)malloc(8192 * sizeof(int32_t));
        for (int l = 0; l < 8192; l++) lbl_pos[l] = -1;
        for (size_t i = 0; i < F->inst_count; i++) {
            const IrInst *ins = &F->insts[i];
            if (ins->op == IR_LABEL && ins->imm >= 0 && ins->imm < 8192) {
                lbl_pos[ins->imm] = (int32_t)i;
            } else if ((ins->op == IR_JMP || ins->op == IR_JZ || ins->op == IR_JNZ) &&
                       ins->imm >= 0 && ins->imm < 8192 && lbl_pos[ins->imm] >= 0) {
                for (size_t k = (size_t)lbl_pos[ins->imm]; k <= i; k++) in_loop[k] = 1;
            }
        }
        free(lbl_pos);

        for (size_t i = 0; i < F->inst_count; i++) {
            const IrInst *ins = &F->insts[i];
            uint64_t w = in_loop[i] ? 16u : 1u;
            if (ins->dst >= 0 && (uint32_t)ins->dst < F->num_vregs) scores[ins->dst] += w;
            if (ins->src1 >= 0 && (uint32_t)ins->src1 < F->num_vregs) scores[ins->src1] += w;
            if (ins->src2 >= 0 && (uint32_t)ins->src2 < F->num_vregs) scores[ins->src2] += w;
            if (ins->op == IR_CALL) {
                for (uint32_t a = 0; a < ins->arg_count; a++) {
                    if (ins->args[a] >= 0 && (uint32_t)ins->args[a] < F->num_vregs)
                        scores[ins->args[a]] += w;
                }
            }
        }
        free(in_loop);

        uint32_t n_used_regs = 0;
        for (int k = 0; k < 8; k++) {
            uint64_t best_sc = 2; /* must be used at least twice */
            int32_t best_v = -1;
            for (uint32_t v = 0; v < F->num_vregs; v++) {
                if (vreg_reg[v] < 0 && scores[v] >= best_sc) {
                    best_sc = scores[v];
                    best_v = (int32_t)v;
                }
            }
            if (best_v < 0) break;
            vreg_reg[best_v] = 19 + k;
            n_used_regs++;
        }
        free(scores);

        uint32_t save_pairs = (n_used_regs + 1u) / 2u;
        uint32_t save_bytes = save_pairs * 16u;
        uint32_t vreg_bytes = F->num_vregs * 8u;
        uint32_t frame = (save_bytes + vreg_bytes + F->stack_bytes + 15u) & ~15u;
        if (frame < 16u) frame = 16u;

        #define emit_load_vreg(cb, rt, vr)  emit_load_vreg_off((cb), (rt), (vr), save_bytes, vreg_reg)
        #define emit_store_vreg(cb, rt, vr) emit_store_vreg_off((cb), (rt), (vr), save_bytes, vreg_reg)

        /* Prologue */
        emit32(&code, a64_stp_fp_lr_pre());
        emit32(&code, a64_add_imm(29, 31, 0)); /* mov x29, sp */
        if (frame <= 4095u) {
            emit32(&code, a64_sub_imm(31, 31, frame));
        } else {
            emit_mov_imm64(&code, 16, frame);
            emit32(&code, a64_sub_sp_reg(16));
        }
        for (uint32_t pr = 0; pr < save_pairs; pr++) {
            emit32(&code, a64_stp_sp(19 + (int)(pr * 2), 20 + (int)(pr * 2), pr * 16u));
        }

        /* Save incoming arguments x0..x7 into vregs 0..param_count-1 */
        for (uint32_t p = 0; p < F->param_count && p < 8; p++) {
            emit_store_vreg(&code, (int)p, (int32_t)p);
        }

        /* Per-function label table & branch patches */
        memset(label_offs, 0, 8192 * sizeof(size_t));
        size_t bp_cnt = 0;

        for (size_t i = 0; i < F->inst_count; i++) {
            const IrInst *ins = &F->insts[i];
            switch (ins->op) {
                case IR_NOP:
                    break;

                case IR_LABEL:
                    if (ins->imm >= 0 && ins->imm < 8192) label_offs[ins->imm] = code.len;
                    break;

                case IR_CONST_INT: {
                    /* Peephole: CONST_INT(1) + ADD_WRAP(tmp, v, c1) + COPY(v, tmp) -> ADD r_v, r_v, #1 */
                    if (ins->imm >= 0 && ins->imm <= 4095 &&
                        i + 2 < F->inst_count &&
                        F->insts[i + 1].op == IR_ADD_WRAP &&
                        F->insts[i + 1].src2 == ins->dst &&
                        F->insts[i + 2].op == IR_COPY &&
                        F->insts[i + 2].src1 == F->insts[i + 1].dst &&
                        F->insts[i + 2].dst == F->insts[i + 1].src1) {
                        int32_t v = F->insts[i + 1].src1;
                        int rs = get_vreg_in(&code, v, 9, save_bytes, vreg_reg);
                        int rd = (vreg_reg[v] >= 0) ? vreg_reg[v] : 9;
                        emit32(&code, a64_add_imm(rd, rs, (uint32_t)ins->imm));
                        if (vreg_reg[v] < 0) emit_store_vreg(&code, rd, v);
                        i += 2;
                        break;
                    }
                    int rd = (ins->dst >= 0 && vreg_reg[ins->dst] >= 0) ? vreg_reg[ins->dst] : 9;
                    emit_mov_imm64(&code, rd, (uint64_t)ins->imm);
                    if (ins->dst >= 0 && vreg_reg[ins->dst] < 0) emit_store_vreg(&code, rd, ins->dst);
                    break;
                }

                case IR_CONST_FLOAT: {
                    uint64_t bits = 0;
                    memcpy(&bits, &ins->fimm, 8);
                    emit_mov_imm64(&code, 9, bits);
                    emit_store_vreg(&code, 9, ins->dst);
                    break;
                }

                case IR_CONST_STR:
                    ADD_STR_PATCH(code.len, 9, (uint32_t)ins->imm);
                    emit_mov_imm64_fixed4(&code, 9, 0);
                    emit_store_vreg(&code, 9, ins->dst);
                    break;

                case IR_COPY: {
                    int rs = get_vreg_in(&code, ins->src1, 9, save_bytes, vreg_reg);
                    emit_store_vreg(&code, rs, ins->dst);
                    break;
                }

                case IR_ADD_CHK: {
                    int r1 = get_vreg_in(&code, ins->src1, 9, save_bytes, vreg_reg);
                    int r2 = get_vreg_in(&code, ins->src2, 10, save_bytes, vreg_reg);
                    int rd = (ins->dst >= 0 && vreg_reg[ins->dst] >= 0) ? vreg_reg[ins->dst] : 9;
                    emit32(&code, a64_adds(rd, r1, r2));
                    size_t b_ok = code.len; emit32(&code, 0); /* b.vc ok */
                    emit_mov_imm64(&code, 0, 101);
                    ADD_CALL_PATCH(code.len, RT_TRAP); emit32(&code, 0);
                    patch32(&code, b_ok, a64_bcond(COND_VC, (int32_t)((code.len - b_ok) / 4)));
                    if (ins->dst >= 0 && vreg_reg[ins->dst] < 0) emit_store_vreg(&code, rd, ins->dst);
                    break;
                }
                case IR_SUB_CHK: {
                    int r1 = get_vreg_in(&code, ins->src1, 9, save_bytes, vreg_reg);
                    int r2 = get_vreg_in(&code, ins->src2, 10, save_bytes, vreg_reg);
                    int rd = (ins->dst >= 0 && vreg_reg[ins->dst] >= 0) ? vreg_reg[ins->dst] : 9;
                    emit32(&code, a64_subs(rd, r1, r2));
                    size_t b_ok = code.len; emit32(&code, 0);
                    emit_mov_imm64(&code, 0, 101);
                    ADD_CALL_PATCH(code.len, RT_TRAP); emit32(&code, 0);
                    patch32(&code, b_ok, a64_bcond(COND_VC, (int32_t)((code.len - b_ok) / 4)));
                    if (ins->dst >= 0 && vreg_reg[ins->dst] < 0) emit_store_vreg(&code, rd, ins->dst);
                    break;
                }
                case IR_MUL_CHK: {
                    emit_load_vreg(&code, 9, ins->src1);
                    emit_load_vreg(&code, 10, ins->src2);
                    emit32(&code, a64_mul(11, 9, 10));
                    emit32(&code, a64_smulh(12, 9, 10));
                    emit32(&code, a64_cmp_asr63(12, 11));
                    size_t b_ok = code.len; emit32(&code, 0); /* b.eq ok */
                    emit_mov_imm64(&code, 0, 101);
                    ADD_CALL_PATCH(code.len, RT_TRAP); emit32(&code, 0);
                    patch32(&code, b_ok, a64_bcond(COND_EQ, (int32_t)((code.len - b_ok) / 4)));
                    emit_store_vreg(&code, 11, ins->dst);
                    break;
                }
                case IR_DIV_CHK:
                case IR_MOD_CHK: {
                    emit_load_vreg(&code, 9, ins->src1);
                    emit_load_vreg(&code, 10, ins->src2);
                    size_t b_ok = code.len; emit32(&code, 0); /* cbnz x10, ok */
                    emit_mov_imm64(&code, 0, 102);
                    ADD_CALL_PATCH(code.len, RT_TRAP); emit32(&code, 0);
                    patch32(&code, b_ok, a64_cbnz(10, (int32_t)((code.len - b_ok) / 4)));
                    emit32(&code, a64_sdiv(11, 9, 10));
                    if (ins->op == IR_MOD_CHK) {
                        emit32(&code, a64_msub(11, 11, 10, 9));
                    }
                    emit_store_vreg(&code, 11, ins->dst);
                    break;
                }

                case IR_ADD_WRAP: {
                    int r1 = get_vreg_in(&code, ins->src1, 9, save_bytes, vreg_reg);
                    int r2 = get_vreg_in(&code, ins->src2, 10, save_bytes, vreg_reg);
                    int rd = (ins->dst >= 0 && vreg_reg[ins->dst] >= 0) ? vreg_reg[ins->dst] : 9;
                    emit32(&code, a64_add(rd, r1, r2));
                    if (ins->dst >= 0 && vreg_reg[ins->dst] < 0) emit_store_vreg(&code, rd, ins->dst);
                    break;
                }
                case IR_SUB_WRAP: {
                    int r1 = get_vreg_in(&code, ins->src1, 9, save_bytes, vreg_reg);
                    int r2 = get_vreg_in(&code, ins->src2, 10, save_bytes, vreg_reg);
                    int rd = (ins->dst >= 0 && vreg_reg[ins->dst] >= 0) ? vreg_reg[ins->dst] : 9;
                    emit32(&code, a64_sub(rd, r1, r2));
                    if (ins->dst >= 0 && vreg_reg[ins->dst] < 0) emit_store_vreg(&code, rd, ins->dst);
                    break;
                }
                case IR_MUL_WRAP: {
                    int r1 = get_vreg_in(&code, ins->src1, 9, save_bytes, vreg_reg);
                    int r2 = get_vreg_in(&code, ins->src2, 10, save_bytes, vreg_reg);
                    int rd = (ins->dst >= 0 && vreg_reg[ins->dst] >= 0) ? vreg_reg[ins->dst] : 9;
                    emit32(&code, a64_mul(rd, r1, r2));
                    if (ins->dst >= 0 && vreg_reg[ins->dst] < 0) emit_store_vreg(&code, rd, ins->dst);
                    break;
                }

                case IR_FADD: case IR_FSUB: case IR_FMUL: case IR_FDIV:
                    emit_load_vreg(&code, 9, ins->src1);
                    emit_load_vreg(&code, 10, ins->src2);
                    emit32(&code, a64_fmov_dx(0, 9));
                    emit32(&code, a64_fmov_dx(1, 10));
                    if (ins->op == IR_FADD) emit32(&code, a64_fadd(0, 0, 1));
                    else if (ins->op == IR_FSUB) emit32(&code, a64_fsub(0, 0, 1));
                    else if (ins->op == IR_FMUL) emit32(&code, a64_fmul(0, 0, 1));
                    else emit32(&code, a64_fdiv(0, 0, 1));
                    emit32(&code, a64_fmov_xd(9, 0));
                    emit_store_vreg(&code, 9, ins->dst);
                    break;

                case IR_INT_TO_FLOAT:
                    emit_load_vreg(&code, 9, ins->src1);
                    emit32(&code, a64_scvtf(0, 9));
                    emit32(&code, a64_fmov_xd(9, 0));
                    emit_store_vreg(&code, 9, ins->dst);
                    break;
                case IR_FLOAT_TO_INT:
                    emit_load_vreg(&code, 9, ins->src1);
                    emit32(&code, a64_fmov_dx(0, 9));
                    emit32(&code, a64_fcvtzs(9, 0));
                    emit_store_vreg(&code, 9, ins->dst);
                    break;

                case IR_NEG:
                    emit_load_vreg(&code, 9, ins->src1);
                    emit32(&code, a64_sub(9, 31, 9));
                    emit_store_vreg(&code, 9, ins->dst);
                    break;
                case IR_FNEG:
                    emit_load_vreg(&code, 9, ins->src1);
                    emit32(&code, a64_fmov_dx(0, 9));
                    emit32(&code, a64_fneg(0, 0));
                    emit32(&code, a64_fmov_xd(9, 0));
                    emit_store_vreg(&code, 9, ins->dst);
                    break;
                case IR_NOT:
                    emit_load_vreg(&code, 9, ins->src1);
                    emit32(&code, a64_cmp_imm(9, 0));
                    emit32(&code, a64_cset(9, COND_EQ));
                    emit_store_vreg(&code, 9, ins->dst);
                    break;
                case IR_BITNOT:
                    emit_load_vreg(&code, 9, ins->src1);
                    emit32(&code, a64_mvn(9, 9));
                    emit_store_vreg(&code, 9, ins->dst);
                    break;

                case IR_BITAND: case IR_BITOR: case IR_BITXOR: case IR_SHL: case IR_SHR: {
                    int r1 = get_vreg_in(&code, ins->src1, 9, save_bytes, vreg_reg);
                    int r2 = get_vreg_in(&code, ins->src2, 10, save_bytes, vreg_reg);
                    int rd = (ins->dst >= 0 && vreg_reg[ins->dst] >= 0) ? vreg_reg[ins->dst] : 9;
                    if (ins->op == IR_BITAND) emit32(&code, a64_and(rd, r1, r2));
                    else if (ins->op == IR_BITOR) emit32(&code, a64_orr(rd, r1, r2));
                    else if (ins->op == IR_BITXOR) emit32(&code, a64_eor(rd, r1, r2));
                    else if (ins->op == IR_SHL) emit32(&code, a64_lslv(rd, r1, r2));
                    else emit32(&code, a64_asrv(rd, r1, r2));
                    if (ins->dst >= 0 && vreg_reg[ins->dst] < 0) emit_store_vreg(&code, rd, ins->dst);
                    break;
                }

                case IR_CMP_EQ: case IR_CMP_NE: case IR_CMP_LT:
                case IR_CMP_LE: case IR_CMP_GT: case IR_CMP_GE: {
                    int r1 = get_vreg_in(&code, ins->src1, 9, save_bytes, vreg_reg);
                    int r2 = get_vreg_in(&code, ins->src2, 10, save_bytes, vreg_reg);
                    emit32(&code, a64_cmp(r1, r2));
                    int cond = (ins->op == IR_CMP_EQ) ? COND_EQ :
                               (ins->op == IR_CMP_NE) ? COND_NE :
                               (ins->op == IR_CMP_LT) ? COND_LT :
                               (ins->op == IR_CMP_LE) ? COND_LE :
                               (ins->op == IR_CMP_GT) ? COND_GT : COND_GE;
                    /* Peephole: fuse CMP + JZ or CMP + JNZ into single B.cond */
                    if (i + 1 < F->inst_count &&
                        F->insts[i + 1].src1 == ins->dst &&
                        (F->insts[i + 1].op == IR_JZ || F->insts[i + 1].op == IR_JNZ)) {
                        int bcond = (F->insts[i + 1].op == IR_JZ) ? (cond ^ 1) : cond;
                        bpatches[bp_cnt++] = (BranchPatch){code.len, (int32_t)F->insts[i + 1].imm, 3, bcond};
                        emit32(&code, 0);
                        i++;
                        break;
                    }
                    int rd = (ins->dst >= 0 && vreg_reg[ins->dst] >= 0) ? vreg_reg[ins->dst] : 9;
                    emit32(&code, a64_cset(rd, cond));
                    if (ins->dst >= 0 && vreg_reg[ins->dst] < 0) emit_store_vreg(&code, rd, ins->dst);
                    break;
                }
                case IR_FCMP_EQ: case IR_FCMP_NE: case IR_FCMP_LT:
                case IR_FCMP_LE: case IR_FCMP_GT: case IR_FCMP_GE: {
                    emit_load_vreg(&code, 9, ins->src1);
                    emit_load_vreg(&code, 10, ins->src2);
                    emit32(&code, a64_fmov_dx(0, 9));
                    emit32(&code, a64_fmov_dx(1, 10));
                    emit32(&code, a64_fcmp(0, 1));
                    int cond = (ins->op == IR_FCMP_EQ) ? COND_EQ :
                               (ins->op == IR_FCMP_NE) ? COND_NE :
                               (ins->op == IR_FCMP_LT) ? COND_LT :
                               (ins->op == IR_FCMP_LE) ? COND_LE :
                               (ins->op == IR_FCMP_GT) ? COND_GT : COND_GE;
                    emit32(&code, a64_cset(9, cond));
                    emit_store_vreg(&code, 9, ins->dst);
                    break;
                }

                case IR_ALLOCA_SEQ:
                case IR_ALLOCA_REC: {
                    uint32_t off = save_bytes + vreg_bytes + (uint32_t)ins->imm;
                    if (off <= 4095u) {
                        emit32(&code, a64_add_imm(9, 31, off));
                    } else {
                        emit_mov_imm64(&code, 9, off);
                        emit32(&code, a64_add_sp_reg(9, 9));
                    }
                    if (ins->op == IR_ALLOCA_SEQ) {
                        emit_mov_imm64(&code, 10, (uint64_t)ins->imm2);
                        emit32(&code, a64_str64(10, 9, 0)); /* store length header */
                    }
                    emit_store_vreg(&code, 9, ins->dst);
                    break;
                }

                case IR_LOAD_MEM: {
                    emit_load_vreg(&code, 9, ins->src1);
                    uint32_t off = (uint32_t)ins->imm;
                    if (ins->imm2 == 1)
                        emit32(&code, ins->flags ? a64_ldrsb(10, 9, off) : a64_ldrb(10, 9, off));
                    else if (ins->imm2 == 2)
                        emit32(&code, ins->flags ? a64_ldrsh(10, 9, off) : a64_ldrh(10, 9, off));
                    else if (ins->imm2 == 4)
                        emit32(&code, ins->flags ? a64_ldrsw(10, 9, off) : a64_ldr32(10, 9, off));
                    else
                        emit32(&code, a64_ldr64(10, 9, off));
                    emit_store_vreg(&code, 10, ins->dst);
                    break;
                }
                case IR_STORE_MEM: {
                    emit_load_vreg(&code, 9, ins->src1);
                    emit_load_vreg(&code, 10, ins->src2);
                    uint32_t off = (uint32_t)ins->imm;
                    if (ins->imm2 == 1) emit32(&code, a64_strb(10, 9, off));
                    else if (ins->imm2 == 2) emit32(&code, a64_strh(10, 9, off));
                    else if (ins->imm2 == 4) emit32(&code, a64_str32(10, 9, off));
                    else emit32(&code, a64_str64(10, 9, off));
                    break;
                }

                case IR_SEQ_LEN:
                    emit_load_vreg(&code, 9, ins->src1);
                    emit32(&code, a64_ldr64(10, 9, 0));
                    emit_store_vreg(&code, 10, ins->dst);
                    break;

                case IR_SEQ_GET: {
                    int r_seq = get_vreg_in(&code, ins->src1, 9, save_bytes, vreg_reg);
                    int r_idx = get_vreg_in(&code, ins->src2, 10, save_bytes, vreg_reg);
                    if (ins->flags != 0) {
                        /* Unsigned comparison catches both idx < 0 and idx >= len! */
                        emit32(&code, a64_ldr64(11, r_seq, 0));
                        emit32(&code, a64_cmp(r_idx, 11));
                        size_t b_ok = code.len; emit32(&code, 0); /* b.lo ok */
                        emit_mov_imm64(&code, 0, 103);
                        ADD_CALL_PATCH(code.len, RT_TRAP); emit32(&code, 0);
                        patch32(&code, b_ok, a64_bcond(COND_LO, (int32_t)((code.len - b_ok) / 4)));
                    }
                    emit32(&code, a64_add_imm(12, r_seq, 8));  /* skip len header */
                    int rd = (ins->dst >= 0 && vreg_reg[ins->dst] >= 0) ? vreg_reg[ins->dst] : 11;
                    emit32(&code, a64_ldr64_idx(rd, 12, r_idx));
                    if (ins->dst >= 0 && vreg_reg[ins->dst] < 0) emit_store_vreg(&code, rd, ins->dst);
                    break;
                }

                case IR_SEQ_SET: {
                    int r_seq = get_vreg_in(&code, ins->src1, 9, save_bytes, vreg_reg);
                    int r_idx = get_vreg_in(&code, ins->src2, 10, save_bytes, vreg_reg);
                    if (ins->flags != 0) {
                        emit32(&code, a64_ldr64(11, r_seq, 0));
                        emit32(&code, a64_cmp(r_idx, 11));
                        size_t b_ok = code.len; emit32(&code, 0);
                        emit_mov_imm64(&code, 0, 103);
                        ADD_CALL_PATCH(code.len, RT_TRAP); emit32(&code, 0);
                        patch32(&code, b_ok, a64_bcond(COND_LO, (int32_t)((code.len - b_ok) / 4)));
                    }
                    int r_val = get_vreg_in(&code, ins->dst, 11, save_bytes, vreg_reg);
                    emit32(&code, a64_add_imm(12, r_seq, 8));
                    emit32(&code, a64_str64_idx(r_val, 12, r_idx));
                    break;
                }

                case IR_CALL: {
                    for (uint32_t a = 0; a < ins->arg_count && a < 8; a++) {
                        emit_load_vreg(&code, (int)a, ins->args[a]);
                    }
                    ADD_CALL_PATCH(code.len, (int32_t)ins->imm);
                    emit32(&code, 0);
                    if (ins->dst >= 0) emit_store_vreg(&code, 0, ins->dst);
                    break;
                }

                case IR_PRINT_STR:
                    emit_load_vreg(&code, 0, ins->src1);
                    ADD_CALL_PATCH(code.len, RT_PRINT_STR); emit32(&code, 0);
                    break;
                case IR_PRINT_INT:
                    emit_load_vreg(&code, 0, ins->src1);
                    ADD_CALL_PATCH(code.len, RT_PRINT_INT); emit32(&code, 0);
                    break;
                case IR_PRINT_BOOL:
                    emit_load_vreg(&code, 0, ins->src1);
                    ADD_CALL_PATCH(code.len, RT_PRINT_BOOL); emit32(&code, 0);
                    break;
                case IR_PRINT_FLOAT:
                    emit_load_vreg(&code, 0, ins->src1);
                    ADD_CALL_PATCH(code.len, RT_PRINT_FLOAT); emit32(&code, 0);
                    break;
                case IR_PRINT_NL:
                    ADD_CALL_PATCH(code.len, RT_PRINT_NL); emit32(&code, 0);
                    break;

                case IR_CLOCK_NS: {
                    /* clock_gettime(CLOCK_MONOTONIC=1, &timespec) on stack */
                    emit32(&code, a64_sub_imm(31, 31, 16));
                    emit_mov_imm64(&code, 0, 1);         /* CLOCK_MONOTONIC */
                    emit32(&code, a64_add_imm(1, 31, 0));
                    emit_mov_imm64(&code, 8, 113);       /* SYS_clock_gettime */
                    emit32(&code, a64_svc0());
                    emit32(&code, a64_ldr64(9, 31, 0));  /* tv_sec */
                    emit32(&code, a64_ldr64(10, 31, 8)); /* tv_nsec */
                    emit32(&code, a64_add_imm(31, 31, 16));
                    emit_mov_imm64(&code, 11, 1000000000ULL);
                    emit32(&code, a64_mul(9, 9, 11));
                    emit32(&code, a64_add(9, 9, 10));
                    emit_store_vreg(&code, 9, ins->dst);
                    break;
                }

                case IR_ARENA_ENTER: {
                    /* Linux mmap(NULL, len, PROT_READ|PROT_WRITE(3), MAP_PRIVATE|MAP_ANONYMOUS(0x22), -1, 0) */
                    emit_mov_imm64(&code, 0, 0);
                    emit_mov_imm64(&code, 1, (uint64_t)ins->imm);
                    emit_mov_imm64(&code, 2, 3);
                    emit_mov_imm64(&code, 3, 0x22);
                    emit_mov_imm64(&code, 4, (uint64_t)-1);
                    emit_mov_imm64(&code, 5, 0);
                    emit_mov_imm64(&code, 8, 222); /* SYS_mmap */
                    emit32(&code, a64_svc0());
                    emit_store_vreg(&code, 0, ins->dst);
                    break;
                }
                case IR_ARENA_EXIT: {
                    /* Linux munmap(addr, len) */
                    emit_load_vreg(&code, 0, ins->src1);
                    emit_mov_imm64(&code, 1, (uint64_t)ins->imm);
                    emit_mov_imm64(&code, 8, 215); /* SYS_munmap */
                    emit32(&code, a64_svc0());
                    break;
                }

                case IR_ARG_COUNT:
                    emit32(&code, a64_ldr64(9, 28, 0));
                    emit_store_vreg(&code, 9, ins->dst);
                    break;

                case IR_ARG_AT:
                    emit_load_vreg(&code, 0, ins->src1);
                    ADD_CALL_PATCH(code.len, RT_ARG_AT); emit32(&code, 0);
                    emit_store_vreg(&code, 0, ins->dst);
                    break;

                case IR_BYTES_NEW:
                    emit_load_vreg(&code, 0, ins->src1);
                    ADD_CALL_PATCH(code.len, RT_BYTES_NEW); emit32(&code, 0);
                    emit_store_vreg(&code, 0, ins->dst);
                    break;

                case IR_BYTES_GET: {
                    emit_load_vreg(&code, 9, ins->src1);  /* {ptr, len} */
                    emit_load_vreg(&code, 10, ins->src2); /* idx */
                    emit32(&code, a64_ldr64(11, 9, 8));   /* len */
                    emit32(&code, a64_cmp(10, 11));
                    size_t b_ok = code.len; emit32(&code, 0);
                    emit_mov_imm64(&code, 0, 103);
                    ADD_CALL_PATCH(code.len, RT_TRAP); emit32(&code, 0);
                    patch32(&code, b_ok, a64_bcond(COND_LO, (int32_t)((code.len - b_ok) / 4)));
                    emit32(&code, a64_ldr64(12, 9, 0));   /* ptr */
                    emit32(&code, a64_add(12, 12, 10));
                    emit32(&code, a64_ldrb(11, 12, 0));
                    emit_store_vreg(&code, 11, ins->dst);
                    break;
                }

                case IR_BYTES_SET: {
                    emit_load_vreg(&code, 9, ins->src1);  /* {ptr, len, cap} */
                    emit_load_vreg(&code, 10, ins->src2); /* idx */
                    emit_load_vreg(&code, 11, ins->dst);  /* byte val */
                    emit32(&code, a64_ldr64(12, 9, 8));   /* len */
                    emit32(&code, a64_cmp(10, 12));
                    size_t b_ok = code.len; emit32(&code, 0);
                    emit_mov_imm64(&code, 0, 103);
                    ADD_CALL_PATCH(code.len, RT_TRAP); emit32(&code, 0);
                    patch32(&code, b_ok, a64_bcond(COND_LO, (int32_t)((code.len - b_ok) / 4)));
                    emit32(&code, a64_ldr64(12, 9, 0));
                    emit32(&code, a64_add(12, 12, 10));
                    emit32(&code, a64_strb(11, 12, 0));
                    break;
                }

                case IR_BYTES_PUSH: {
                    emit_load_vreg(&code, 9, ins->src1);  /* {ptr, len, cap} */
                    emit_load_vreg(&code, 10, ins->src2); /* byte val */
                    emit32(&code, a64_ldr64(11, 9, 8));   /* len */
                    emit32(&code, a64_ldr64(12, 9, 16));  /* cap */
                    emit32(&code, a64_cmp(11, 12));
                    size_t b_ok = code.len; emit32(&code, 0);
                    emit_mov_imm64(&code, 0, 103);
                    ADD_CALL_PATCH(code.len, RT_TRAP); emit32(&code, 0);
                    patch32(&code, b_ok, a64_bcond(COND_LO, (int32_t)((code.len - b_ok) / 4)));
                    emit32(&code, a64_ldr64(13, 9, 0));   /* ptr */
                    emit32(&code, a64_add(13, 13, 11));
                    emit32(&code, a64_strb(10, 13, 0));
                    emit32(&code, a64_add_imm(11, 11, 1));
                    emit32(&code, a64_str64(11, 9, 8));
                    break;
                }

                case IR_INTS_NEW:
                    emit_load_vreg(&code, 0, ins->src1);
                    ADD_CALL_PATCH(code.len, RT_INTS_NEW); emit32(&code, 0);
                    emit_store_vreg(&code, 0, ins->dst);
                    break;

                case IR_FS_READ:
                    emit_load_vreg(&code, 0, ins->src1);
                    ADD_CALL_PATCH(code.len, RT_FS_READ); emit32(&code, 0);
                    emit_store_vreg(&code, 0, ins->dst);
                    break;

                case IR_FS_WRITE_EXEC:
                    emit_load_vreg(&code, 0, ins->src1);
                    emit_load_vreg(&code, 1, ins->src2);
                    ADD_CALL_PATCH(code.len, RT_FS_WRITE_EXEC); emit32(&code, 0);
                    emit_store_vreg(&code, 0, ins->dst);
                    break;

                case IR_SYS_CORES:
                    ADD_CALL_PATCH(code.len, RT_SYS_CORES); emit32(&code, 0);
                    emit_store_vreg(&code, 0, ins->dst);
                    break;

                case IR_SYS_RAM_MB:
                    ADD_CALL_PATCH(code.len, RT_SYS_RAM_MB); emit32(&code, 0);
                    emit_store_vreg(&code, 0, ins->dst);
                    break;

                case IR_SEQ_SUM_AUTO:
                    emit_load_vreg(&code, 0, ins->src1);
                    ADD_CALL_PATCH(code.len, RT_SUM_AUTO); emit32(&code, 0);
                    emit_store_vreg(&code, 0, ins->dst);
                    break;

                case IR_RANGE_SUM_NEON:
                    emit_load_vreg(&code, 0, ins->src1);
                    emit_load_vreg(&code, 1, ins->src2);
                    ADD_CALL_PATCH(code.len, RT_RANGE_SUM_NEON); emit32(&code, 0);
                    emit_store_vreg(&code, 0, ins->dst);
                    break;

                case IR_PAR_MAP:
                    emit_load_vreg(&code, 0, ins->src1);
                    ADD_FNADDR_PATCH(code.len, 1, (int32_t)ins->imm);
                    emit_mov_imm64_fixed4(&code, 1, 0);
                    ADD_CALL_PATCH(code.len, RT_PAR_MAP); emit32(&code, 0);
                    emit_store_vreg(&code, 0, ins->dst);
                    break;

                case IR_PAR_SPAWN:
                    ADD_FNADDR_PATCH(code.len, 0, (int32_t)ins->imm);
                    emit_mov_imm64_fixed4(&code, 0, 0);
                    emit_load_vreg(&code, 1, ins->src1);
                    emit_load_vreg(&code, 2, ins->src2);
                    ADD_CALL_PATCH(code.len, RT_PAR_SPAWN); emit32(&code, 0);
                    emit_store_vreg(&code, 0, ins->dst);
                    break;

                case IR_PAR_JOIN:
                    emit_load_vreg(&code, 0, ins->src1);
                    ADD_CALL_PATCH(code.len, RT_PAR_JOIN); emit32(&code, 0);
                    emit_store_vreg(&code, 0, ins->dst);
                    break;

                case IR_MAP_NEW:
                    emit_mov_imm64(&code, 0, (uint64_t)ins->imm);
                    ADD_CALL_PATCH(code.len, RT_MAP_NEW); emit32(&code, 0);
                    emit_store_vreg(&code, 0, ins->dst);
                    break;

                case IR_MAP_GET:
                    emit_load_vreg(&code, 0, ins->src1);
                    emit_load_vreg(&code, 1, ins->src2);
                    ADD_CALL_PATCH(code.len, RT_MAP_GET); emit32(&code, 0);
                    emit_store_vreg(&code, 0, ins->dst);
                    break;

                case IR_MAP_SET:
                    emit_load_vreg(&code, 0, ins->src1);
                    emit_load_vreg(&code, 1, ins->src2);
                    emit_load_vreg(&code, 2, ins->dst);
                    ADD_CALL_PATCH(code.len, RT_MAP_SET); emit32(&code, 0);
                    break;

                case IR_MAP_HAS:
                    emit_load_vreg(&code, 0, ins->src1);
                    emit_load_vreg(&code, 1, ins->src2);
                    ADD_CALL_PATCH(code.len, RT_MAP_HAS); emit32(&code, 0);
                    emit_store_vreg(&code, 0, ins->dst);
                    break;

                case IR_SEQ_NEW:
                    emit_load_vreg(&code, 0, ins->src1);
                    ADD_CALL_PATCH(code.len, RT_SEQ_NEW); emit32(&code, 0);
                    emit_store_vreg(&code, 0, ins->dst);
                    break;

                case IR_SEQ_PUSH: {
                    emit_load_vreg(&code, 9, ins->src1);  /* seq* (pre-header [seq-8]=cap, [seq+0]=len) */
                    emit_load_vreg(&code, 10, ins->src2); /* val */
                    emit32(&code, a64_sub_imm(11, 9, 8));
                    emit32(&code, a64_ldr64(12, 11, 0));  /* cap */
                    emit32(&code, a64_ldr64(13, 9, 0));   /* len */
                    emit32(&code, a64_cmp(13, 12));
                    size_t b_ok = code.len; emit32(&code, 0);
                    emit_mov_imm64(&code, 0, 103);
                    ADD_CALL_PATCH(code.len, RT_TRAP); emit32(&code, 0);
                    patch32(&code, b_ok, a64_bcond(COND_LO, (int32_t)((code.len - b_ok) / 4)));
                    emit32(&code, a64_add_imm(14, 9, 8));
                    emit32(&code, a64_str64_idx(10, 14, 13));
                    emit32(&code, a64_add_imm(13, 13, 1));
                    emit32(&code, a64_str64(13, 9, 0));
                    break;
                }

                case IR_EXIT:
                    emit_load_vreg(&code, 0, ins->src1);
                    emit_mov_imm64(&code, 8, 94);
                    emit32(&code, a64_svc0());
                    break;

                case IR_CHECK_RANGE: {
                    emit_load_vreg(&code, 9, ins->src1);
                    emit_mov_imm64(&code, 10, (uint64_t)ins->imm);  /* lo */
                    emit32(&code, a64_cmp(9, 10));
                    size_t b_bad1 = code.len; emit32(&code, 0); /* b.lt trap */
                    emit_mov_imm64(&code, 10, (uint64_t)ins->imm2); /* hi */
                    emit32(&code, a64_cmp(9, 10));
                    size_t b_ok = code.len; emit32(&code, 0);   /* b.le ok */
                    size_t lbl_trap = code.len;
                    patch32(&code, b_bad1, a64_bcond(COND_LT, (int32_t)((lbl_trap - b_bad1) / 4)));
                    emit_mov_imm64(&code, 0, 105);
                    ADD_CALL_PATCH(code.len, RT_TRAP); emit32(&code, 0);
                    patch32(&code, b_ok, a64_bcond(COND_LE, (int32_t)((code.len - b_ok) / 4)));
                    break;
                }

                case IR_CHECK_COND: {
                    emit_load_vreg(&code, 9, ins->src1);
                    size_t b_ok = code.len; emit32(&code, 0); /* cbnz x9, ok */
                    emit_mov_imm64(&code, 0, (uint64_t)ins->imm);
                    ADD_CALL_PATCH(code.len, RT_TRAP); emit32(&code, 0);
                    patch32(&code, b_ok, a64_cbnz(9, (int32_t)((code.len - b_ok) / 4)));
                    break;
                }

                case IR_JMP:
                    bpatches[bp_cnt++] = (BranchPatch){code.len, (int32_t)ins->imm, 0, 0};
                    emit32(&code, 0);
                    break;
                case IR_JZ:
                    emit_load_vreg(&code, 9, ins->src1);
                    bpatches[bp_cnt++] = (BranchPatch){code.len, (int32_t)ins->imm, 1, 9};
                    emit32(&code, 0);
                    break;
                case IR_JNZ:
                    emit_load_vreg(&code, 9, ins->src1);
                    bpatches[bp_cnt++] = (BranchPatch){code.len, (int32_t)ins->imm, 2, 9};
                    emit32(&code, 0);
                    break;

                case IR_RET:
                    if (ins->src1 >= 0) emit_load_vreg(&code, 0, ins->src1);
                    for (uint32_t pr = 0; pr < save_pairs; pr++) {
                        emit32(&code, a64_ldp_sp(19 + (int)(pr * 2), 20 + (int)(pr * 2), pr * 16u));
                    }
                    emit32(&code, a64_add_imm(31, 29, 0)); /* mov sp, x29 */
                    emit32(&code, a64_ldp_fp_lr_post());
                    emit32(&code, a64_ret());
                    break;
            }
        }

        #undef emit_load_vreg
        #undef emit_store_vreg
        free(vreg_reg);

        /* Resolve intra-function branches */
        for (size_t bp = 0; bp < bp_cnt; bp++) {
            size_t target = label_offs[bpatches[bp].label];
            int32_t disp = (int32_t)(((int64_t)target - (int64_t)bpatches[bp].off) / 4);
            if (bpatches[bp].kind == 0) patch32(&code, bpatches[bp].off, a64_b(disp));
            else if (bpatches[bp].kind == 1) patch32(&code, bpatches[bp].off, a64_cbz(bpatches[bp].reg, disp));
            else if (bpatches[bp].kind == 2) patch32(&code, bpatches[bp].off, a64_cbnz(bpatches[bp].reg, disp));
            else patch32(&code, bpatches[bp].off, a64_bcond(bpatches[bp].reg, disp));
        }
    }

    /* 4. Patch all BL calls */
    for (size_t c = 0; c < call_cnt; c++) {
        size_t target = 0;
        int32_t t = call_patches[c].target_fn;
        if (t >= 0) target = fn_offs[t];
        else if (t == RT_PRINT_STR) target = rt.print_str;
        else if (t == RT_PRINT_INT) target = rt.print_int;
        else if (t == RT_PRINT_BOOL) target = rt.print_bool;
        else if (t == RT_PRINT_FLOAT) target = rt.print_float;
        else if (t == RT_PRINT_NL) target = rt.print_nl;
        else if (t == RT_TRAP) target = rt.trap;
        else if (t == RT_ARG_AT) target = rt.arg_at;
        else if (t == RT_BYTES_NEW) target = rt.bytes_new;
        else if (t == RT_INTS_NEW) target = rt.ints_new;
        else if (t == RT_FS_READ) target = rt.fs_read;
        else if (t == RT_FS_WRITE_EXEC) target = rt.fs_write_exec;
        else if (t == RT_SYS_CORES) target = rt.sys_cores;
        else if (t == RT_SYS_RAM_MB) target = rt.sys_ram_mb;
        else if (t == RT_SUM_AUTO) target = rt.sum_auto;
        else if (t == RT_RANGE_SUM_NEON) target = rt.range_sum_neon;
        else if (t == RT_PAR_MAP) target = rt.par_map;
        else if (t == RT_PAR_SPAWN) target = rt.par_spawn;
        else if (t == RT_PAR_JOIN) target = rt.par_join;
        else if (t == RT_MAP_NEW) target = rt.map_new;
        else if (t == RT_MAP_GET) target = rt.map_get;
        else if (t == RT_MAP_SET) target = rt.map_set;
        else if (t == RT_MAP_HAS) target = rt.map_has;
        else if (t == RT_SEQ_NEW) target = rt.seq_new;
        int32_t disp = (int32_t)(((int64_t)target - (int64_t)call_patches[c].off) / 4);
        patch32(&code, call_patches[c].off, a64_bl(disp));
    }

    /* 4b. Patch function vaddr loads (for par_map / parallel) */
    for (size_t f = 0; f < fnaddr_cnt; f++) {
        uint64_t fvaddr = ELF_BASE_VADDR + ELF_TEXT_OFF + fn_offs[fnaddr_patches[f].fn_idx];
        patch_mov_imm64_fixed4(&code, fnaddr_patches[f].off, fnaddr_patches[f].reg, fvaddr);
    }

    /* 5. Append read-only .rodata (trap messages + string pool descriptors) */
    while (code.len & 7u) { uint8_t z = 0; emit_bytes(&code, &z, 1); }

    const char *trap_msgs[6] = {
        "NeoLang trap [101]: integer arithmetic overflow\n",
        "NeoLang trap [102]: division by zero\n",
        "NeoLang trap [103]: sequence index out of bounds\n",
        "NeoLang trap [104]: contract invariant (given/ensure/check) violated\n",
        "NeoLang trap [105]: integer value outside declared range\n",
        "NeoLang trap [106]: example assertion failed\n"
    };
    for (int k = 0; k < 6; k++) {
        uint64_t vaddr = ELF_BASE_VADDR + ELF_TEXT_OFF + code.len;
        size_t mlen = strlen(trap_msgs[k]);
        emit_bytes(&code, trap_msgs[k], mlen);
        patch_mov_imm64_fixed4(&code, trap_msg_offs[k], 1, vaddr);
        patch_mov_imm64_fixed4(&code, trap_len_offs[k], 2, mlen);
    }

    while (code.len & 7u) { uint8_t z = 0; emit_bytes(&code, &z, 1); }

    /* Emit string bytes + 16-byte {ptr, len} descriptors */
    uint64_t *str_desc_vaddrs = (uint64_t *)calloc(mod->str_count ? mod->str_count : 1, sizeof(uint64_t));
    for (size_t s = 0; s < mod->str_count; s++) {
        uint64_t data_vaddr = ELF_BASE_VADDR + ELF_TEXT_OFF + code.len;
        emit_bytes(&code, mod->strings[s].data, mod->strings[s].len);
        uint8_t nul = 0; emit_bytes(&code, &nul, 1);
        while (code.len & 7u) emit_bytes(&code, &nul, 1);
        str_desc_vaddrs[s] = ELF_BASE_VADDR + ELF_TEXT_OFF + code.len;
        emit_u64(&code, data_vaddr);
        emit_u64(&code, mod->strings[s].len);
    }

    /* Patch string constant vaddr loads */
    for (size_t p = 0; p < str_cnt; p++) {
        patch_mov_imm64_fixed4(&code, str_patches[p].off, str_patches[p].reg,
                               str_desc_vaddrs[str_patches[p].str_id]);
    }

    /* 5b. Emit Linux seccomp-bpf filter derived from static `allow` effects! */
    if (sandbox) {
        while (code.len & 7u) { uint8_t z = 0; emit_bytes(&code, &z, 1); }
        BpfInsn bpf[64];
        uint16_t n = 0;
        /* Load arch @ offset 4, verify AUDIT_ARCH_AARCH64 (0xc00000b7) */
        bpf[n++] = (BpfInsn){0x20, 0, 0, 4};
        bpf[n++] = (BpfInsn){0x15, 1, 0, 0xC00000B7u};
        bpf[n++] = (BpfInsn){0x06, 0, 0, 0x80000000u}; /* KILL_PROCESS */
        /* Load syscall nr @ offset 0 */
        bpf[n++] = (BpfInsn){0x20, 0, 0, 0};

        /* Whitelist strictly the syscalls allowed by the file's `allow` manifest */
        uint32_t allowed_nr[24];
        size_t an = 0;
        allowed_nr[an++] = 94;  /* exit_group */
        allowed_nr[an++] = 93;  /* exit (thread exit) */
        allowed_nr[an++] = 123; /* sched_getaffinity */
        allowed_nr[an++] = 179; /* sysinfo */
        if (mod->total_effects & (EFF_STDOUT | EFF_STDERR | EFF_FS_WRITE)) allowed_nr[an++] = 64; /* write */
        if (mod->total_effects & (EFF_STDIN | EFF_FS_READ)) allowed_nr[an++] = 63; /* read */
        if (mod->total_effects & (EFF_FS_READ | EFF_FS_WRITE)) {
            allowed_nr[an++] = 56; /* openat */
            allowed_nr[an++] = 57; /* close */
            allowed_nr[an++] = 62; /* lseek */
        }
        if (mod->total_effects & EFF_FS_WRITE) allowed_nr[an++] = 52; /* fchmod */
        if (mod->total_effects & (EFF_ALLOC | EFF_ENV | EFF_FS_READ)) {
            allowed_nr[an++] = 222; /* mmap */
            allowed_nr[an++] = 215; /* munmap */
            allowed_nr[an++] = 220; /* clone */
            allowed_nr[an++] = 98;  /* futex */
        }
        if (mod->total_effects & EFF_CLOCK) allowed_nr[an++] = 113; /* clock_gettime */

        for (size_t k = 0; k < an && n + 2 < 63; k++) {
            bpf[n++] = (BpfInsn){0x15, 0, 1, allowed_nr[k]}; /* JEQ -> ALLOW else next */
            bpf[n++] = (BpfInsn){0x06, 0, 0, 0x7FFF0000u};   /* SECCOMP_RET_ALLOW */
        }
        /* Default deny -> KILL_PROCESS */
        bpf[n++] = (BpfInsn){0x06, 0, 0, 0x80000000u};

        uint64_t filter_vaddr = ELF_BASE_VADDR + ELF_TEXT_OFF + code.len;
        emit_bytes(&code, bpf, n * sizeof(BpfInsn));
        while (code.len & 7u) { uint8_t z = 0; emit_bytes(&code, &z, 1); }

        uint64_t fprog_vaddr = ELF_BASE_VADDR + ELF_TEXT_OFF + code.len;
        /* struct sock_fprog { uint16_t len; pad[6]; uint64_t filter; } */
        uint8_t fprog[16];
        memset(fprog, 0, sizeof(fprog));
        *(uint16_t *)(fprog + 0) = n;
        *(uint64_t *)(fprog + 8) = filter_vaddr;
        emit_bytes(&code, fprog, 16);
        patch_mov_imm64_fixed4(&code, seccomp_fprog_patch_off, 2, fprog_vaddr);
    }

    /* 6. Assemble standalone Linux ELF64 Executable (AArch64, static, strict R+X) */
    uint64_t total_size = ELF_TEXT_OFF + code.len;
    uint8_t hdr[ELF_TEXT_OFF];
    memset(hdr, 0, sizeof(hdr));

    /* ELF64 Header (64 bytes) */
    hdr[0] = 0x7F; hdr[1] = 'E'; hdr[2] = 'L'; hdr[3] = 'F';
    hdr[4] = 2; /* ELFCLASS64 */
    hdr[5] = 1; /* ELFDATA2LSB */
    hdr[6] = 1; /* EV_CURRENT */
    hdr[7] = 0; /* ELFOSABI_NONE (Linux) */
    *(uint16_t *)(hdr + 16) = 2;                     /* ET_EXEC */
    *(uint16_t *)(hdr + 18) = 183;                   /* EM_AARCH64 */
    *(uint32_t *)(hdr + 20) = 1;                     /* EV_CURRENT */
    *(uint64_t *)(hdr + 24) = ELF_BASE_VADDR + ELF_TEXT_OFF + rt.start; /* e_entry */
    *(uint64_t *)(hdr + 32) = ELF_HDR_SIZE;          /* e_phoff */
    *(uint64_t *)(hdr + 40) = 0;                     /* e_shoff */
    *(uint32_t *)(hdr + 48) = 0;                     /* e_flags */
    *(uint16_t *)(hdr + 52) = ELF_HDR_SIZE;          /* e_ehsize */
    *(uint16_t *)(hdr + 54) = ELF_PHDR_SIZE;         /* e_phentsize */
    *(uint16_t *)(hdr + 56) = need_sum ? 2 : 1;      /* 1 RX (+ optional 1 RW .bss for pool: strict W^X!) */
    *(uint16_t *)(hdr + 58) = 0;                     /* e_shentsize */
    *(uint16_t *)(hdr + 60) = 0;                     /* e_shnum */
    *(uint16_t *)(hdr + 62) = 0;                     /* e_shstrndx */

    /* Program Header #0: PT_LOAD (PF_R | PF_X = 5 — W^X safe, non-writable code!) */
    uint8_t *ph = hdr + ELF_HDR_SIZE;
    *(uint32_t *)(ph + 0)  = 1;                      /* PT_LOAD */
    *(uint32_t *)(ph + 4)  = 5;                      /* PF_R | PF_X */
    *(uint64_t *)(ph + 8)  = 0;                      /* p_offset */
    *(uint64_t *)(ph + 16) = ELF_BASE_VADDR;         /* p_vaddr */
    *(uint64_t *)(ph + 24) = ELF_BASE_VADDR;         /* p_paddr */
    *(uint64_t *)(ph + 32) = total_size;             /* p_filesz */
    *(uint64_t *)(ph + 40) = total_size;             /* p_memsz */
    *(uint64_t *)(ph + 48) = 0x10000ULL;             /* p_align (64KB Linux AArch64 page-safe) */

    if (need_sum) {
        /* Program Header #1: PT_LOAD (PF_R | PF_W = 6, zero bytes on disk!) for persistent worker pool */
        uint8_t *ph1 = hdr + ELF_HDR_SIZE + ELF_PHDR_SIZE;
        *(uint32_t *)(ph1 + 0)  = 1;                 /* PT_LOAD */
        *(uint32_t *)(ph1 + 4)  = 6;                 /* PF_R | PF_W (non-executable: strict W^X!) */
        *(uint64_t *)(ph1 + 8)  = 0;                 /* p_offset */
        *(uint64_t *)(ph1 + 16) = POOL_VADDR;        /* p_vaddr */
        *(uint64_t *)(ph1 + 24) = POOL_VADDR;        /* p_paddr */
        *(uint64_t *)(ph1 + 32) = 0;                 /* p_filesz = 0 (zero disk overhead!) */
        *(uint64_t *)(ph1 + 40) = 4096;              /* p_memsz = 1 page .bss */
        *(uint64_t *)(ph1 + 48) = 0x10000ULL;        /* p_align */
    }

    FILE *fp = fopen(out_path, "wb");
    if (!fp) {
        free(fnaddr_patches);
    free(label_offs);
    free(bpatches);
    free(fn_offs); free(call_patches); free(str_patches); free(str_desc_vaddrs);
        cb_free(&code);
        return false;
    }
    fwrite(hdr, 1, ELF_TEXT_OFF, fp);
    fwrite(code.data, 1, code.len, fp);
    fclose(fp);
    chmod(out_path, 0755);

    if (out_file_size) *out_file_size = (size_t)total_size;

    free(fnaddr_patches);
    free(label_offs);
    free(bpatches);
    free(fn_offs);
    free(call_patches);
    free(str_patches);
    free(str_desc_vaddrs);
    cb_free(&code);
    return true;
}
