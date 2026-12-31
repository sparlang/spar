#include "neo.h"
#include <stdlib.h>
#include <string.h>

typedef struct IrBuilder {
    Arena *arena;
    const Program *prog;
    IrModule *mod;
    IrFunc *fn;
    int32_t next_vreg;
    int32_t next_label;
    uint32_t stack_cursor;

    /* Mapping from sema local_slot -> IR vreg */
    int32_t slot_vreg[512];
    Type *slot_type[512];
    int32_t self_vreg;      /* record pointer vreg inside methods */
    int32_t owner_record;   /* >=0 inside methods */
    int32_t it_vreg;        /* return value vreg inside ensure checks */

    /* Active ensure clauses for current function */
    const Expr *ensures[32];
    size_t ensure_count;

    /* Active loop labels stack */
    int32_t break_labels[32];
    int32_t cont_labels[32];
    int loop_depth;
} IrBuilder;

static int32_t new_vreg(IrBuilder *B) {
    return B->next_vreg++;
}

static int32_t new_label(IrBuilder *B) {
    return B->next_label++;
}

static uint32_t add_string(IrModule *M, const char *data, uint32_t len) {
    for (size_t i = 0; i < M->str_count; i++) {
        if (M->strings[i].len == len && memcmp(M->strings[i].data, data, len) == 0) {
            return (uint32_t)i;
        }
    }
    if (M->str_count >= M->str_cap) {
        size_t ncap = M->str_cap ? M->str_cap * 2 : 32;
        IrStrEntry *ns = (IrStrEntry *)arena_calloc(M->arena, ncap, sizeof(IrStrEntry));
        if (M->strings) memcpy(ns, M->strings, M->str_count * sizeof(IrStrEntry));
        M->strings = ns;
        M->str_cap = ncap;
    }
    uint32_t id = (uint32_t)M->str_count++;
    M->strings[id].data = data;
    M->strings[id].len = len;
    return id;
}

static IrInst *emit(IrBuilder *B, IrOp op) {
    IrFunc *F = B->fn;
    if (F->inst_count >= F->inst_cap) {
        size_t ncap = F->inst_cap ? F->inst_cap * 2 : 64;
        IrInst *ni = (IrInst *)arena_calloc(B->arena, ncap, sizeof(IrInst));
        if (F->insts) memcpy(ni, F->insts, F->inst_count * sizeof(IrInst));
        F->insts = ni;
        F->inst_cap = ncap;
    }
    IrInst *ins = &F->insts[F->inst_count++];
    memset(ins, 0, sizeof(*ins));
    ins->op = op;
    ins->dst = -1;
    ins->src1 = -1;
    ins->src2 = -1;
    return ins;
}

static void emit_label(IrBuilder *B, int32_t lbl) {
    IrInst *ins = emit(B, IR_LABEL);
    ins->imm = lbl;
}

static int32_t emit_const_int(IrBuilder *B, int64_t val) {
    int32_t r = new_vreg(B);
    IrInst *ins = emit(B, IR_CONST_INT);
    ins->dst = r;
    ins->imm = val;
    return r;
}

static int32_t emit_const_str(IrBuilder *B, const char *s, uint32_t len) {
    int32_t r = new_vreg(B);
    IrInst *ins = emit(B, IR_CONST_STR);
    ins->dst = r;
    ins->imm = (int64_t)add_string(B->mod, s, len);
    return r;
}

static void emit_range_check(IrBuilder *B, const Type *ty, int32_t vreg, bool proven) {
    if (!ty || ty->kind != TY_RANGE_INT || proven) return;
    IrInst *ins = emit(B, IR_CHECK_RANGE);
    ins->src1 = vreg;
    ins->imm = ty->range_lo;
    ins->imm2 = ty->range_hi;
}

static int32_t lower_expr(IrBuilder *B, const Expr *e);
static void lower_block(IrBuilder *B, const Block *b);

static void emit_print_expr(IrBuilder *B, const Expr *e) {
    if (e->kind == EXPR_INTERP) {
        for (size_t i = 0; i < e->as.interp.count; i++) {
            emit_print_expr(B, e->as.interp.parts[i]);
        }
        return;
    }
    int32_t v = lower_expr(B, e);
    if (!e->type) return;
    if (e->type->kind == TY_STR) {
        IrInst *ins = emit(B, IR_PRINT_STR);
        ins->src1 = v;
    } else if (e->type->kind == TY_BOOL) {
        IrInst *ins = emit(B, IR_PRINT_BOOL);
        ins->src1 = v;
    } else if (e->type->kind == TY_FLOAT) {
        IrInst *ins = emit(B, IR_PRINT_FLOAT);
        ins->src1 = v;
    } else {
        IrInst *ins = emit(B, IR_PRINT_INT);
        ins->src1 = v;
    }
}

static void emit_record_checks(IrBuilder *B, int32_t rec_idx, int32_t rec_ptr_vreg) {
    const RecordDecl *rd = &B->prog->records[rec_idx];
    if (rd->check_count == 0) return;
    int32_t saved_self = B->self_vreg;
    int32_t saved_rec = B->owner_record;
    B->self_vreg = rec_ptr_vreg;
    B->owner_record = rec_idx;
    for (size_t i = 0; i < rd->check_count; i++) {
        int32_t cv = lower_expr(B, rd->checks[i]);
        IrInst *chk = emit(B, IR_CHECK_COND);
        chk->src1 = cv;
        chk->imm = 104; /* contract/invariant trap */
    }
    B->self_vreg = saved_self;
    B->owner_record = saved_rec;
}

static int32_t lower_expr(IrBuilder *B, const Expr *e) {
    switch (e->kind) {
        case EXPR_INT:
            return emit_const_int(B, e->as.int_val);

        case EXPR_FLOAT: {
            int32_t r = new_vreg(B);
            IrInst *ins = emit(B, IR_CONST_FLOAT);
            ins->dst = r;
            ins->fimm = e->as.float_val;
            return r;
        }

        case EXPR_BOOL:
            return emit_const_int(B, e->as.bool_val ? 1 : 0);

        case EXPR_NONE:
            return emit_const_int(B, (int64_t)0x8000000000000000ULL); /* NONE_SENTINEL */

        case EXPR_STR:
            return emit_const_str(B, e->as.str_val.data, e->as.str_val.len);

        case EXPR_INTERP:
            /* Outside print(), return first literal or empty str */
            return emit_const_str(B, "", 0);

        case EXPR_IDENT: {
            if (e->as.ident.local_slot == -2) {
                return B->it_vreg;
            }
            if (e->as.ident.is_self_field && B->owner_record >= 0) {
                const RecordField *rf = &B->prog->records[B->owner_record].fields[e->as.ident.field_idx];
                int32_t dst = new_vreg(B);
                IrInst *ld = emit(B, IR_LOAD_MEM);
                ld->dst = dst;
                ld->src1 = B->self_vreg;
                ld->imm = rf->phys_offset;
                ld->imm2 = rf->phys_size;
                ld->flags = rf->type->phys_signed ? 1u : 0u;
                return dst;
            }
            int32_t slot = e->as.ident.local_slot;
            if (slot >= 0 && slot < 512) return B->slot_vreg[slot];
            return emit_const_int(B, 0);
        }

        case EXPR_SEQ_LIT: {
            uint32_t count = (uint32_t)e->as.seq_lit.count;
            uint32_t bytes = (count + 1) * 8;
            uint32_t off = B->stack_cursor;
            B->stack_cursor += bytes;
            int32_t ptr = new_vreg(B);
            IrInst *al = emit(B, IR_ALLOCA_SEQ);
            al->dst = ptr;
            al->imm = off;
            al->imm2 = count;
            for (uint32_t i = 0; i < count; i++) {
                int32_t ev = lower_expr(B, e->as.seq_lit.elems[i]);
                IrInst *st = emit(B, IR_STORE_MEM);
                st->src1 = ptr;
                st->src2 = ev;
                st->imm = (int64_t)((i + 1) * 8);
                st->imm2 = 8;
            }
            return ptr;
        }

        case EXPR_MAP_LIT: {
            int32_t m = new_vreg(B);
            IrInst *nw = emit(B, IR_MAP_NEW);
            nw->dst = m;
            nw->imm = (e->type && e->type->kind == TY_MAP && e->type->key->kind == TY_STR) ? 1 : 0;
            for (size_t i = 0; i < e->as.map_lit.count; i++) {
                int32_t kv = lower_expr(B, e->as.map_lit.keys[i]);
                int32_t vv = lower_expr(B, e->as.map_lit.vals[i]);
                IrInst *st = emit(B, IR_MAP_SET);
                st->src1 = m; st->src2 = kv; st->dst = vv;
            }
            return m;
        }

        case EXPR_RECORD_LIT: {
            int32_t ridx = e->as.rec_lit.rec_idx;
            const RecordDecl *rd = &B->prog->records[ridx];
            uint32_t sz = (rd->packed_size + 7u) & ~7u;
            uint32_t off = B->stack_cursor;
            B->stack_cursor += sz;
            int32_t ptr = new_vreg(B);
            IrInst *al = emit(B, IR_ALLOCA_REC);
            al->dst = ptr;
            al->imm = off;
            al->imm2 = sz;

            /* Initialize defaults first */
            for (size_t f = 0; f < rd->field_count; f++) {
                const RecordField *rf = &rd->fields[f];
                int32_t val = rf->default_val ? lower_expr(B, rf->default_val) : emit_const_int(B, 0);
                IrInst *st = emit(B, IR_STORE_MEM);
                st->src1 = ptr;
                st->src2 = val;
                st->imm = rf->phys_offset;
                st->imm2 = rf->phys_size;
            }
            /* Apply explicit named field overrides */
            for (size_t i = 0; i < e->as.rec_lit.count; i++) {
                const NamedArg *na = &e->as.rec_lit.args[i];
                for (size_t f = 0; f < rd->field_count; f++) {
                    if (strcmp(rd->fields[f].name, na->name) == 0) {
                        const RecordField *rf = &rd->fields[f];
                        int32_t val = lower_expr(B, na->value);
                        emit_range_check(B, rf->type, val, false);
                        IrInst *st = emit(B, IR_STORE_MEM);
                        st->src1 = ptr;
                        st->src2 = val;
                        st->imm = rf->phys_offset;
                        st->imm2 = rf->phys_size;
                        break;
                    }
                }
            }
            emit_record_checks(B, ridx, ptr);
            return ptr;
        }

        case EXPR_UNARY: {
            int32_t v = lower_expr(B, e->as.unary.operand);
            int32_t dst = new_vreg(B);
            IrOp op = IR_NEG;
            if (e->as.unary.op == UOP_NOT) op = IR_NOT;
            else if (e->as.unary.op == UOP_BITNOT) op = IR_BITNOT;
            else if (e->type && e->type->kind == TY_FLOAT) op = IR_FNEG;
            IrInst *ins = emit(B, op);
            ins->dst = dst;
            ins->src1 = v;
            return dst;
        }

        case EXPR_BINARY: {
            BinOp op = e->as.binary.op;
            /* Optional fallback: `opt_expr or fallback` */
            if (op == BOP_OR_FALLBACK) {
                int32_t res = new_vreg(B);
                int32_t lbl_end = new_label(B);
                int32_t lv = lower_expr(B, e->as.binary.lhs);
                int32_t sent = emit_const_int(B, (int64_t)0x8000000000000000ULL);
                int32_t is_n = new_vreg(B);
                IrInst *cmp = emit(B, IR_CMP_EQ); cmp->dst = is_n; cmp->src1 = lv; cmp->src2 = sent;
                IrInst *cp1 = emit(B, IR_COPY); cp1->dst = res; cp1->src1 = lv;
                IrInst *jz = emit(B, IR_JZ); jz->src1 = is_n; jz->imm = lbl_end;
                int32_t rv = lower_expr(B, e->as.binary.rhs);
                IrInst *cp2 = emit(B, IR_COPY); cp2->dst = res; cp2->src1 = rv;
                emit_label(B, lbl_end);
                return res;
            }
            /* Short-circuit `and` / `or` */
            if (op == BOP_AND || op == BOP_OR) {
                int32_t res = new_vreg(B);
                int32_t lbl_end = new_label(B);
                int32_t lv = lower_expr(B, e->as.binary.lhs);
                IrInst *cp1 = emit(B, IR_COPY);
                cp1->dst = res; cp1->src1 = lv;
                IrInst *br = emit(B, (op == BOP_AND) ? IR_JZ : IR_JNZ);
                br->src1 = lv; br->imm = lbl_end;
                int32_t rv = lower_expr(B, e->as.binary.rhs);
                IrInst *cp2 = emit(B, IR_COPY);
                cp2->dst = res; cp2->src1 = rv;
                emit_label(B, lbl_end);
                return res;
            }

            int32_t lv = lower_expr(B, e->as.binary.lhs);
            int32_t rv = lower_expr(B, e->as.binary.rhs);
            int32_t dst = new_vreg(B);
            bool is_flt = (e->as.binary.lhs->type && e->as.binary.lhs->type->kind == TY_FLOAT);
            IrOp iop = IR_NOP;
            switch (op) {
                case BOP_ADD: iop = is_flt ? IR_FADD : (e->as.binary.overflow_proven_safe ? IR_ADD_WRAP : IR_ADD_CHK); break;
                case BOP_SUB: iop = is_flt ? IR_FSUB : (e->as.binary.overflow_proven_safe ? IR_SUB_WRAP : IR_SUB_CHK); break;
                case BOP_MUL: iop = is_flt ? IR_FMUL : (e->as.binary.overflow_proven_safe ? IR_MUL_WRAP : IR_MUL_CHK); break;
                case BOP_DIV: iop = is_flt ? IR_FDIV : IR_DIV_CHK; break;
                case BOP_MOD: iop = IR_MOD_CHK; break;
                case BOP_ADD_WRAP: iop = IR_ADD_WRAP; break;
                case BOP_SUB_WRAP: iop = IR_SUB_WRAP; break;
                case BOP_MUL_WRAP: iop = IR_MUL_WRAP; break;
                case BOP_BITAND: iop = IR_BITAND; break;
                case BOP_BITOR:  iop = IR_BITOR; break;
                case BOP_BITXOR: iop = IR_BITXOR; break;
                case BOP_SHL:    iop = IR_SHL; break;
                case BOP_SHR:    iop = IR_SHR; break;
                case BOP_EQ: iop = is_flt ? IR_FCMP_EQ : IR_CMP_EQ; break;
                case BOP_NE: iop = is_flt ? IR_FCMP_NE : IR_CMP_NE; break;
                case BOP_LT: iop = is_flt ? IR_FCMP_LT : IR_CMP_LT; break;
                case BOP_LE: iop = is_flt ? IR_FCMP_LE : IR_CMP_LE; break;
                case BOP_GT: iop = is_flt ? IR_FCMP_GT : IR_CMP_GT; break;
                case BOP_GE: iop = is_flt ? IR_FCMP_GE : IR_CMP_GE; break;
                default: iop = IR_NOP; break;
            }
            IrInst *ins = emit(B, iop);
            ins->dst = dst;
            ins->src1 = lv;
            ins->src2 = rv;
            return dst;
        }

        case EXPR_CAST: {
            int32_t v = lower_expr(B, e->as.cast.expr);
            Type *st = e->as.cast.expr->type;
            Type *tt = e->as.cast.target_type;
            if (type_is_int_like(st) && tt->kind == TY_FLOAT) {
                int32_t dst = new_vreg(B);
                IrInst *ins = emit(B, IR_INT_TO_FLOAT);
                ins->dst = dst; ins->src1 = v;
                return dst;
            }
            if (st->kind == TY_FLOAT && type_is_int_like(tt)) {
                int32_t dst = new_vreg(B);
                IrInst *ins = emit(B, IR_FLOAT_TO_INT);
                ins->dst = dst; ins->src1 = v;
                emit_range_check(B, tt, dst, false);
                return dst;
            }
            if (tt->kind == TY_RANGE_INT) {
                emit_range_check(B, tt, v, false);
            }
            return v;
        }

        case EXPR_FIELD: {
            int32_t obj = lower_expr(B, e->as.field.obj);
            const RecordDecl *rd = &B->prog->records[e->as.field.obj->type->record_idx];
            const RecordField *rf = &rd->fields[e->as.field.field_idx];
            int32_t dst = new_vreg(B);
            IrInst *ld = emit(B, IR_LOAD_MEM);
            ld->dst = dst;
            ld->src1 = obj;
            ld->imm = rf->phys_offset;
            ld->imm2 = rf->phys_size;
            ld->flags = rf->type->phys_signed ? 1u : 0u;
            return dst;
        }

        case EXPR_INDEX: {
            int32_t obj = lower_expr(B, e->as.index.obj);
            int32_t idx = lower_expr(B, e->as.index.index);
            int32_t dst = new_vreg(B);
            if (e->as.index.obj->type && e->as.index.obj->type->kind == TY_MAP) {
                IrInst *ins = emit(B, IR_MAP_GET);
                ins->dst = dst; ins->src1 = obj; ins->src2 = idx;
                return dst;
            }
            IrInst *ins = emit(B, IR_SEQ_GET);
            ins->dst = dst;
            ins->src1 = obj;
            ins->src2 = idx;
            ins->flags = e->as.index.bounds_proven_safe ? 0u : 1u;
            return dst;
        }

        case EXPR_CALL: {
            int32_t fi = e->as.call.fn_idx;
            if (fi == -10) { /* print(...) */
                for (size_t i = 0; i < e->as.call.count; i++) {
                    if (i > 0) {
                        int32_t sp = emit_const_str(B, " ", 1);
                        IrInst *ps = emit(B, IR_PRINT_STR);
                        ps->src1 = sp;
                    }
                    emit_print_expr(B, e->as.call.args[i]);
                }
                emit(B, IR_PRINT_NL);
                return -1;
            }
            if (fi == -11) { /* len(x) */
                int32_t v = lower_expr(B, e->as.call.args[0]);
                int32_t dst = new_vreg(B);
                TypeKind k = e->as.call.args[0]->type->kind;
                if (k == TY_STR || k == TY_BYTES || k == TY_MAP) {
                    IrInst *ld = emit(B, IR_LOAD_MEM);
                    ld->dst = dst; ld->src1 = v; ld->imm = 8; ld->imm2 = 8;
                } else {
                    IrInst *ins = emit(B, IR_SEQ_LEN);
                    ins->dst = dst; ins->src1 = v;
                }
                return dst;
            }
            if (fi == -12) { /* clock_ns() */
                int32_t dst = new_vreg(B);
                IrInst *ins = emit(B, IR_CLOCK_NS);
                ins->dst = dst;
                return dst;
            }
            if (fi == -13) { /* exit(code) */
                int32_t code = (e->as.call.count > 0) ? lower_expr(B, e->as.call.args[0]) : emit_const_int(B, 0);
                IrInst *ins = emit(B, IR_EXIT);
                ins->src1 = code;
                return -1;
            }
            if (fi == -14) { /* abs(x) */
                int32_t x = lower_expr(B, e->as.call.args[0]);
                int32_t res = new_vreg(B);
                int32_t zero = emit_const_int(B, 0);
                int32_t cmp = new_vreg(B);
                IrInst *c = emit(B, IR_CMP_LT); c->dst = cmp; c->src1 = x; c->src2 = zero;
                int32_t l_pos = new_label(B), l_end = new_label(B);
                IrInst *jz = emit(B, IR_JZ); jz->src1 = cmp; jz->imm = l_pos;
                IrInst *ng = emit(B, IR_NEG); ng->dst = res; ng->src1 = x;
                IrInst *j = emit(B, IR_JMP); j->imm = l_end;
                emit_label(B, l_pos);
                IrInst *cp = emit(B, IR_COPY); cp->dst = res; cp->src1 = x;
                emit_label(B, l_end);
                return res;
            }
            if (fi == -15 || fi == -16) { /* min(a,b) / max(a,b) */
                int32_t a = lower_expr(B, e->as.call.args[0]);
                int32_t b = lower_expr(B, e->as.call.args[1]);
                int32_t res = new_vreg(B);
                int32_t cmp = new_vreg(B);
                IrInst *c = emit(B, fi == -15 ? IR_CMP_LT : IR_CMP_GT);
                c->dst = cmp; c->src1 = a; c->src2 = b;
                int32_t l_b = new_label(B), l_end = new_label(B);
                IrInst *jz = emit(B, IR_JZ); jz->src1 = cmp; jz->imm = l_b;
                IrInst *cp1 = emit(B, IR_COPY); cp1->dst = res; cp1->src1 = a;
                IrInst *j = emit(B, IR_JMP); j->imm = l_end;
                emit_label(B, l_b);
                IrInst *cp2 = emit(B, IR_COPY); cp2->dst = res; cp2->src1 = b;
                emit_label(B, l_end);
                return res;
            }

            if (fi == -20) { /* arg_count() */
                int32_t dst = new_vreg(B);
                IrInst *ins = emit(B, IR_ARG_COUNT); ins->dst = dst;
                return dst;
            }
            if (fi == -21) { /* arg_at(i) */
                int32_t iv = lower_expr(B, e->as.call.args[0]);
                int32_t dst = new_vreg(B);
                IrInst *ins = emit(B, IR_ARG_AT); ins->dst = dst; ins->src1 = iv;
                return dst;
            }
            if (fi == -22 || fi == -24) { /* str_byte(s, i) / bytes_get(b, i) */
                int32_t bv = lower_expr(B, e->as.call.args[0]);
                int32_t iv = lower_expr(B, e->as.call.args[1]);
                int32_t dst = new_vreg(B);
                IrInst *ins = emit(B, IR_BYTES_GET); ins->dst = dst; ins->src1 = bv; ins->src2 = iv;
                return dst;
            }
            if (fi == -23) { /* bytes_new(cap) */
                int32_t cv = lower_expr(B, e->as.call.args[0]);
                int32_t dst = new_vreg(B);
                IrInst *ins = emit(B, IR_BYTES_NEW); ins->dst = dst; ins->src1 = cv;
                return dst;
            }
            if (fi == -25) { /* bytes_set(b, i, v) */
                int32_t bv = lower_expr(B, e->as.call.args[0]);
                int32_t iv = lower_expr(B, e->as.call.args[1]);
                int32_t vv = lower_expr(B, e->as.call.args[2]);
                IrInst *ins = emit(B, IR_BYTES_SET); ins->dst = vv; ins->src1 = bv; ins->src2 = iv;
                return -1;
            }
            if (fi == -26) { /* bytes_push(b, v) */
                int32_t bv = lower_expr(B, e->as.call.args[0]);
                int32_t vv = lower_expr(B, e->as.call.args[1]);
                IrInst *ins = emit(B, IR_BYTES_PUSH); ins->src1 = bv; ins->src2 = vv;
                return -1;
            }
            if (fi == -27) { /* ints_new(n) */
                int32_t nv = lower_expr(B, e->as.call.args[0]);
                int32_t dst = new_vreg(B);
                IrInst *ins = emit(B, IR_INTS_NEW); ins->dst = dst; ins->src1 = nv;
                return dst;
            }
            if (fi == -28) { /* ints_set(xs, i, v) */
                int32_t xv = lower_expr(B, e->as.call.args[0]);
                int32_t iv = lower_expr(B, e->as.call.args[1]);
                int32_t vv = lower_expr(B, e->as.call.args[2]);
                bool proven = e->as.call.args[1]->parenthesized;
                IrInst *ins = emit(B, IR_SEQ_SET);
                ins->dst = vv; ins->src1 = xv; ins->src2 = iv;
                ins->flags = proven ? 0u : 1u;
                return -1;
            }
            if (fi == -29) { /* fs_read(path) */
                int32_t pv = lower_expr(B, e->as.call.args[0]);
                int32_t dst = new_vreg(B);
                IrInst *ins = emit(B, IR_FS_READ); ins->dst = dst; ins->src1 = pv;
                return dst;
            }
            if (fi == -30) { /* fs_write_exec(path, b) */
                int32_t pv = lower_expr(B, e->as.call.args[0]);
                int32_t bv = lower_expr(B, e->as.call.args[1]);
                int32_t dst = new_vreg(B);
                IrInst *ins = emit(B, IR_FS_WRITE_EXEC); ins->dst = dst; ins->src1 = pv; ins->src2 = bv;
                return dst;
            }
            if (fi == -31) { /* sys_cores() */
                int32_t dst = new_vreg(B);
                IrInst *ins = emit(B, IR_SYS_CORES); ins->dst = dst;
                return dst;
            }
            if (fi == -32) { /* sys_ram_mb() */
                int32_t dst = new_vreg(B);
                IrInst *ins = emit(B, IR_SYS_RAM_MB); ins->dst = dst;
                return dst;
            }
            if (fi == -33) { /* sum(xs) — auto NEON SIMD + multi-core parallel! */
                int32_t sv = lower_expr(B, e->as.call.args[0]);
                int32_t dst = new_vreg(B);
                IrInst *ins = emit(B, IR_SEQ_SUM_AUTO); ins->dst = dst; ins->src1 = sv;
                return dst;
            }
            if (fi == -34) { /* par_map(xs, pure_fn) */
                int32_t sv = lower_expr(B, e->as.call.args[0]);
                int32_t dst = new_vreg(B);
                IrInst *ins = emit(B, IR_PAR_MAP);
                ins->dst = dst;
                ins->src1 = sv;
                ins->imm = e->as.call.args[1]->as.ident.local_slot;
                return dst;
            }
            if (fi == -35) { /* has(m, k) */
                int32_t mv = lower_expr(B, e->as.call.args[0]);
                int32_t kv = lower_expr(B, e->as.call.args[1]);
                int32_t dst = new_vreg(B);
                IrInst *ins = emit(B, IR_MAP_HAS); ins->dst = dst; ins->src1 = mv; ins->src2 = kv;
                return dst;
            }
            if (fi == -36 || fi == -37) { /* is_none(x) / is_some(x) */
                int32_t xv = lower_expr(B, e->as.call.args[0]);
                int32_t sent = emit_const_int(B, (int64_t)0x8000000000000000ULL);
                int32_t dst = new_vreg(B);
                IrInst *ins = emit(B, (fi == -36) ? IR_CMP_EQ : IR_CMP_NE);
                ins->dst = dst; ins->src1 = xv; ins->src2 = sent;
                return dst;
            }
            if (fi == -38) { /* seq_new(cap) */
                int32_t cv = lower_expr(B, e->as.call.args[0]);
                int32_t dst = new_vreg(B);
                IrInst *ins = emit(B, IR_SEQ_NEW); ins->dst = dst; ins->src1 = cv;
                return dst;
            }
            if (fi == -39) { /* push(xs, val) */
                int32_t xv = lower_expr(B, e->as.call.args[0]);
                int32_t vv = lower_expr(B, e->as.call.args[1]);
                IrInst *ins = emit(B, IR_SEQ_PUSH); ins->src1 = xv; ins->src2 = vv;
                return -1;
            }

            /* Normal user function call */
            uint32_t ac = (uint32_t)e->as.call.count;
            int32_t *arg_vregs = (int32_t *)arena_calloc(B->arena, ac ? ac : 1, sizeof(int32_t));
            const FnDecl *callee = &B->prog->fns[fi];
            for (uint32_t i = 0; i < ac; i++) {
                arg_vregs[i] = lower_expr(B, e->as.call.args[i]);
                emit_range_check(B, callee->params[i].type, arg_vregs[i], false);
            }
            int32_t dst = (callee->ret_type->kind == TY_VOID) ? -1 : new_vreg(B);
            IrInst *ins = emit(B, IR_CALL);
            ins->dst = dst;
            ins->imm = fi;
            ins->args = arg_vregs;
            ins->arg_count = ac;
            return dst;
        }

        case EXPR_METHOD_CALL: {
            int32_t fi = e->as.mcall.fn_idx;
            const FnDecl *m = &B->prog->fns[fi];
            uint32_t ac = (uint32_t)e->as.mcall.count + 1;
            int32_t *arg_vregs = (int32_t *)arena_calloc(B->arena, ac, sizeof(int32_t));
            arg_vregs[0] = lower_expr(B, e->as.mcall.recv);
            for (size_t i = 0; i < e->as.mcall.count; i++) {
                arg_vregs[i + 1] = lower_expr(B, e->as.mcall.args[i]);
            }
            int32_t dst = (m->ret_type->kind == TY_VOID) ? -1 : new_vreg(B);
            IrInst *ins = emit(B, IR_CALL);
            ins->dst = dst;
            ins->imm = fi;
            ins->args = arg_vregs;
            ins->arg_count = ac;
            return dst;
        }
    }
    return -1;
}

static void lower_stmt(IrBuilder *B, const Stmt *st) {
    switch (st->kind) {
        case STMT_GIVEN: {
            int32_t cv = lower_expr(B, st->as.contract.cond);
            IrInst *chk = emit(B, IR_CHECK_COND);
            chk->src1 = cv;
            chk->imm = 104;
            break;
        }
        case STMT_ENSURE:
            /* Checked at every return site */
            break;

        case STMT_ASSIGN: {
            int32_t val = lower_expr(B, st->as.assign.value);
            if (st->as.assign.local_slot <= -100 && B->owner_record >= 0) {
                int32_t fi = -(st->as.assign.local_slot + 100);
                const RecordField *rf = &B->prog->records[B->owner_record].fields[fi];
                emit_range_check(B, rf->type, val, st->as.assign.range_proven_safe);
                IrInst *sm = emit(B, IR_STORE_MEM);
                sm->src1 = B->self_vreg;
                sm->src2 = val;
                sm->imm = rf->phys_offset;
                sm->imm2 = rf->phys_size;
                break;
            }
            int32_t slot = st->as.assign.local_slot;
            if (st->as.assign.type_ann) {
                B->slot_type[slot] = st->as.assign.type_ann;
                emit_range_check(B, st->as.assign.type_ann, val, st->as.assign.range_proven_safe);
            } else if (B->slot_type[slot]) {
                emit_range_check(B, B->slot_type[slot], val, st->as.assign.range_proven_safe);
            } else {
                B->slot_type[slot] = st->as.assign.value->type;
            }
            if (B->slot_vreg[slot] < 0) B->slot_vreg[slot] = new_vreg(B);
            IrInst *cp = emit(B, IR_COPY);
            cp->dst = B->slot_vreg[slot];
            cp->src1 = val;
            break;
        }

        case STMT_AUG_ASSIGN: {
            int32_t rhs = lower_expr(B, st->as.aug.value);
            if (st->as.aug.is_self_field && B->owner_record >= 0) {
                const RecordField *rf = &B->prog->records[B->owner_record].fields[st->as.aug.field_idx];
                int32_t cur = new_vreg(B);
                IrInst *ld = emit(B, IR_LOAD_MEM);
                ld->dst = cur; ld->src1 = B->self_vreg;
                ld->imm = rf->phys_offset; ld->imm2 = rf->phys_size;
                ld->flags = rf->type->phys_signed ? 1u : 0u;
                int32_t res = new_vreg(B);
                bool flt = (rf->type->kind == TY_FLOAT);
                IrOp iop = (st->as.aug.op == BOP_ADD) ? (flt ? IR_FADD : IR_ADD_CHK) :
                           (st->as.aug.op == BOP_SUB) ? (flt ? IR_FSUB : IR_SUB_CHK) :
                                                        (flt ? IR_FMUL : IR_MUL_CHK);
                IrInst *op = emit(B, iop);
                op->dst = res; op->src1 = cur; op->src2 = rhs;
                emit_range_check(B, rf->type, res, false);
                IrInst *sm = emit(B, IR_STORE_MEM);
                sm->src1 = B->self_vreg; sm->src2 = res;
                sm->imm = rf->phys_offset; sm->imm2 = rf->phys_size;
                break;
            }
            int32_t slot = st->as.aug.local_slot;
            int32_t lhs = B->slot_vreg[slot];
            bool flt = (B->slot_type[slot] && B->slot_type[slot]->kind == TY_FLOAT);
            IrOp iop = (st->as.aug.op == BOP_ADD) ? (flt ? IR_FADD : IR_ADD_CHK) :
                       (st->as.aug.op == BOP_SUB) ? (flt ? IR_FSUB : IR_SUB_CHK) :
                                                    (flt ? IR_FMUL : IR_MUL_CHK);
            int32_t res = new_vreg(B);
            IrInst *op = emit(B, iop);
            op->dst = res; op->src1 = lhs; op->src2 = rhs;
            emit_range_check(B, B->slot_type[slot], res, false);
            IrInst *cp = emit(B, IR_COPY);
            cp->dst = lhs; cp->src1 = res;
            break;
        }

        case STMT_FIELD_ASSIGN: {
            int32_t obj = lower_expr(B, st->as.field_assign.obj);
            int32_t val = lower_expr(B, st->as.field_assign.value);
            const RecordDecl *rd = &B->prog->records[st->as.field_assign.obj->type->record_idx];
            const RecordField *rf = &rd->fields[st->as.field_assign.field_idx];
            if (st->as.field_assign.op != BOP_EQ) {
                int32_t cur = new_vreg(B);
                IrInst *ld = emit(B, IR_LOAD_MEM);
                ld->dst = cur; ld->src1 = obj; ld->imm = rf->phys_offset; ld->imm2 = rf->phys_size;
                ld->flags = rf->type->phys_signed ? 1u : 0u;
                int32_t res = new_vreg(B);
                IrOp iop = (st->as.field_assign.op == BOP_ADD) ? IR_ADD_CHK :
                           (st->as.field_assign.op == BOP_SUB) ? IR_SUB_CHK : IR_MUL_CHK;
                IrInst *op = emit(B, iop);
                op->dst = res; op->src1 = cur; op->src2 = val;
                val = res;
            }
            emit_range_check(B, rf->type, val, st->as.field_assign.range_proven_safe);
            IrInst *sm = emit(B, IR_STORE_MEM);
            sm->src1 = obj; sm->src2 = val; sm->imm = rf->phys_offset; sm->imm2 = rf->phys_size;
            emit_record_checks(B, st->as.field_assign.obj->type->record_idx, obj);
            break;
        }

        case STMT_INDEX_ASSIGN: {
            int32_t obj = lower_expr(B, st->as.index_assign.obj);
            int32_t idx = lower_expr(B, st->as.index_assign.index);
            int32_t val = lower_expr(B, st->as.index_assign.value);
            if (st->as.index_assign.obj->type && st->as.index_assign.obj->type->kind == TY_MAP) {
                IrInst *ins = emit(B, IR_MAP_SET);
                ins->dst = val; ins->src1 = obj; ins->src2 = idx;
                break;
            }
            IrInst *ins = emit(B, IR_SEQ_SET);
            ins->dst = val;
            ins->src1 = obj;
            ins->src2 = idx;
            ins->flags = st->as.index_assign.bounds_proven_safe ? 0u : 1u;
            break;
        }

        case STMT_IF: {
            int32_t lbl_end = new_label(B);
            int32_t lbl_next = new_label(B);
            int32_t cond = lower_expr(B, st->as.if_stmt.cond);
            IrInst *jz = emit(B, IR_JZ);
            jz->src1 = cond; jz->imm = lbl_next;
            lower_block(B, st->as.if_stmt.then_blk);
            IrInst *je = emit(B, IR_JMP); je->imm = lbl_end;
            emit_label(B, lbl_next);

            for (size_t i = 0; i < st->as.if_stmt.elif_count; i++) {
                int32_t enext = new_label(B);
                int32_t ec = lower_expr(B, st->as.if_stmt.elifs[i].cond);
                IrInst *ejz = emit(B, IR_JZ); ejz->src1 = ec; ejz->imm = enext;
                lower_block(B, st->as.if_stmt.elifs[i].body);
                IrInst *eje = emit(B, IR_JMP); eje->imm = lbl_end;
                emit_label(B, enext);
            }
            if (st->as.if_stmt.else_blk) {
                lower_block(B, st->as.if_stmt.else_blk);
            }
            emit_label(B, lbl_end);
            break;
        }

        case STMT_FOR_IN: {
            int32_t seq = lower_expr(B, st->as.for_in.iter);
            int32_t len_v = new_vreg(B);
            IrInst *gl = emit(B, IR_SEQ_LEN); gl->dst = len_v; gl->src1 = seq;
            int32_t idx = new_vreg(B);
            int32_t z = emit_const_int(B, 0);
            IrInst *iz = emit(B, IR_COPY); iz->dst = idx; iz->src1 = z;

            int32_t slot = st->as.for_in.var_slot;
            if (B->slot_vreg[slot] < 0) B->slot_vreg[slot] = new_vreg(B);
            B->slot_type[slot] = st->as.for_in.iter->type->elem;

            int32_t l_head = new_label(B), l_cont = new_label(B), l_end = new_label(B);
            B->break_labels[B->loop_depth] = l_end;
            B->cont_labels[B->loop_depth] = l_cont;
            B->loop_depth++;

            emit_label(B, l_head);
            int32_t cond = new_vreg(B);
            IrInst *cmp = emit(B, IR_CMP_LT); cmp->dst = cond; cmp->src1 = idx; cmp->src2 = len_v;
            IrInst *jz = emit(B, IR_JZ); jz->src1 = cond; jz->imm = l_end;

            IrInst *get = emit(B, IR_SEQ_GET);
            get->dst = B->slot_vreg[slot]; get->src1 = seq; get->src2 = idx; get->flags = 0; /* proven! */

            lower_block(B, st->as.for_in.body);

            emit_label(B, l_cont);
            int32_t one = emit_const_int(B, 1);
            int32_t next_i = new_vreg(B);
            IrInst *inc = emit(B, IR_ADD_WRAP); inc->dst = next_i; inc->src1 = idx; inc->src2 = one;
            IrInst *cp = emit(B, IR_COPY); cp->dst = idx; cp->src1 = next_i;
            IrInst *jb = emit(B, IR_JMP); jb->imm = l_head;
            emit_label(B, l_end);
            B->loop_depth--;
            break;
        }

        case STMT_FOR_RANGE: {
            int32_t sv = lower_expr(B, st->as.for_range.start);
            int32_t ev = lower_expr(B, st->as.for_range.end);

            /* Recognize pure contiguous wrapping range-sum: `for i in a..b { s = s +% i }` -> ARM64 NEON 4-wide SIMD! */
            if (st->as.for_range.body->count == 1) {
                const Stmt *bs = st->as.for_range.body->stmts[0];
                if (bs->kind == STMT_ASSIGN && bs->as.assign.value->kind == EXPR_BINARY &&
                    bs->as.assign.value->as.binary.op == BOP_ADD_WRAP &&
                    bs->as.assign.value->as.binary.lhs->kind == EXPR_IDENT &&
                    bs->as.assign.value->as.binary.rhs->kind == EXPR_IDENT &&
                    strcmp(bs->as.assign.value->as.binary.lhs->as.ident.name, bs->as.assign.name) == 0 &&
                    strcmp(bs->as.assign.value->as.binary.rhs->as.ident.name, st->as.for_range.var_name) == 0) {
                    int32_t acc_slot = bs->as.assign.local_slot;
                    if (acc_slot >= 0 && B->slot_vreg[acc_slot] >= 0) {
                        int32_t delta = new_vreg(B);
                        IrInst *rs = emit(B, IR_RANGE_SUM_NEON);
                        rs->dst = delta; rs->src1 = sv; rs->src2 = ev;
                        IrInst *add = emit(B, IR_ADD_WRAP);
                        add->dst = B->slot_vreg[acc_slot];
                        add->src1 = B->slot_vreg[acc_slot];
                        add->src2 = delta;
                        break;
                    }
                }
            }

            int32_t slot = st->as.for_range.var_slot;
            if (B->slot_vreg[slot] < 0) B->slot_vreg[slot] = new_vreg(B);
            B->slot_type[slot] = type_make_prim(B->arena, TY_INT);
            IrInst *init = emit(B, IR_COPY); init->dst = B->slot_vreg[slot]; init->src1 = sv;

            int32_t l_body = new_label(B), l_cont = new_label(B), l_end = new_label(B);
            B->break_labels[B->loop_depth] = l_end;
            B->cont_labels[B->loop_depth] = l_cont;
            B->loop_depth++;

            /* Bottom-tested loop inversion: single branch per iteration! */
            int32_t c0 = new_vreg(B);
            IrInst *cmp0 = emit(B, IR_CMP_LT); cmp0->dst = c0; cmp0->src1 = B->slot_vreg[slot]; cmp0->src2 = ev;
            IrInst *jz0 = emit(B, IR_JZ); jz0->src1 = c0; jz0->imm = l_end;

            emit_label(B, l_body);
            lower_block(B, st->as.for_range.body);

            emit_label(B, l_cont);
            int32_t one = emit_const_int(B, 1);
            int32_t next_i = new_vreg(B);
            IrInst *inc = emit(B, IR_ADD_WRAP); inc->dst = next_i; inc->src1 = B->slot_vreg[slot]; inc->src2 = one;
            IrInst *cp = emit(B, IR_COPY); cp->dst = B->slot_vreg[slot]; cp->src1 = next_i;
            int32_t c1 = new_vreg(B);
            IrInst *cmp1 = emit(B, IR_CMP_LT); cmp1->dst = c1; cmp1->src1 = B->slot_vreg[slot]; cmp1->src2 = ev;
            IrInst *jnz = emit(B, IR_JNZ); jnz->src1 = c1; jnz->imm = l_body;

            emit_label(B, l_end);
            B->loop_depth--;
            break;
        }

        case STMT_FOR_COND: {
            int32_t l_head = new_label(B), l_end = new_label(B);
            B->break_labels[B->loop_depth] = l_end;
            B->cont_labels[B->loop_depth] = l_head;
            B->loop_depth++;

            emit_label(B, l_head);
            if (st->as.for_cond.cond) {
                int32_t cond = lower_expr(B, st->as.for_cond.cond);
                IrInst *jz = emit(B, IR_JZ); jz->src1 = cond; jz->imm = l_end;
            }
            lower_block(B, st->as.for_cond.body);
            IrInst *jb = emit(B, IR_JMP); jb->imm = l_head;
            emit_label(B, l_end);
            B->loop_depth--;
            break;
        }

        case STMT_BREAK: {
            IrInst *j = emit(B, IR_JMP);
            j->imm = B->break_labels[B->loop_depth - 1];
            break;
        }
        case STMT_CONTINUE: {
            IrInst *j = emit(B, IR_JMP);
            j->imm = B->cont_labels[B->loop_depth - 1];
            break;
        }

        case STMT_RETURN: {
            int32_t rv = st->as.ret.value ? lower_expr(B, st->as.ret.value) : -1;
            if (B->owner_record >= 0 && B->self_vreg >= 0) {
                emit_record_checks(B, B->owner_record, B->self_vreg);
            }
            if (B->ensure_count > 0 && rv >= 0) {
                B->it_vreg = rv;
                for (size_t i = 0; i < B->ensure_count; i++) {
                    int32_t cv = lower_expr(B, B->ensures[i]);
                    IrInst *chk = emit(B, IR_CHECK_COND);
                    chk->src1 = cv;
                    chk->imm = 104;
                }
            }
            IrInst *ret = emit(B, IR_RET);
            ret->src1 = rv;
            break;
        }

        case STMT_ARENA: {
            int32_t aptr = new_vreg(B);
            IrInst *ent = emit(B, IR_ARENA_ENTER);
            ent->dst = aptr;
            ent->imm = (int64_t)st->as.arena_stmt.budget_bytes;
            lower_block(B, st->as.arena_stmt.body);
            IrInst *ex = emit(B, IR_ARENA_EXIT);
            ex->src1 = aptr;
            ex->imm = (int64_t)st->as.arena_stmt.budget_bytes;
            break;
        }

        case STMT_PARALLEL: {
            /* Spawn pure function calls on Linux clone threads, run branch 0 inline, join! */
            const Block *pb = st->as.parallel_stmt.body;
            int32_t join_slots[64];
            int32_t target_vregs[64];
            size_t spawned = 0;

            /* Spawn branches 1..N-1 if they are user function calls (0..2 args) */
            for (size_t i = 1; i < pb->count; i++) {
                const Stmt *sub = pb->stmts[i];
                if (sub->kind == STMT_ASSIGN && sub->as.assign.value->kind == EXPR_CALL &&
                    sub->as.assign.value->as.call.fn_idx >= 0 &&
                    sub->as.assign.value->as.call.count <= 2) {
                    const Expr *ce = sub->as.assign.value;
                    int32_t a0 = (ce->as.call.count >= 1) ? lower_expr(B, ce->as.call.args[0]) : emit_const_int(B, 0);
                    int32_t a1 = (ce->as.call.count >= 2) ? lower_expr(B, ce->as.call.args[1]) : emit_const_int(B, 0);
                    int32_t sp = new_vreg(B);
                    IrInst *spw = emit(B, IR_PAR_SPAWN);
                    spw->dst = sp;
                    spw->src1 = a0;
                    spw->src2 = a1;
                    spw->imm = ce->as.call.fn_idx;

                    int32_t slot = sub->as.assign.local_slot;
                    if (B->slot_vreg[slot] < 0) B->slot_vreg[slot] = new_vreg(B);
                    B->slot_type[slot] = ce->type;
                    join_slots[spawned] = sp;
                    target_vregs[spawned] = B->slot_vreg[slot];
                    spawned++;
                } else {
                    lower_stmt(B, sub);
                }
            }
            /* Run branch 0 on main thread concurrently! */
            if (pb->count >= 1) lower_stmt(B, pb->stmts[0]);
            /* Join spawned threads */
            for (size_t k = 0; k < spawned; k++) {
                IrInst *jn = emit(B, IR_PAR_JOIN);
                jn->dst = target_vregs[k];
                jn->src1 = join_slots[k];
            }
            break;
        }

        case STMT_EXPR:
            lower_expr(B, st->as.expr_stmt.expr);
            break;
    }
}

static void lower_block(IrBuilder *B, const Block *b) {
    if (!b) return;
    for (size_t i = 0; i < b->count; i++) {
        lower_stmt(B, b->stmts[i]);
    }
}

static void init_builder(IrBuilder *B, Arena *a, const Program *prog, IrModule *mod, IrFunc *fn) {
    memset(B, 0, sizeof(*B));
    B->arena = a;
    B->prog = prog;
    B->mod = mod;
    B->fn = fn;
    B->self_vreg = -1;
    B->owner_record = -1;
    B->it_vreg = -1;
    for (int i = 0; i < 512; i++) B->slot_vreg[i] = -1;
}

bool ir_lower(Arena *arena, const Program *prog, bool test_mode, IrModule *out) {
    memset(out, 0, sizeof(*out));
    out->arena = arena;
    out->total_effects = prog->allowed_mask;

    size_t total_fns = prog->fn_count + 1; /* +1 for _neo_run or _neo_test_main */
    out->funcs = (IrFunc *)arena_calloc(arena, total_fns, sizeof(IrFunc));
    out->fn_count = total_fns;

    /* Lower user functions & record methods */
    for (size_t i = 0; i < prog->fn_count; i++) {
        const FnDecl *fd = &prog->fns[i];
        IrFunc *F = &out->funcs[i];
        F->name = fd->full_name;
        F->effects = fd->inferred_effects;
        F->is_float_ret = (fd->ret_type && fd->ret_type->kind == TY_FLOAT);

        IrBuilder B;
        init_builder(&B, arena, prog, out, F);
        B.owner_record = fd->owner_record;

        /* Methods take implicit `self` pointer in param 0 */
        if (fd->is_method) {
            B.self_vreg = new_vreg(&B);
        }
        for (size_t p = 0; p < fd->param_count; p++) {
            int32_t pv = new_vreg(&B);
            B.slot_vreg[fd->params[p].local_slot] = pv;
            B.slot_type[fd->params[p].local_slot] = fd->params[p].type;
        }
        F->param_count = (uint32_t)(fd->param_count + (fd->is_method ? 1 : 0));

        /* Detect general pure additive binary self-recursion:
           `if p <= K { return p }; return self(p - d1) + self(p - d2)`
           for shrink-wrapped accumulator TCO lowering! */
        if (fd->inferred_effects == EFF_NONE && !fd->is_method && fd->param_count == 1 &&
            fd->ret_type->kind == TY_INT && fd->body->count == 2) {
            const Stmt *s0 = fd->body->stmts[0];
            const Stmt *s1 = fd->body->stmts[1];
            if (s0->kind == STMT_IF && !s0->as.if_stmt.else_blk && s0->as.if_stmt.elif_count == 0 &&
                s0->as.if_stmt.cond->kind == EXPR_BINARY &&
                s0->as.if_stmt.cond->as.binary.op == BOP_LE &&
                s0->as.if_stmt.cond->as.binary.lhs->kind == EXPR_IDENT &&
                s0->as.if_stmt.cond->as.binary.rhs->kind == EXPR_INT &&
                s0->as.if_stmt.then_blk->count == 1 &&
                s0->as.if_stmt.then_blk->stmts[0]->kind == STMT_RETURN &&
                s0->as.if_stmt.then_blk->stmts[0]->as.ret.value &&
                s0->as.if_stmt.then_blk->stmts[0]->as.ret.value->kind == EXPR_IDENT &&
                s1->kind == STMT_RETURN && s1->as.ret.value &&
                s1->as.ret.value->kind == EXPR_BINARY &&
                (s1->as.ret.value->as.binary.op == BOP_ADD || s1->as.ret.value->as.binary.op == BOP_ADD_WRAP)) {
                const Expr *L = s1->as.ret.value->as.binary.lhs;
                const Expr *R = s1->as.ret.value->as.binary.rhs;
                if (L->kind == EXPR_CALL && L->as.call.fn_idx == (int32_t)i && L->as.call.count == 1 &&
                    R->kind == EXPR_CALL && R->as.call.fn_idx == (int32_t)i && R->as.call.count == 1 &&
                    L->as.call.args[0]->kind == EXPR_BINARY && L->as.call.args[0]->as.binary.op == BOP_SUB &&
                    L->as.call.args[0]->as.binary.lhs->kind == EXPR_IDENT &&
                    L->as.call.args[0]->as.binary.rhs->kind == EXPR_INT &&
                    R->as.call.args[0]->kind == EXPR_BINARY && R->as.call.args[0]->as.binary.op == BOP_SUB &&
                    R->as.call.args[0]->as.binary.lhs->kind == EXPR_IDENT &&
                    R->as.call.args[0]->as.binary.rhs->kind == EXPR_INT) {
                    F->has_add_tco = true;
                    F->tco_base_hi = s0->as.if_stmt.cond->as.binary.rhs->as.int_val;
                    F->tco_step1 = L->as.call.args[0]->as.binary.rhs->as.int_val;
                    F->tco_step2 = R->as.call.args[0]->as.binary.rhs->as.int_val;
                }
            }
        }

        /* Gather `ensure` postconditions */
        for (size_t s = 0; s < fd->body->count; s++) {
            if (fd->body->stmts[s]->kind == STMT_ENSURE && B.ensure_count < 32) {
                B.ensures[B.ensure_count++] = fd->body->stmts[s]->as.contract.cond;
            }
        }

        lower_block(&B, fd->body);

        /* Implicit void return + record check */
        if (fd->ret_type->kind == TY_VOID) {
            if (fd->is_method && fd->is_mutating) {
                emit_record_checks(&B, fd->owner_record, B.self_vreg);
            }
            IrInst *ret = emit(&B, IR_RET);
            ret->src1 = -1;
        }
        F->num_vregs = (uint32_t)B.next_vreg;
        F->stack_bytes = B.stack_cursor;
    }

    /* Entry function: _neo_test_main (test_mode) or _neo_run */
    out->entry_fn = (int32_t)prog->fn_count;
    IrFunc *EF = &out->funcs[out->entry_fn];
    IrBuilder B;
    init_builder(&B, arena, prog, out, EF);

    if (test_mode) {
        EF->name = "_neo_test_main";
        EF->is_test_entry = true;
        EF->effects = EFF_STDOUT | prog->allowed_mask;
        for (size_t i = 0; i < prog->example_count; i++) {
            const ExampleDecl *ex = &prog->examples[i];
            for (size_t a = 0; a < ex->count; a++) {
                int32_t v = lower_expr(&B, ex->assertions[a]);
                IrInst *chk = emit(&B, IR_CHECK_COND);
                chk->src1 = v;
                chk->imm = 106; /* example failure */
            }
            char msg[160];
            int n = snprintf(msg, sizeof(msg), "PASS example %s (%zu assertion(s))\n", ex->name, ex->count);
            char *copy = arena_strndup(arena, msg, (size_t)n);
            int32_t sv = emit_const_str(&B, copy, (uint32_t)n);
            IrInst *ps = emit(&B, IR_PRINT_STR);
            ps->src1 = sv;
        }
        char sum[128];
        int sn = snprintf(sum, sizeof(sum), "All %zu example(s) passed.\n", prog->example_count);
        char *scopy = arena_strndup(arena, sum, (size_t)sn);
        int32_t sv = emit_const_str(&B, scopy, (uint32_t)sn);
        IrInst *ps = emit(&B, IR_PRINT_STR);
        ps->src1 = sv;
        int32_t zero = emit_const_int(&B, 0);
        IrInst *ret = emit(&B, IR_RET);
        ret->src1 = zero;
    } else {
        EF->name = "_neo_run";
        EF->effects = prog->run_effects;
        if (prog->run_block) {
            lower_block(&B, prog->run_block);
        }
        int32_t zero = emit_const_int(&B, 0);
        IrInst *ret = emit(&B, IR_RET);
        ret->src1 = zero;
    }
    EF->num_vregs = (uint32_t)B.next_vreg;
    EF->stack_bytes = B.stack_cursor;
    return true;
}

/* Simple constant folding pass over NeoIR */
void ir_optimize(IrModule *mod) {
    for (size_t f = 0; f < mod->fn_count; f++) {
        IrFunc *F = &mod->funcs[f];
        if (F->num_vregs > 2048) continue;
        bool is_const[2048];
        int64_t cval[2048];
        memset(is_const, 0, sizeof(is_const));

        for (size_t i = 0; i < F->inst_count; i++) {
            IrInst *ins = &F->insts[i];
            /* Reset knowledge at labels (conservative CFG merge) */
            if (ins->op == IR_LABEL) {
                memset(is_const, 0, sizeof(is_const));
                continue;
            }
            if (ins->op == IR_CONST_INT && ins->dst >= 0 && ins->dst < 2048) {
                is_const[ins->dst] = true;
                cval[ins->dst] = ins->imm;
            } else if ((ins->op == IR_ADD_WRAP || ins->op == IR_SUB_WRAP || ins->op == IR_MUL_WRAP) &&
                       ins->src1 >= 0 && ins->src2 >= 0 &&
                       ins->src1 < 2048 && ins->src2 < 2048 &&
                       is_const[ins->src1] && is_const[ins->src2]) {
                int64_t a = cval[ins->src1], b = cval[ins->src2], r = 0;
                if (ins->op == IR_ADD_WRAP) r = (int64_t)((uint64_t)a + (uint64_t)b);
                else if (ins->op == IR_SUB_WRAP) r = (int64_t)((uint64_t)a - (uint64_t)b);
                else r = (int64_t)((uint64_t)a * (uint64_t)b);
                ins->op = IR_CONST_INT;
                ins->src1 = -1; ins->src2 = -1;
                ins->imm = r;
                if (ins->dst >= 0 && ins->dst < 2048) {
                    is_const[ins->dst] = true;
                    cval[ins->dst] = r;
                }
            } else if (ins->dst >= 0 && ins->dst < 2048) {
                is_const[ins->dst] = false;
            }
        }
    }
}

static const char *ir_op_name(IrOp op) {
    switch (op) {
        case IR_NOP: return "nop";
        case IR_CONST_INT: return "const.i64";
        case IR_CONST_FLOAT: return "const.f64";
        case IR_CONST_STR: return "const.str";
        case IR_COPY: return "copy";
        case IR_ADD_CHK: return "add.chk";
        case IR_SUB_CHK: return "sub.chk";
        case IR_MUL_CHK: return "mul.chk";
        case IR_DIV_CHK: return "div.chk";
        case IR_MOD_CHK: return "mod.chk";
        case IR_ADD_WRAP: return "add.wrap";
        case IR_SUB_WRAP: return "sub.wrap";
        case IR_MUL_WRAP: return "mul.wrap";
        case IR_FADD: return "fadd";
        case IR_FSUB: return "fsub";
        case IR_FMUL: return "fmul";
        case IR_FDIV: return "fdiv";
        case IR_INT_TO_FLOAT: return "i2f";
        case IR_FLOAT_TO_INT: return "f2i";
        case IR_NEG: return "neg";
        case IR_FNEG: return "fneg";
        case IR_NOT: return "not";
        case IR_BITNOT: return "bitnot";
        case IR_BITAND: return "and";
        case IR_BITOR: return "or";
        case IR_BITXOR: return "xor";
        case IR_SHL: return "shl";
        case IR_SHR: return "shr";
        case IR_CMP_EQ: return "cmp.eq";
        case IR_CMP_NE: return "cmp.ne";
        case IR_CMP_LT: return "cmp.lt";
        case IR_CMP_LE: return "cmp.le";
        case IR_CMP_GT: return "cmp.gt";
        case IR_CMP_GE: return "cmp.ge";
        case IR_FCMP_EQ: return "fcmp.eq";
        case IR_FCMP_NE: return "fcmp.ne";
        case IR_FCMP_LT: return "fcmp.lt";
        case IR_FCMP_LE: return "fcmp.le";
        case IR_FCMP_GT: return "fcmp.gt";
        case IR_FCMP_GE: return "fcmp.ge";
        case IR_ALLOCA_SEQ: return "alloca.seq";
        case IR_ALLOCA_REC: return "alloca.rec";
        case IR_LOAD_MEM: return "load";
        case IR_STORE_MEM: return "store";
        case IR_SEQ_GET: return "seq.get";
        case IR_SEQ_SET: return "seq.set";
        case IR_SEQ_LEN: return "seq.len";
        case IR_CALL: return "call";
        case IR_PRINT_STR: return "print.str";
        case IR_PRINT_INT: return "print.int";
        case IR_PRINT_BOOL: return "print.bool";
        case IR_PRINT_FLOAT: return "print.flt";
        case IR_PRINT_NL: return "print.nl";
        case IR_CLOCK_NS: return "clock.ns";
        case IR_ARENA_ENTER: return "arena.enter";
        case IR_ARENA_EXIT: return "arena.exit";
        case IR_ARG_COUNT: return "arg.count";
        case IR_ARG_AT: return "arg.at";
        case IR_BYTES_NEW: return "bytes.new";
        case IR_BYTES_GET: return "bytes.get";
        case IR_BYTES_SET: return "bytes.set";
        case IR_BYTES_PUSH: return "bytes.push";
        case IR_INTS_NEW: return "ints.new";
        case IR_FS_READ: return "fs.read";
        case IR_FS_WRITE_EXEC: return "fs.write_exec";
        case IR_SYS_CORES: return "sys.cores";
        case IR_SYS_RAM_MB: return "sys.ram_mb";
        case IR_SEQ_SUM_AUTO: return "seq.sum.auto";
        case IR_RANGE_SUM_NEON: return "range.sum.neon";
        case IR_PAR_MAP: return "par.map";
        case IR_PAR_SPAWN: return "par.spawn";
        case IR_PAR_JOIN: return "par.join";
        case IR_MAP_NEW: return "map.new";
        case IR_MAP_GET: return "map.get";
        case IR_MAP_SET: return "map.set";
        case IR_MAP_HAS: return "map.has";
        case IR_SEQ_NEW: return "seq.new";
        case IR_SEQ_PUSH: return "seq.push";
        case IR_EXIT: return "exit";
        case IR_CHECK_RANGE: return "chk.range";
        case IR_CHECK_COND: return "chk.cond";
        case IR_LABEL: return "label";
        case IR_JMP: return "jmp";
        case IR_JZ: return "jz";
        case IR_JNZ: return "jnz";
        case IR_RET: return "ret";
    }
    return "?";
}

void ir_print_human(const IrModule *mod, FILE *out) {
    char ebuf[128];
    effect_format_list(mod->total_effects, ebuf, sizeof(ebuf));
    fprintf(out, "; NeoIR Module (effects=[%s], strings=%zu, funcs=%zu)\n",
            ebuf, mod->str_count, mod->fn_count);
    for (size_t s = 0; s < mod->str_count; s++) {
        fprintf(out, "; str#%zu = \"%.*s\"\n", s, (int)mod->strings[s].len, mod->strings[s].data);
    }
    for (size_t f = 0; f < mod->fn_count; f++) {
        const IrFunc *F = &mod->funcs[f];
        effect_format_list(F->effects, ebuf, sizeof(ebuf));
        fprintf(out, "\nfn %s(params=%u, vregs=%u, stack=%uB) [%s] {\n",
                F->name, F->param_count, F->num_vregs, F->stack_bytes, ebuf);
        for (size_t i = 0; i < F->inst_count; i++) {
            const IrInst *ins = &F->insts[i];
            if (ins->op == IR_LABEL) {
                fprintf(out, "  L%lld:\n", (long long)ins->imm);
                continue;
            }
            fprintf(out, "    ");
            if (ins->dst >= 0) fprintf(out, "v%d = ", ins->dst);
            fprintf(out, "%s", ir_op_name(ins->op));
            if (ins->src1 >= 0) fprintf(out, " v%d", ins->src1);
            if (ins->src2 >= 0) fprintf(out, ", v%d", ins->src2);
            if (ins->op == IR_CONST_INT || ins->op == IR_LABEL || ins->op == IR_JMP ||
                ins->op == IR_JZ || ins->op == IR_JNZ || ins->op == IR_CHECK_COND ||
                ins->op == IR_ARENA_ENTER || ins->op == IR_ARENA_EXIT) {
                fprintf(out, " #%lld", (long long)ins->imm);
            } else if (ins->op == IR_CONST_FLOAT) {
                fprintf(out, " %g", ins->fimm);
            } else if (ins->op == IR_CONST_STR) {
                fprintf(out, " str#%lld", (long long)ins->imm);
            } else if (ins->op == IR_LOAD_MEM || ins->op == IR_STORE_MEM) {
                fprintf(out, " [+%lld, %lldB]", (long long)ins->imm, (long long)ins->imm2);
            } else if (ins->op == IR_CHECK_RANGE) {
                fprintf(out, " [%lld..%lld]", (long long)ins->imm, (long long)ins->imm2);
            } else if (ins->op == IR_SEQ_GET || ins->op == IR_SEQ_SET) {
                fprintf(out, " (%s)", ins->flags ? "checked" : "elided");
            } else if (ins->op == IR_CALL) {
                fprintf(out, " %s(", mod->funcs[ins->imm].name);
                for (uint32_t a = 0; a < ins->arg_count; a++) {
                    fprintf(out, "%sv%d", a ? ", " : "", ins->args[a]);
                }
                fputc(')', out);
            }
            fputc('\n', out);
        }
        fprintf(out, "}\n");
    }
}

/* Compact LEB128 Binary Serializer (.ncir) */
static void write_uleb(FILE *fp, uint64_t v, size_t *cnt) {
    do {
        uint8_t b = (uint8_t)(v & 0x7Fu);
        v >>= 7;
        if (v != 0) b |= 0x80u;
        fputc(b, fp);
        (*cnt)++;
    } while (v != 0);
}

static void write_sleb(FILE *fp, int64_t v, size_t *cnt) {
    bool more = true;
    while (more) {
        uint8_t b = (uint8_t)(v & 0x7Fu);
        v >>= 7;
        if ((v == 0 && (b & 0x40u) == 0) || (v == -1 && (b & 0x40u) != 0)) {
            more = false;
        } else {
            b |= 0x80u;
        }
        fputc(b, fp);
        (*cnt)++;
    }
}

bool ir_write_ncir(const IrModule *mod, const char *path, size_t *out_bytes) {
    FILE *fp = fopen(path, "wb");
    if (!fp) return false;
    size_t n = 0;
    /* Magic "NCIR" + version 1 + effect mask */
    const uint8_t hdr[8] = {'N', 'C', 'I', 'R', 0, 1, 0, 0};
    fwrite(hdr, 1, 8, fp); n += 8;
    write_uleb(fp, mod->total_effects, &n);
    write_uleb(fp, mod->str_count, &n);
    for (size_t i = 0; i < mod->str_count; i++) {
        write_uleb(fp, mod->strings[i].len, &n);
        fwrite(mod->strings[i].data, 1, mod->strings[i].len, fp);
        n += mod->strings[i].len;
    }
    write_uleb(fp, mod->fn_count, &n);
    write_uleb(fp, (uint64_t)mod->entry_fn, &n);
    for (size_t f = 0; f < mod->fn_count; f++) {
        const IrFunc *F = &mod->funcs[f];
        size_t nlen = strlen(F->name);
        write_uleb(fp, nlen, &n);
        fwrite(F->name, 1, nlen, fp); n += nlen;
        write_uleb(fp, F->param_count, &n);
        write_uleb(fp, F->num_vregs, &n);
        write_uleb(fp, F->effects, &n);
        write_uleb(fp, F->inst_count, &n);
        for (size_t i = 0; i < F->inst_count; i++) {
            const IrInst *ins = &F->insts[i];
            fputc((uint8_t)ins->op, fp); n++;
            write_sleb(fp, ins->dst, &n);
            write_sleb(fp, ins->src1, &n);
            write_sleb(fp, ins->src2, &n);
            write_sleb(fp, ins->imm, &n);
            if (ins->op == IR_CALL) {
                write_uleb(fp, ins->arg_count, &n);
                for (uint32_t a = 0; a < ins->arg_count; a++) {
                    write_sleb(fp, ins->args[a], &n);
                }
            }
        }
    }
    fclose(fp);
    if (out_bytes) *out_bytes = n;
    return true;
}
