#include "neo.h"
#include <limits.h>
#include <stdlib.h>
#include <string.h>

typedef struct LocalVar {
    const char *name;
    Type *type;
    int32_t slot;
    bool is_param;     /* read-only parameter under value semantics */
    bool is_mutated;   /* inferred by sema */
    bool has_interval;
    int64_t iv_min;
    int64_t iv_max;
    int32_t known_seq_len; /* >=0 if local holds fixed-len sequence */
    const char *len_var_name; /* if created by ints_new(n), remembers "n" */
    const char *len_bound_of; /* if var is bounded < len(seq_name) or < n */
    int scope_depth;
} LocalVar;

typedef struct SemaCtx {
    Arena *arena;
    DiagList *diags;
    Program *prog;

    FnDecl *cur_fn;          /* NULL inside run block or example */
    int32_t cur_record;      /* >=0 inside record method */
    bool in_run;
    bool in_example;
    bool in_ensure;
    Type *cur_ret_type;
    EffectMask *cur_effects;
    uint32_t *cur_proven;
    uint32_t *cur_runtime;
    int loop_depth;

    LocalVar locals[512];
    int local_count;
    int32_t next_slot;
    int scope_depth;
} SemaCtx;

static int32_t find_record(const Program *p, const char *name) {
    for (size_t i = 0; i < p->record_count; i++) {
        if (strcmp(p->records[i].name, name) == 0) return (int32_t)i;
    }
    return -1;
}

static int32_t find_free_fn(const Program *p, const char *name) {
    for (size_t i = 0; i < p->fn_count; i++) {
        if (!p->fns[i].is_method && strcmp(p->fns[i].name, name) == 0) return (int32_t)i;
    }
    return -1;
}

static int32_t find_record_field(const RecordDecl *r, const char *name) {
    for (size_t i = 0; i < r->field_count; i++) {
        if (strcmp(r->fields[i].name, name) == 0) return (int32_t)i;
    }
    return -1;
}

static int32_t find_record_method(const Program *p, int32_t rec_idx, const char *name) {
    const RecordDecl *r = &p->records[rec_idx];
    for (size_t i = 0; i < r->method_count; i++) {
        int32_t fi = r->method_indices[i];
        if (strcmp(p->fns[fi].name, name) == 0) return fi;
    }
    return -1;
}

static LocalVar *find_local(SemaCtx *S, const char *name) {
    for (int i = S->local_count - 1; i >= 0; i--) {
        if (strcmp(S->locals[i].name, name) == 0) return &S->locals[i];
    }
    return NULL;
}

static LocalVar *add_local(SemaCtx *S, const char *name, Type *ty, bool is_param) {
    if (S->local_count >= 512) return &S->locals[511];
    LocalVar *v = &S->locals[S->local_count++];
    memset(v, 0, sizeof(*v));
    v->name = name;
    v->type = ty;
    v->slot = S->next_slot++;
    v->is_param = is_param;
    v->known_seq_len = (ty && ty->kind == TY_SEQ) ? ty->static_len : -1;
    v->scope_depth = S->scope_depth;
    if (ty && ty->kind == TY_RANGE_INT) {
        v->has_interval = true;
        v->iv_min = ty->range_lo;
        v->iv_max = ty->range_hi;
    }
    return v;
}

static void pop_scope(SemaCtx *S) {
    while (S->local_count > 0 && S->locals[S->local_count - 1].scope_depth == S->scope_depth) {
        S->local_count--;
    }
    S->scope_depth--;
}

static void resolve_type(SemaCtx *S, Type *t, Span sp) {
    if (!t) return;
    if (t->kind == TY_SEQ || t->kind == TY_OPT) {
        resolve_type(S, t->elem, sp);
    } else if (t->kind == TY_MAP) {
        resolve_type(S, t->key, sp);
        resolve_type(S, t->elem, sp);
    } else if (t->kind == TY_RECORD) {
        int32_t idx = find_record(S->prog, t->record_name);
        if (idx < 0) {
            diag_error(S->diags, "E0302", "type", sp,
                       "define the record before using it, or check spelling",
                       "unknown type '%s'", t->record_name);
            t->kind = TY_ERROR;
        } else {
            t->record_idx = idx;
            t->phys_bytes = S->prog->records[idx].packed_size;
            t->phys_align = S->prog->records[idx].packed_align;
        }
    }
}

static Type *check_expr(SemaCtx *S, Expr *e);
static void check_block(SemaCtx *S, Block *b);

/* Check assignment of expr into ranged type; returns true if statically proven safe */
static bool check_range_fit(SemaCtx *S, const Type *target, const Expr *val, Span sp) {
    if (!target || target->kind != TY_RANGE_INT) return true;
    if (val->has_interval) {
        if (val->iv_min >= target->range_lo && val->iv_max <= target->range_hi) {
            (*S->cur_proven)++;
            return true;
        }
        if (val->iv_max < target->range_lo || val->iv_min > target->range_hi) {
            diag_error(S->diags, "E0601", "contract", sp,
                       "provide a value within the declared range",
                       "value range [%lld..%lld] is outside required range %lld..%lld",
                       (long long)val->iv_min, (long long)val->iv_max,
                       (long long)target->range_lo, (long long)target->range_hi);
            return true;
        }
    }
    (*S->cur_runtime)++;
    return false;
}

static bool types_assignable(const Type *dst, const Type *src) {
    if (!dst || !src) return false;
    if (dst->kind == TY_ERROR || src->kind == TY_ERROR) return true;
    if (type_is_int_like(dst) && type_is_int_like(src)) return true;
    if (dst->kind == TY_OPT && src->kind == TY_VOID) return true; /* none */
    if (dst->kind == TY_OPT && types_assignable(dst->elem, src)) return true;
    if (dst->kind == TY_SEQ && src->kind == TY_SEQ) {
        return types_assignable(dst->elem, src->elem);
    }
    if (dst->kind == TY_MAP && src->kind == TY_MAP) {
        return types_assignable(dst->key, src->key) && types_assignable(dst->elem, src->elem);
    }
    return type_equals(dst, src);
}

static Type *check_expr(SemaCtx *S, Expr *e) {
    if (!e) return type_make_prim(S->arena, TY_VOID);

    switch (e->kind) {
        case EXPR_INT:
            e->type = type_make_prim(S->arena, TY_INT);
            e->has_interval = true;
            e->iv_min = e->as.int_val;
            e->iv_max = e->as.int_val;
            return e->type;

        case EXPR_FLOAT:
            e->type = type_make_prim(S->arena, TY_FLOAT);
            return e->type;

        case EXPR_BOOL:
            e->type = type_make_prim(S->arena, TY_BOOL);
            return e->type;

        case EXPR_STR:
            e->type = type_make_prim(S->arena, TY_STR);
            return e->type;

        case EXPR_NONE:
            e->type = type_make_prim(S->arena, TY_VOID);
            return e->type;

        case EXPR_INTERP:
            for (size_t i = 0; i < e->as.interp.count; i++) {
                check_expr(S, e->as.interp.parts[i]);
            }
            e->type = type_make_prim(S->arena, TY_STR);
            return e->type;

        case EXPR_IDENT: {
            if (S->in_ensure && strcmp(e->as.ident.name, "it") == 0) {
                e->type = S->cur_ret_type ? S->cur_ret_type : type_make_prim(S->arena, TY_INT);
                e->as.ident.local_slot = -2; /* special marker for return value `it` */
                return e->type;
            }
            LocalVar *lv = find_local(S, e->as.ident.name);
            if (lv) {
                e->type = lv->type;
                e->as.ident.local_slot = lv->slot;
                e->has_interval = lv->has_interval;
                e->iv_min = lv->iv_min;
                e->iv_max = lv->iv_max;
                return e->type;
            }
            if (S->cur_record >= 0) {
                int32_t fi = find_record_field(&S->prog->records[S->cur_record], e->as.ident.name);
                if (fi >= 0) {
                    RecordField *rf = &S->prog->records[S->cur_record].fields[fi];
                    e->type = rf->type;
                    e->as.ident.is_self_field = true;
                    e->as.ident.field_idx = fi;
                    if (rf->type->kind == TY_RANGE_INT) {
                        e->has_interval = true;
                        e->iv_min = rf->type->range_lo;
                        e->iv_max = rf->type->range_hi;
                    }
                    return e->type;
                }
            }
            diag_error(S->diags, "E0303", "type", e->span,
                       "define the variable before referencing it",
                       "undefined identifier '%s'", e->as.ident.name);
            e->type = type_make_prim(S->arena, TY_ERROR);
            return e->type;
        }

        case EXPR_SEQ_LIT: {
            Type *elem_ty = type_make_prim(S->arena, TY_INT);
            for (size_t i = 0; i < e->as.seq_lit.count; i++) {
                Type *et = check_expr(S, e->as.seq_lit.elems[i]);
                if (i == 0) elem_ty = et;
                else if (!types_assignable(elem_ty, et)) {
                    char b1[64], b2[64];
                    type_format(elem_ty, b1, sizeof(b1));
                    type_format(et, b2, sizeof(b2));
                    diag_error(S->diags, "E0301", "type", e->as.seq_lit.elems[i]->span,
                               "all sequence elements must share the same type",
                               "sequence element type mismatch: expected '%s', found '%s'", b1, b2);
                }
            }
            Type *st = type_make_seq(S->arena, elem_ty);
            /* Compiler chooses STACK_INLINE representation for literal sequences! */
            st->seq_repr = SEQ_STACK_INLINE;
            st->static_len = (int32_t)e->as.seq_lit.count;
            e->type = st;
            return st;
        }

        case EXPR_MAP_LIT: {
            *S->cur_effects |= EFF_ALLOC;
            Type *kt = type_make_prim(S->arena, TY_STR);
            Type *vt = type_make_prim(S->arena, TY_INT);
            for (size_t i = 0; i < e->as.map_lit.count; i++) {
                Type *k = check_expr(S, e->as.map_lit.keys[i]);
                Type *v = check_expr(S, e->as.map_lit.vals[i]);
                if (i == 0) { kt = k; vt = v; }
            }
            e->type = type_make_map(S->arena, kt, vt);
            return e->type;
        }

        case EXPR_RECORD_LIT: {
            int32_t ridx = find_record(S->prog, e->as.rec_lit.rec_name);
            if (ridx < 0) {
                diag_error(S->diags, "E0302", "type", e->span,
                           "declare the record before constructing it",
                           "unknown record '%s'", e->as.rec_lit.rec_name);
                e->type = type_make_prim(S->arena, TY_ERROR);
                return e->type;
            }
            e->as.rec_lit.rec_idx = ridx;
            RecordDecl *rd = &S->prog->records[ridx];
            bool provided[64] = {0};
            for (size_t i = 0; i < e->as.rec_lit.count; i++) {
                NamedArg *na = &e->as.rec_lit.args[i];
                int32_t fi = find_record_field(rd, na->name);
                if (fi < 0) {
                    diag_error(S->diags, "E0304", "type", na->span,
                               "check field names on the record declaration",
                               "record '%s' has no field '%s'", rd->name, na->name);
                    continue;
                }
                provided[fi] = true;
                Type *vt = check_expr(S, na->value);
                if (!types_assignable(rd->fields[fi].type, vt)) {
                    char b1[64], b2[64];
                    type_format(rd->fields[fi].type, b1, sizeof(b1));
                    type_format(vt, b2, sizeof(b2));
                    diag_error(S->diags, "E0301", "type", na->value->span,
                               "convert explicitly with `as` if intentional",
                               "field '%s' expects '%s', found '%s'", na->name, b1, b2);
                } else {
                    check_range_fit(S, rd->fields[fi].type, na->value, na->value->span);
                }
            }
            for (size_t i = 0; i < rd->field_count; i++) {
                if (!provided[i] && !rd->fields[i].default_val) {
                    diag_error(S->diags, "E0305", "type", e->span,
                               "provide the missing field or give it a default in the record",
                               "missing required field '%s' in '%s(...)'", rd->fields[i].name, rd->name);
                }
            }
            if (rd->check_count > 0) (*S->cur_runtime) += (uint32_t)rd->check_count;
            Type *rt = type_make_record_ref(S->arena, rd->name);
            rt->record_idx = ridx;
            rt->phys_bytes = rd->packed_size;
            rt->phys_align = rd->packed_align;
            e->type = rt;
            return rt;
        }

        case EXPR_UNARY: {
            Type *ot = check_expr(S, e->as.unary.operand);
            if (e->as.unary.op == UOP_NOT) {
                if (ot->kind != TY_BOOL && ot->kind != TY_ERROR) {
                    diag_error(S->diags, "E0301", "type", e->span,
                               "operator 'not' requires a bool operand",
                               "'not' cannot be applied to non-bool type");
                }
                e->type = type_make_prim(S->arena, TY_BOOL);
                return e->type;
            }
            if (e->as.unary.op == UOP_NEG) {
                if (!type_is_int_like(ot) && ot->kind != TY_FLOAT && ot->kind != TY_ERROR) {
                    diag_error(S->diags, "E0301", "type", e->span,
                               "unary '-' requires int or float",
                               "unary '-' requires numeric operand");
                }
                e->type = (ot->kind == TY_FLOAT) ? type_make_prim(S->arena, TY_FLOAT)
                                                 : type_make_prim(S->arena, TY_INT);
                if (e->as.unary.operand->has_interval) {
                    e->has_interval = true;
                    e->iv_min = -e->as.unary.operand->iv_max;
                    e->iv_max = -e->as.unary.operand->iv_min;
                }
                return e->type;
            }
            /* UOP_BITNOT */
            if (!type_is_int_like(ot) && ot->kind != TY_ERROR) {
                diag_error(S->diags, "E0301", "type", e->span,
                           "bitwise '~' requires an integer", "'~' requires integer operand");
            }
            e->type = type_make_prim(S->arena, TY_INT);
            return e->type;
        }

        case EXPR_BINARY: {
            Expr *L = e->as.binary.lhs;
            Expr *R = e->as.binary.rhs;
            Type *lt = check_expr(S, L);
            Type *rt = check_expr(S, R);
            BinOp op = e->as.binary.op;

            if (op == BOP_AND || op == BOP_OR) {
                /* Optional unwrap: `opt_expr or fallback` */
                if (op == BOP_OR && lt->kind == TY_OPT) {
                    if (!types_assignable(lt->elem, rt)) {
                        diag_error(S->diags, "E0301", "type", e->span,
                                   "fallback value after `or` must match the optional's inner type",
                                   "incompatible fallback type for `or`");
                    }
                    e->as.binary.op = BOP_OR_FALLBACK;
                    e->type = lt->elem;
                    return e->type;
                }
                if ((lt->kind != TY_BOOL && lt->kind != TY_ERROR) ||
                    (rt->kind != TY_BOOL && rt->kind != TY_ERROR)) {
                    diag_error(S->diags, "E0301", "type", e->span,
                               "logical 'and'/'or' require bool operands (or T? on left of 'or')",
                               "logical operator requires bool operands");
                }
                e->type = type_make_prim(S->arena, TY_BOOL);
                return e->type;
            }

            if (op == BOP_EQ || op == BOP_NE || op == BOP_LT || op == BOP_LE || op == BOP_GT || op == BOP_GE) {
                if (!types_assignable(lt, rt) && !types_assignable(rt, lt)) {
                    char b1[64], b2[64];
                    type_format(lt, b1, sizeof(b1));
                    type_format(rt, b2, sizeof(b2));
                    diag_error(S->diags, "E0301", "type", e->span,
                               "convert explicitly with `as` before comparing different types",
                               "cannot compare '%s' with '%s'", b1, b2);
                }
                e->type = type_make_prim(S->arena, TY_BOOL);
                return e->type;
            }

            if (op == BOP_BITAND || op == BOP_BITOR || op == BOP_BITXOR || op == BOP_SHL || op == BOP_SHR) {
                if ((!type_is_int_like(lt) && lt->kind != TY_ERROR) ||
                    (!type_is_int_like(rt) && rt->kind != TY_ERROR)) {
                    diag_error(S->diags, "E0301", "type", e->span,
                               "bitwise operators require integer operands",
                               "bitwise operator applied to non-integer type");
                }
                e->type = type_make_prim(S->arena, TY_INT);
                return e->type;
            }

            /* Arithmetic */
            if (lt->kind == TY_FLOAT && rt->kind == TY_FLOAT) {
                if (op == BOP_MOD || op == BOP_ADD_WRAP || op == BOP_SUB_WRAP || op == BOP_MUL_WRAP) {
                    diag_error(S->diags, "E0301", "type", e->span,
                               "operator only applies to integers",
                               "invalid operator for float");
                }
                e->type = type_make_prim(S->arena, TY_FLOAT);
                return e->type;
            }
            if (type_is_int_like(lt) && type_is_int_like(rt)) {
                e->type = type_make_prim(S->arena, TY_INT);
                /* Static division-by-zero rejection */
                if ((op == BOP_DIV || op == BOP_MOD) && R->has_interval && R->iv_min == 0 && R->iv_max == 0) {
                    diag_error(S->diags, "E0604", "contract", R->span,
                               "ensure divisor is non-zero",
                               "division by zero detected at compile time");
                }
                /* Simple interval propagation for constants & bounded vars */
                if (L->has_interval && R->has_interval) {
                    __int128 lo = 0, hi = 0;
                    bool ok = false;
                    if (op == BOP_ADD) {
                        lo = (__int128)L->iv_min + R->iv_min;
                        hi = (__int128)L->iv_max + R->iv_max;
                        ok = (lo >= INT64_MIN && hi <= INT64_MAX);
                    } else if (op == BOP_SUB) {
                        lo = (__int128)L->iv_min - R->iv_max;
                        hi = (__int128)L->iv_max - R->iv_min;
                        ok = (lo >= INT64_MIN && hi <= INT64_MAX);
                    } else if (op == BOP_MUL) {
                        __int128 p1 = (__int128)L->iv_min * R->iv_min;
                        __int128 p2 = (__int128)L->iv_min * R->iv_max;
                        __int128 p3 = (__int128)L->iv_max * R->iv_min;
                        __int128 p4 = (__int128)L->iv_max * R->iv_max;
                        lo = p1; if (p2 < lo) lo = p2; if (p3 < lo) lo = p3; if (p4 < lo) lo = p4;
                        hi = p1; if (p2 > hi) hi = p2; if (p3 > hi) hi = p3; if (p4 > hi) hi = p4;
                        ok = (lo >= INT64_MIN && hi <= INT64_MAX);
                    }
                    if (ok) {
                        e->has_interval = true;
                        e->iv_min = (int64_t)lo;
                        e->iv_max = (int64_t)hi;
                        e->as.binary.overflow_proven_safe = true;
                        (*S->cur_proven)++;
                    }
                }
                return e->type;
            }

            if (lt->kind != TY_ERROR && rt->kind != TY_ERROR) {
                char b1[64], b2[64];
                type_format(lt, b1, sizeof(b1));
                type_format(rt, b2, sizeof(b2));
                diag_error(S->diags, "E0301", "type", e->span,
                           "no implicit numeric conversions; use `as float` or `as int` explicitly",
                           "type mismatch in binary operation: '%s' and '%s'", b1, b2);
            }
            e->type = type_make_prim(S->arena, TY_ERROR);
            return e->type;
        }

        case EXPR_CAST: {
            Type *st = check_expr(S, e->as.cast.expr);
            resolve_type(S, e->as.cast.target_type, e->span);
            Type *tt = e->as.cast.target_type;
            if ((type_is_int_like(st) && (tt->kind == TY_FLOAT || type_is_int_like(tt))) ||
                (st->kind == TY_FLOAT && (type_is_int_like(tt) || tt->kind == TY_FLOAT)) ||
                st->kind == TY_ERROR || tt->kind == TY_ERROR) {
                if (tt->kind == TY_RANGE_INT) {
                    check_range_fit(S, tt, e->as.cast.expr, e->span);
                }
                e->type = tt;
                return tt;
            }
            char b1[64], b2[64];
            type_format(st, b1, sizeof(b1));
            type_format(tt, b2, sizeof(b2));
            diag_error(S->diags, "E0306", "type", e->span,
                       "casts are supported between int, ranged ints, and float",
                       "cannot cast '%s' to '%s'", b1, b2);
            e->type = type_make_prim(S->arena, TY_ERROR);
            return e->type;
        }

        case EXPR_FIELD: {
            Type *ot = check_expr(S, e->as.field.obj);
            if (ot->kind == TY_RECORD && ot->record_idx >= 0) {
                RecordDecl *rd = &S->prog->records[ot->record_idx];
                int32_t fi = find_record_field(rd, e->as.field.field);
                if (fi < 0) {
                    diag_error(S->diags, "E0304", "type", e->span,
                               "check field names on the record",
                               "record '%s' has no field '%s'", rd->name, e->as.field.field);
                    e->type = type_make_prim(S->arena, TY_ERROR);
                    return e->type;
                }
                e->as.field.field_idx = fi;
                e->type = rd->fields[fi].type;
                if (e->type->kind == TY_RANGE_INT) {
                    e->has_interval = true;
                    e->iv_min = e->type->range_lo;
                    e->iv_max = e->type->range_hi;
                }
                return e->type;
            }
            if (ot->kind != TY_ERROR) {
                diag_error(S->diags, "E0307", "type", e->span,
                           "field access requires a record value",
                           "cannot access field '%s' on non-record type", e->as.field.field);
            }
            e->type = type_make_prim(S->arena, TY_ERROR);
            return e->type;
        }

        case EXPR_INDEX: {
            Type *ot = check_expr(S, e->as.index.obj);
            Type *it = check_expr(S, e->as.index.index);
            if (ot->kind == TY_MAP) {
                if (!types_assignable(ot->key, it)) {
                    diag_error(S->diags, "E0301", "type", e->as.index.index->span,
                               "map lookup key must match the map's key type",
                               "map key type mismatch");
                }
                /* Map lookup safely returns V? (use `m[k] or default`!) */
                e->type = type_make_opt(S->arena, ot->elem);
                return e->type;
            }
            if (ot->kind != TY_SEQ && ot->kind != TY_ERROR) {
                diag_error(S->diags, "E0308", "type", e->span,
                           "indexing requires a sequence [T]",
                           "cannot index into non-sequence type");
                e->type = type_make_prim(S->arena, TY_ERROR);
                return e->type;
            }
            if (!type_is_int_like(it) && it->kind != TY_ERROR) {
                diag_error(S->diags, "E0301", "type", e->as.index.index->span,
                           "sequence index must be an integer",
                           "index expression must be an integer");
            }
            /* Static bounds analysis! */
            int32_t seq_len = -1;
            const char *seq_var_name = NULL;
            if (e->as.index.obj->kind == EXPR_IDENT) {
                seq_var_name = e->as.index.obj->as.ident.name;
                LocalVar *lv = find_local(S, seq_var_name);
                if (lv) seq_len = lv->known_seq_len;
            } else if (ot->kind == TY_SEQ) {
                seq_len = ot->static_len;
            }

            bool proven = false;
            Expr *idx = e->as.index.index;
            if (idx->has_interval && idx->iv_max < 0) {
                diag_error(S->diags, "E0603", "contract", idx->span,
                           "sequence index must be >= 0",
                           "negative sequence index %lld detected at compile time",
                           (long long)idx->iv_max);
                proven = true;
            } else if (seq_len >= 0 && idx->has_interval) {
                if (idx->iv_min >= seq_len) {
                    diag_error(S->diags, "E0603", "contract", idx->span,
                               "use an index in 0..len(seq)-1",
                               "index %lld out of bounds for sequence of length %d",
                               (long long)idx->iv_min, seq_len);
                    proven = true;
                } else if (idx->iv_min >= 0 && idx->iv_max < seq_len) {
                    proven = true;
                    (*S->cur_proven)++;
                }
            } else if (seq_var_name && idx->kind == EXPR_IDENT) {
                LocalVar *iv = find_local(S, idx->as.ident.name);
                if (iv && iv->len_bound_of && strcmp(iv->len_bound_of, seq_var_name) == 0 &&
                    iv->has_interval && iv->iv_min >= 0) {
                    proven = true;
                    (*S->cur_proven)++;
                }
            }
            e->as.index.bounds_proven_safe = proven;
            if (!proven) (*S->cur_runtime)++;

            e->type = (ot->kind == TY_SEQ) ? ot->elem : type_make_prim(S->arena, TY_ERROR);
            return e->type;
        }

        case EXPR_CALL: {
            const char *name = e->as.call.callee;

            /* Promote zero-arg Record() call to record literal! */
            int32_t ridx = find_record(S->prog, name);
            if (ridx >= 0 && e->as.call.count == 0) {
                e->kind = EXPR_RECORD_LIT;
                e->as.rec_lit.rec_name = name;
                e->as.rec_lit.rec_idx = ridx;
                e->as.rec_lit.args = NULL;
                e->as.rec_lit.count = 0;
                return check_expr(S, e);
            }

            /* Built-ins */
            if (strcmp(name, "print") == 0) {
                *S->cur_effects |= EFF_STDOUT;
                for (size_t i = 0; i < e->as.call.count; i++) {
                    check_expr(S, e->as.call.args[i]);
                }
                e->as.call.fn_idx = -10;
                e->type = type_make_prim(S->arena, TY_VOID);
                return e->type;
            }
            if (strcmp(name, "len") == 0) {
                if (e->as.call.count != 1) {
                    diag_error(S->diags, "E0309", "type", e->span,
                               "call len(seq)", "len() expects exactly 1 argument");
                } else {
                    Type *at = check_expr(S, e->as.call.args[0]);
                    if (at->kind != TY_SEQ && at->kind != TY_STR && at->kind != TY_BYTES &&
                        at->kind != TY_MAP && at->kind != TY_ERROR) {
                        diag_error(S->diags, "E0301", "type", e->as.call.args[0]->span,
                                   "pass a sequence [T], map {K: V}, str, or bytes to len()",
                                   "len() requires a sequence, map, string, or bytes");
                    }
                    if (at->kind == TY_SEQ && at->static_len >= 0) {
                        e->has_interval = true;
                        e->iv_min = at->static_len;
                        e->iv_max = at->static_len;
                    } else {
                        e->has_interval = true;
                        e->iv_min = 0;
                        e->iv_max = INT64_MAX;
                    }
                }
                e->as.call.fn_idx = -11;
                e->type = type_make_prim(S->arena, TY_INT);
                return e->type;
            }
            if (strcmp(name, "clock_ns") == 0) {
                *S->cur_effects |= EFF_CLOCK;
                e->as.call.fn_idx = -12;
                e->type = type_make_prim(S->arena, TY_INT);
                return e->type;
            }
            if (strcmp(name, "exit") == 0) {
                if (e->as.call.count == 1) check_expr(S, e->as.call.args[0]);
                e->as.call.fn_idx = -13;
                e->type = type_make_prim(S->arena, TY_VOID);
                return e->type;
            }
            if (strcmp(name, "abs") == 0 || strcmp(name, "min") == 0 || strcmp(name, "max") == 0) {
                for (size_t i = 0; i < e->as.call.count; i++) check_expr(S, e->as.call.args[i]);
                e->as.call.fn_idx = (strcmp(name, "abs") == 0) ? -14 :
                                    (strcmp(name, "min") == 0) ? -15 : -16;
                e->type = type_make_prim(S->arena, TY_INT);
                return e->type;
            }
            if (strcmp(name, "arg_count") == 0) {
                *S->cur_effects |= EFF_ENV;
                e->as.call.fn_idx = -20;
                e->type = type_make_prim(S->arena, TY_INT);
                return e->type;
            }
            if (strcmp(name, "arg_at") == 0) {
                *S->cur_effects |= EFF_ENV | EFF_ALLOC;
                for (size_t i = 0; i < e->as.call.count; i++) check_expr(S, e->as.call.args[i]);
                e->as.call.fn_idx = -21;
                e->type = type_make_prim(S->arena, TY_STR);
                return e->type;
            }
            if (strcmp(name, "str_byte") == 0) {
                for (size_t i = 0; i < e->as.call.count; i++) check_expr(S, e->as.call.args[i]);
                e->as.call.fn_idx = -22;
                e->type = type_make_prim(S->arena, TY_INT);
                return e->type;
            }
            if (strcmp(name, "bytes_new") == 0) {
                *S->cur_effects |= EFF_ALLOC;
                for (size_t i = 0; i < e->as.call.count; i++) check_expr(S, e->as.call.args[i]);
                e->as.call.fn_idx = -23;
                e->type = type_make_prim(S->arena, TY_BYTES);
                return e->type;
            }
            if (strcmp(name, "bytes_get") == 0) {
                for (size_t i = 0; i < e->as.call.count; i++) check_expr(S, e->as.call.args[i]);
                e->as.call.fn_idx = -24;
                e->type = type_make_prim(S->arena, TY_INT);
                return e->type;
            }
            if (strcmp(name, "bytes_set") == 0) {
                for (size_t i = 0; i < e->as.call.count; i++) check_expr(S, e->as.call.args[i]);
                e->as.call.fn_idx = -25;
                e->type = type_make_prim(S->arena, TY_VOID);
                return e->type;
            }
            if (strcmp(name, "bytes_push") == 0) {
                for (size_t i = 0; i < e->as.call.count; i++) check_expr(S, e->as.call.args[i]);
                e->as.call.fn_idx = -26;
                e->type = type_make_prim(S->arena, TY_VOID);
                return e->type;
            }
            if (strcmp(name, "ints_new") == 0) {
                *S->cur_effects |= EFF_ALLOC;
                for (size_t i = 0; i < e->as.call.count; i++) check_expr(S, e->as.call.args[i]);
                e->as.call.fn_idx = -27;
                e->type = type_make_seq(S->arena, type_make_prim(S->arena, TY_INT));
                return e->type;
            }
            if (strcmp(name, "ints_set") == 0) {
                for (size_t i = 0; i < e->as.call.count; i++) check_expr(S, e->as.call.args[i]);
                /* Statically prove bounds on ints_set(xs, i, v) when i is bounded by len(xs) or xs's length var! */
                if (e->as.call.count == 3 &&
                    e->as.call.args[0]->kind == EXPR_IDENT &&
                    e->as.call.args[1]->kind == EXPR_IDENT) {
                    LocalVar *sv = find_local(S, e->as.call.args[0]->as.ident.name);
                    LocalVar *iv = find_local(S, e->as.call.args[1]->as.ident.name);
                    if (sv && iv && iv->has_interval && iv->iv_min >= 0 && iv->len_bound_of &&
                        (strcmp(iv->len_bound_of, sv->name) == 0 ||
                         (sv->len_var_name && strcmp(iv->len_bound_of, sv->len_var_name) == 0))) {
                        e->as.call.args[1]->parenthesized = true; /* marks bounds proven! */
                        (*S->cur_proven)++;
                    }
                }
                e->as.call.fn_idx = -28;
                e->type = type_make_prim(S->arena, TY_VOID);
                return e->type;
            }
            if (strcmp(name, "fs_read") == 0) {
                *S->cur_effects |= EFF_FS_READ | EFF_ALLOC;
                for (size_t i = 0; i < e->as.call.count; i++) check_expr(S, e->as.call.args[i]);
                e->as.call.fn_idx = -29;
                e->type = type_make_prim(S->arena, TY_BYTES);
                return e->type;
            }
            if (strcmp(name, "fs_write_exec") == 0) {
                *S->cur_effects |= EFF_FS_WRITE;
                for (size_t i = 0; i < e->as.call.count; i++) check_expr(S, e->as.call.args[i]);
                e->as.call.fn_idx = -30;
                e->type = type_make_prim(S->arena, TY_INT);
                return e->type;
            }
            if (strcmp(name, "sys_cores") == 0) {
                e->as.call.fn_idx = -31;
                e->type = type_make_prim(S->arena, TY_INT);
                return e->type;
            }
            if (strcmp(name, "sys_ram_mb") == 0) {
                e->as.call.fn_idx = -32;
                e->type = type_make_prim(S->arena, TY_INT);
                return e->type;
            }
            if (strcmp(name, "sum") == 0) {
                if (e->as.call.count != 1) {
                    diag_error(S->diags, "E0309", "type", e->span,
                               "call sum(seq)", "sum() expects 1 sequence argument");
                } else {
                    Type *at = check_expr(S, e->as.call.args[0]);
                    if (at->kind != TY_SEQ && at->kind != TY_ERROR) {
                        diag_error(S->diags, "E0301", "type", e->as.call.args[0]->span,
                                   "pass an [int] sequence to sum()", "sum() requires [int]");
                    }
                }
                e->as.call.fn_idx = -33;
                e->type = type_make_prim(S->arena, TY_INT);
                return e->type;
            }
            if (strcmp(name, "par_map") == 0) {
                *S->cur_effects |= EFF_ALLOC;
                if (e->as.call.count != 2 || e->as.call.args[1]->kind != EXPR_IDENT) {
                    diag_error(S->diags, "E0309", "type", e->span,
                               "call par_map(seq, pure_fn)", "par_map() expects (seq, fn_name)");
                } else {
                    Type *at = check_expr(S, e->as.call.args[0]);
                    if (at->kind != TY_SEQ && at->kind != TY_ERROR) {
                        diag_error(S->diags, "E0301", "type", e->as.call.args[0]->span,
                                   "pass [int] as first arg to par_map", "par_map() requires [int]");
                    }
                    int32_t mfi = find_free_fn(S->prog, e->as.call.args[1]->as.ident.name);
                    if (mfi < 0) {
                        diag_error(S->diags, "E0310", "type", e->as.call.args[1]->span,
                                   "pass a declared pure fn(int) int",
                                   "unknown function '%s' in par_map", e->as.call.args[1]->as.ident.name);
                    } else {
                        e->as.call.args[1]->as.ident.local_slot = mfi;
                    }
                }
                e->as.call.fn_idx = -34;
                e->type = type_make_seq(S->arena, type_make_prim(S->arena, TY_INT));
                return e->type;
            }
            if (strcmp(name, "has") == 0) {
                for (size_t i = 0; i < e->as.call.count; i++) check_expr(S, e->as.call.args[i]);
                e->as.call.fn_idx = -35;
                e->type = type_make_prim(S->arena, TY_BOOL);
                return e->type;
            }
            if (strcmp(name, "is_none") == 0 || strcmp(name, "is_some") == 0) {
                for (size_t i = 0; i < e->as.call.count; i++) check_expr(S, e->as.call.args[i]);
                e->as.call.fn_idx = (strcmp(name, "is_none") == 0) ? -36 : -37;
                e->type = type_make_prim(S->arena, TY_BOOL);
                return e->type;
            }
            if (strcmp(name, "seq_new") == 0) {
                *S->cur_effects |= EFF_ALLOC;
                for (size_t i = 0; i < e->as.call.count; i++) check_expr(S, e->as.call.args[i]);
                e->as.call.fn_idx = -38;
                e->type = type_make_seq(S->arena, type_make_prim(S->arena, TY_INT));
                return e->type;
            }
            if (strcmp(name, "push") == 0) {
                for (size_t i = 0; i < e->as.call.count; i++) check_expr(S, e->as.call.args[i]);
                e->as.call.fn_idx = -39;
                e->type = type_make_prim(S->arena, TY_VOID);
                return e->type;
            }

            int32_t fi = find_free_fn(S->prog, name);
            if (fi < 0) {
                diag_error(S->diags, "E0310", "type", e->span,
                           "check function name and declaration",
                           "undefined function '%s'", name);
                e->type = type_make_prim(S->arena, TY_ERROR);
                return e->type;
            }
            FnDecl *callee = &S->prog->fns[fi];
            e->as.call.fn_idx = fi;
            if (e->as.call.count != callee->param_count) {
                diag_error(S->diags, "E0309", "type", e->span,
                           "pass the exact number of declared parameters",
                           "function '%s' expects %zu argument(s), got %zu",
                           name, callee->param_count, e->as.call.count);
            } else {
                for (size_t i = 0; i < callee->param_count; i++) {
                    Type *at = check_expr(S, e->as.call.args[i]);
                    if (!types_assignable(callee->params[i].type, at)) {
                        char b1[64], b2[64];
                        type_format(callee->params[i].type, b1, sizeof(b1));
                        type_format(at, b2, sizeof(b2));
                        diag_error(S->diags, "E0301", "type", e->as.call.args[i]->span,
                                   "match the parameter type or cast explicitly with `as`",
                                   "argument %zu of '%s' expects '%s', found '%s'",
                                   i + 1, name, b1, b2);
                    } else {
                        check_range_fit(S, callee->params[i].type, e->as.call.args[i],
                                        e->as.call.args[i]->span);
                    }
                }
            }
            e->type = callee->ret_type;
            return e->type;
        }

        case EXPR_METHOD_CALL: {
            Type *rt = check_expr(S, e->as.mcall.recv);
            if (rt->kind != TY_RECORD || rt->record_idx < 0) {
                if (rt->kind != TY_ERROR) {
                    diag_error(S->diags, "E0311", "type", e->span,
                               "methods can only be called on record values",
                               "cannot call method '%s' on non-record value", e->as.mcall.method);
                }
                e->type = type_make_prim(S->arena, TY_ERROR);
                return e->type;
            }
            int32_t fi = find_record_method(S->prog, rt->record_idx, e->as.mcall.method);
            if (fi < 0) {
                diag_error(S->diags, "E0312", "type", e->span,
                           "check method names declared inside the record",
                           "record '%s' has no method '%s'",
                           S->prog->records[rt->record_idx].name, e->as.mcall.method);
                e->type = type_make_prim(S->arena, TY_ERROR);
                return e->type;
            }
            FnDecl *m = &S->prog->fns[fi];
            e->as.mcall.fn_idx = fi;
            if (e->as.mcall.count != m->param_count) {
                diag_error(S->diags, "E0309", "type", e->span,
                           "check method parameter count",
                           "method '%s' expects %zu argument(s), got %zu",
                           m->full_name, m->param_count, e->as.mcall.count);
            } else {
                for (size_t i = 0; i < m->param_count; i++) {
                    Type *at = check_expr(S, e->as.mcall.args[i]);
                    if (!types_assignable(m->params[i].type, at)) {
                        diag_error(S->diags, "E0301", "type", e->as.mcall.args[i]->span,
                                   "match the method parameter type",
                                   "type mismatch in argument %zu of '%s'", i + 1, m->full_name);
                    }
                }
            }
            e->type = m->ret_type;
            return e->type;
        }
    }
    e->type = type_make_prim(S->arena, TY_ERROR);
    return e->type;
}

static void check_stmt(SemaCtx *S, Stmt *st) {
    switch (st->kind) {
        case STMT_ASSIGN: {
            if (st->as.assign.type_ann) {
                resolve_type(S, st->as.assign.type_ann, st->span);
            }
            Type *vt = check_expr(S, st->as.assign.value);
            /* Check if assigning to a self field inside a record method */
            if (!st->as.assign.type_ann && S->cur_record >= 0 && !find_local(S, st->as.assign.name)) {
                int32_t fi = find_record_field(&S->prog->records[S->cur_record], st->as.assign.name);
                if (fi >= 0) {
                    RecordField *rf = &S->prog->records[S->cur_record].fields[fi];
                    if (S->cur_fn) S->cur_fn->is_mutating = true;
                    if (!types_assignable(rf->type, vt)) {
                        diag_error(S->diags, "E0301", "type", st->span,
                                   "match the field's declared type",
                                   "cannot assign incompatible type to field '%s'", rf->name);
                    } else {
                        st->as.assign.range_proven_safe =
                            check_range_fit(S, rf->type, st->as.assign.value, st->span);
                    }
                    /* Convert to aug-style self field marker via local_slot = -(100 + fi) */
                    st->as.assign.local_slot = -(100 + fi);
                    return;
                }
            }

            LocalVar *lv = find_local(S, st->as.assign.name);
            if (!lv || st->as.assign.type_ann) {
                Type *final_ty = st->as.assign.type_ann ? st->as.assign.type_ann : vt;
                if (st->as.assign.type_ann && !types_assignable(final_ty, vt)) {
                    char b1[64], b2[64];
                    type_format(final_ty, b1, sizeof(b1));
                    type_format(vt, b2, sizeof(b2));
                    diag_error(S->diags, "E0301", "type", st->span,
                               "change the annotation or convert explicitly with `as`",
                               "cannot initialize '%s' of type '%s' with '%s'",
                               st->as.assign.name, b1, b2);
                } else if (final_ty->kind == TY_RANGE_INT) {
                    st->as.assign.range_proven_safe =
                        check_range_fit(S, final_ty, st->as.assign.value, st->span);
                }
                lv = add_local(S, st->as.assign.name, final_ty, false);
                if (st->as.assign.value->has_interval) {
                    lv->has_interval = true;
                    lv->iv_min = st->as.assign.value->iv_min;
                    lv->iv_max = st->as.assign.value->iv_max;
                }
                if (vt->kind == TY_SEQ && vt->static_len >= 0) {
                    lv->known_seq_len = vt->static_len;
                }
                if (st->as.assign.value->kind == EXPR_CALL &&
                    st->as.assign.value->as.call.fn_idx == -27 &&
                    st->as.assign.value->as.call.count == 1 &&
                    st->as.assign.value->as.call.args[0]->kind == EXPR_IDENT) {
                    lv->len_var_name = st->as.assign.value->as.call.args[0]->as.ident.name;
                }
                st->as.assign.is_new_var = true;
                st->as.assign.local_slot = lv->slot;
            } else {
                if (lv->is_param) {
                    diag_error(S->diags, "E0501", "safety", st->span,
                               "parameters are read-only by default; bind a new local variable or return a new value",
                               "cannot reassign read-only parameter '%s'", lv->name);
                }
                lv->is_mutated = true;
                if (!types_assignable(lv->type, vt)) {
                    char b1[64], b2[64];
                    type_format(lv->type, b1, sizeof(b1));
                    type_format(vt, b2, sizeof(b2));
                    diag_error(S->diags, "E0301", "type", st->span,
                               "keep variable types consistent across reassignments",
                               "cannot assign '%s' to variable '%s' of type '%s'",
                               b2, lv->name, b1);
                } else if (lv->type->kind == TY_RANGE_INT) {
                    st->as.assign.range_proven_safe =
                        check_range_fit(S, lv->type, st->as.assign.value, st->span);
                }
                /* Widen interval on mutation */
                lv->has_interval = (lv->type->kind == TY_RANGE_INT);
                st->as.assign.local_slot = lv->slot;
            }
            break;
        }

        case STMT_AUG_ASSIGN: {
            Type *vt = check_expr(S, st->as.aug.value);
            LocalVar *lv = find_local(S, st->as.aug.name);
            if (lv) {
                if (lv->is_param) {
                    diag_error(S->diags, "E0501", "safety", st->span,
                               "parameters are read-only under value semantics; copy to a local variable first",
                               "cannot mutate read-only parameter '%s'", lv->name);
                }
                lv->is_mutated = true;
                lv->has_interval = (lv->type->kind == TY_RANGE_INT);
                st->as.aug.local_slot = lv->slot;
                if (!types_assignable(lv->type, vt)) {
                    diag_error(S->diags, "E0301", "type", st->span,
                               "operands of +=/-=/*= must have matching numeric types",
                               "type mismatch in augmented assignment to '%s'", lv->name);
                } else if (lv->type->kind == TY_RANGE_INT) {
                    (*S->cur_runtime)++;
                }
                return;
            }
            if (S->cur_record >= 0) {
                int32_t fi = find_record_field(&S->prog->records[S->cur_record], st->as.aug.name);
                if (fi >= 0) {
                    RecordField *rf = &S->prog->records[S->cur_record].fields[fi];
                    if (S->cur_fn) S->cur_fn->is_mutating = true;
                    st->as.aug.is_self_field = true;
                    st->as.aug.field_idx = fi;
                    if (!types_assignable(rf->type, vt)) {
                        diag_error(S->diags, "E0301", "type", st->span,
                                   "match field numeric type",
                                   "type mismatch mutating field '%s'", rf->name);
                    } else if (rf->type->kind == TY_RANGE_INT) {
                        (*S->cur_runtime)++;
                    }
                    return;
                }
            }
            diag_error(S->diags, "E0303", "type", st->span,
                       "initialize the variable before using += / -= / *=",
                       "undefined variable '%s'", st->as.aug.name);
            break;
        }

        case STMT_FIELD_ASSIGN: {
            Type *ot = check_expr(S, st->as.field_assign.obj);
            Type *vt = check_expr(S, st->as.field_assign.value);
            if (st->as.field_assign.obj->kind == EXPR_IDENT) {
                LocalVar *lv = find_local(S, st->as.field_assign.obj->as.ident.name);
                if (lv && lv->is_param) {
                    diag_error(S->diags, "E0501", "safety", st->span,
                               "parameters are read-only; define a record method or return an updated copy",
                               "cannot mutate field of read-only parameter '%s'", lv->name);
                }
            }
            if (ot->kind == TY_RECORD && ot->record_idx >= 0) {
                RecordDecl *rd = &S->prog->records[ot->record_idx];
                int32_t fi = find_record_field(rd, st->as.field_assign.field);
                if (fi < 0) {
                    diag_error(S->diags, "E0304", "type", st->span,
                               "check field name",
                               "record '%s' has no field '%s'", rd->name, st->as.field_assign.field);
                } else {
                    st->as.field_assign.field_idx = fi;
                    if (!types_assignable(rd->fields[fi].type, vt)) {
                        diag_error(S->diags, "E0301", "type", st->span,
                                   "match field type",
                                   "incompatible value for field '%s'", rd->fields[fi].name);
                    } else {
                        st->as.field_assign.range_proven_safe =
                            check_range_fit(S, rd->fields[fi].type, st->as.field_assign.value, st->span);
                    }
                }
            }
            break;
        }

        case STMT_INDEX_ASSIGN: {
            Type *ot = check_expr(S, st->as.index_assign.obj);
            Type *it = check_expr(S, st->as.index_assign.index);
            Type *vt = check_expr(S, st->as.index_assign.value);
            if (ot->kind == TY_MAP) {
                if (!types_assignable(ot->key, it)) {
                    diag_error(S->diags, "E0301", "type", st->span, "match map key type", "map key type mismatch");
                }
                if (!types_assignable(ot->elem, vt)) {
                    diag_error(S->diags, "E0301", "type", st->span, "match map value type", "map value type mismatch");
                }
                break;
            }
            if (st->as.index_assign.obj->kind == EXPR_IDENT) {
                LocalVar *lv = find_local(S, st->as.index_assign.obj->as.ident.name);
                if (lv && lv->is_param) {
                    diag_error(S->diags, "E0501", "safety", st->span,
                               "sequence parameters are read-only views",
                               "cannot mutate read-only sequence parameter '%s'", lv->name);
                }
            }
            if (ot->kind != TY_SEQ && ot->kind != TY_ERROR) {
                diag_error(S->diags, "E0308", "type", st->span,
                           "index assignment requires a sequence", "target is not a sequence");
            }
            if (!type_is_int_like(it) && it->kind != TY_ERROR) {
                diag_error(S->diags, "E0301", "type", st->span, "use integer index", "non-integer index");
            }
            if (ot->kind == TY_SEQ && !types_assignable(ot->elem, vt)) {
                diag_error(S->diags, "E0301", "type", st->span, "match element type", "element type mismatch");
            }
            (*S->cur_runtime)++;
            break;
        }

        case STMT_IF: {
            Type *ct = check_expr(S, st->as.if_stmt.cond);
            if (ct->kind != TY_BOOL && ct->kind != TY_ERROR) {
                diag_error(S->diags, "E0301", "type", st->as.if_stmt.cond->span,
                           "if condition must be a bool expression", "expected bool condition");
            }
            check_block(S, st->as.if_stmt.then_blk);
            for (size_t i = 0; i < st->as.if_stmt.elif_count; i++) {
                Type *ect = check_expr(S, st->as.if_stmt.elifs[i].cond);
                if (ect->kind != TY_BOOL && ect->kind != TY_ERROR) {
                    diag_error(S->diags, "E0301", "type", st->as.if_stmt.elifs[i].cond->span,
                               "elif condition must be bool", "expected bool condition");
                }
                check_block(S, st->as.if_stmt.elifs[i].body);
            }
            if (st->as.if_stmt.else_blk) check_block(S, st->as.if_stmt.else_blk);
            break;
        }

        case STMT_FOR_IN: {
            Type *it = check_expr(S, st->as.for_in.iter);
            if (it->kind != TY_SEQ && it->kind != TY_ERROR) {
                diag_error(S->diags, "E0301", "type", st->as.for_in.iter->span,
                           "for..in requires a sequence [T]",
                           "cannot iterate over non-sequence value");
            }
            Type *elem = (it->kind == TY_SEQ) ? it->elem : type_make_prim(S->arena, TY_INT);
            S->scope_depth++;
            LocalVar *lv = add_local(S, st->as.for_in.var_name, elem, false);
            st->as.for_in.var_slot = lv->slot;
            S->loop_depth++;
            check_block(S, st->as.for_in.body);
            S->loop_depth--;
            pop_scope(S);
            break;
        }

        case STMT_FOR_RANGE: {
            Type *st_ty = check_expr(S, st->as.for_range.start);
            Type *en_ty = check_expr(S, st->as.for_range.end);
            if (!type_is_int_like(st_ty) || !type_is_int_like(en_ty)) {
                diag_error(S->diags, "E0301", "type", st->span,
                           "range bounds must be integers", "for..range requires integer bounds");
            }
            S->scope_depth++;
            LocalVar *lv = add_local(S, st->as.for_range.var_name, type_make_prim(S->arena, TY_INT), false);
            st->as.for_range.var_slot = lv->slot;
            /* Static interval proof for `for i in 0..len(xs)` and `for i in 0..N`! */
            if (st->as.for_range.start->has_interval) {
                lv->has_interval = true;
                lv->iv_min = st->as.for_range.start->iv_min;
                lv->iv_max = st->as.for_range.end->has_interval ? (st->as.for_range.end->iv_max - 1) : INT64_MAX;
            }
            if (st->as.for_range.start->has_interval && st->as.for_range.start->iv_min >= 0 &&
                st->as.for_range.end->kind == EXPR_CALL &&
                strcmp(st->as.for_range.end->as.call.callee, "len") == 0 &&
                st->as.for_range.end->as.call.count == 1 &&
                st->as.for_range.end->as.call.args[0]->kind == EXPR_IDENT) {
                lv->len_bound_of = st->as.for_range.end->as.call.args[0]->as.ident.name;
            } else if (st->as.for_range.start->has_interval && st->as.for_range.start->iv_min >= 0 &&
                       st->as.for_range.end->kind == EXPR_IDENT) {
                lv->len_bound_of = st->as.for_range.end->as.ident.name;
            }
            S->loop_depth++;
            check_block(S, st->as.for_range.body);
            S->loop_depth--;
            pop_scope(S);
            break;
        }

        case STMT_FOR_COND: {
            if (st->as.for_cond.cond) {
                Type *ct = check_expr(S, st->as.for_cond.cond);
                if (ct->kind != TY_BOOL && ct->kind != TY_ERROR) {
                    diag_error(S->diags, "E0301", "type", st->as.for_cond.cond->span,
                               "for condition must be bool", "expected bool condition");
                }
            }
            S->loop_depth++;
            check_block(S, st->as.for_cond.body);
            S->loop_depth--;
            break;
        }

        case STMT_BREAK:
        case STMT_CONTINUE:
            if (S->loop_depth <= 0) {
                diag_error(S->diags, "E0120", "syntax", st->span,
                           "use break/continue only inside a `for` loop",
                           "break/continue outside of loop");
            }
            break;

        case STMT_RETURN: {
            if (S->in_run) {
                diag_error(S->diags, "E0121", "syntax", st->span,
                           "use `exit(code)` to exit with a status code from `run`",
                           "return is not valid inside `run` block");
                return;
            }
            if (st->as.ret.value) {
                Type *rt = check_expr(S, st->as.ret.value);
                if (S->cur_ret_type->kind == TY_VOID) {
                    diag_error(S->diags, "E0313", "type", st->span,
                               "add a return type to the function signature or omit the return value",
                               "void function cannot return a value");
                } else if (!types_assignable(S->cur_ret_type, rt)) {
                    char b1[64], b2[64];
                    type_format(S->cur_ret_type, b1, sizeof(b1));
                    type_format(rt, b2, sizeof(b2));
                    diag_error(S->diags, "E0301", "type", st->span,
                               "return a value matching the declared return type",
                               "return type mismatch: expected '%s', found '%s'", b1, b2);
                } else {
                    check_range_fit(S, S->cur_ret_type, st->as.ret.value, st->span);
                }
            } else {
                if (S->cur_ret_type && S->cur_ret_type->kind != TY_VOID) {
                    diag_error(S->diags, "E0313", "type", st->span,
                               "return a value matching the function's return type",
                               "missing return value in non-void function");
                }
            }
            break;
        }

        case STMT_GIVEN: {
            Type *ct = check_expr(S, st->as.contract.cond);
            if (ct->kind != TY_BOOL && ct->kind != TY_ERROR) {
                diag_error(S->diags, "E0301", "type", st->span,
                           "given precondition must evaluate to bool",
                           "given clause requires bool expression");
            }
            /* Tighten local interval if `given x > 0` or `given x >= 0` */
            Expr *c = st->as.contract.cond;
            if (c->kind == EXPR_BINARY && c->as.binary.lhs->kind == EXPR_IDENT &&
                c->as.binary.rhs->has_interval) {
                LocalVar *lv = find_local(S, c->as.binary.lhs->as.ident.name);
                if (lv) {
                    if (c->as.binary.op == BOP_GE) {
                        lv->has_interval = true;
                        lv->iv_min = c->as.binary.rhs->iv_min;
                        lv->iv_max = INT64_MAX;
                    } else if (c->as.binary.op == BOP_GT) {
                        lv->has_interval = true;
                        lv->iv_min = c->as.binary.rhs->iv_min + 1;
                        lv->iv_max = INT64_MAX;
                    }
                }
            }
            (*S->cur_runtime)++;
            break;
        }

        case STMT_ENSURE: {
            S->in_ensure = true;
            Type *ct = check_expr(S, st->as.contract.cond);
            S->in_ensure = false;
            if (ct->kind != TY_BOOL && ct->kind != TY_ERROR) {
                diag_error(S->diags, "E0301", "type", st->span,
                           "ensure postcondition must evaluate to bool (use `it` for return value)",
                           "ensure clause requires bool expression");
            }
            (*S->cur_runtime)++;
            break;
        }

        case STMT_ARENA: {
            *S->cur_effects |= EFF_ALLOC;
            if (S->prog->alloc_budget > 0 && st->as.arena_stmt.budget_bytes > S->prog->alloc_budget) {
                diag_error(S->diags, "E0404", "effect", st->span,
                           "reduce arena size or raise `allow alloc <budget>` at top of file",
                           "arena budget %llu bytes exceeds declared `allow alloc` cap of %llu bytes",
                           (unsigned long long)st->as.arena_stmt.budget_bytes,
                           (unsigned long long)S->prog->alloc_budget);
            }
            check_block(S, st->as.arena_stmt.body);
            break;
        }

        case STMT_PARALLEL: {
            /* Verify each branch assigns to a distinct variable in enclosing scope (data-race free!) */
            Block *pb = st->as.parallel_stmt.body;
            const char *targets[64];
            size_t tc = 0;
            for (size_t i = 0; i < pb->count; i++) {
                Stmt *sub = pb->stmts[i];
                if (sub->kind != STMT_ASSIGN) {
                    diag_error(S->diags, "E0503", "safety", sub->span,
                               "each branch in `parallel { ... }` must bind a distinct result: `a = pure_fn(...)`",
                               "parallel block only allows independent value bindings");
                    continue;
                }
                for (size_t j = 0; j < tc; j++) {
                    if (strcmp(targets[j], sub->as.assign.name) == 0) {
                        diag_error(S->diags, "E0503", "safety", sub->span,
                                   "assign each parallel branch to a distinct variable name",
                                   "data race prevented: parallel branches cannot both write '%s'",
                                   sub->as.assign.name);
                    }
                }
                if (tc < 64) targets[tc++] = sub->as.assign.name;
                /* Check statement directly in enclosing scope so variables survive after `}`! */
                check_stmt(S, sub);
            }
            break;
        }

        case STMT_EXPR:
            check_expr(S, st->as.expr_stmt.expr);
            break;
    }
}

static void check_block(SemaCtx *S, Block *b) {
    if (!b) return;
    S->scope_depth++;
    for (size_t i = 0; i < b->count; i++) {
        check_stmt(S, b->stmts[i]);
    }
    pop_scope(S);
}

/* Second pass on method call safety once all `is_mutating` flags are known */
static void check_expr_exclusivity(SemaCtx *S, const Expr *e, bool is_param_map[512]) {
    if (!e) return;
    switch (e->kind) {
        case EXPR_METHOD_CALL: {
            if (e->as.mcall.fn_idx >= 0) {
                const FnDecl *m = &S->prog->fns[e->as.mcall.fn_idx];
                if (m->is_mutating && e->as.mcall.recv->kind == EXPR_IDENT) {
                    int32_t slot = e->as.mcall.recv->as.ident.local_slot;
                    if (slot >= 0 && slot < 512 && is_param_map[slot]) {
                        diag_error(S->diags, "E0501", "safety", e->span,
                                   "parameters are read-only; copy to a local variable before calling mutating method",
                                   "cannot call mutating method '%s' on read-only parameter '%s'",
                                   m->full_name, e->as.mcall.recv->as.ident.name);
                    }
                    /* Exclusivity check: receiver cannot also appear as an argument! */
                    for (size_t i = 0; i < e->as.mcall.count; i++) {
                        if (e->as.mcall.args[i]->kind == EXPR_IDENT &&
                            e->as.mcall.args[i]->as.ident.local_slot == slot) {
                            diag_error(S->diags, "E0502", "safety", e->as.mcall.args[i]->span,
                                       "copy the value to a separate local variable first to avoid aliasing",
                                       "aliasing violation: '%s' cannot be both mutated receiver and argument of '%s'",
                                       e->as.mcall.recv->as.ident.name, m->full_name);
                        }
                    }
                }
            }
            check_expr_exclusivity(S, e->as.mcall.recv, is_param_map);
            for (size_t i = 0; i < e->as.mcall.count; i++)
                check_expr_exclusivity(S, e->as.mcall.args[i], is_param_map);
            break;
        }
        case EXPR_BINARY:
            check_expr_exclusivity(S, e->as.binary.lhs, is_param_map);
            check_expr_exclusivity(S, e->as.binary.rhs, is_param_map);
            break;
        case EXPR_UNARY:
            check_expr_exclusivity(S, e->as.unary.operand, is_param_map);
            break;
        case EXPR_CALL:
            for (size_t i = 0; i < e->as.call.count; i++)
                check_expr_exclusivity(S, e->as.call.args[i], is_param_map);
            break;
        case EXPR_INTERP:
            for (size_t i = 0; i < e->as.interp.count; i++)
                check_expr_exclusivity(S, e->as.interp.parts[i], is_param_map);
            break;
        default:
            break;
    }
}

static void check_block_exclusivity(SemaCtx *S, const Block *b, bool is_param_map[512]) {
    if (!b) return;
    for (size_t i = 0; i < b->count; i++) {
        const Stmt *st = b->stmts[i];
        switch (st->kind) {
            case STMT_ASSIGN: check_expr_exclusivity(S, st->as.assign.value, is_param_map); break;
            case STMT_AUG_ASSIGN: check_expr_exclusivity(S, st->as.aug.value, is_param_map); break;
            case STMT_FIELD_ASSIGN: check_expr_exclusivity(S, st->as.field_assign.value, is_param_map); break;
            case STMT_INDEX_ASSIGN: check_expr_exclusivity(S, st->as.index_assign.value, is_param_map); break;
            case STMT_EXPR: check_expr_exclusivity(S, st->as.expr_stmt.expr, is_param_map); break;
            case STMT_RETURN: check_expr_exclusivity(S, st->as.ret.value, is_param_map); break;
            case STMT_IF:
                check_expr_exclusivity(S, st->as.if_stmt.cond, is_param_map);
                check_block_exclusivity(S, st->as.if_stmt.then_blk, is_param_map);
                for (size_t j = 0; j < st->as.if_stmt.elif_count; j++) {
                    check_expr_exclusivity(S, st->as.if_stmt.elifs[j].cond, is_param_map);
                    check_block_exclusivity(S, st->as.if_stmt.elifs[j].body, is_param_map);
                }
                check_block_exclusivity(S, st->as.if_stmt.else_blk, is_param_map);
                break;
            case STMT_FOR_IN: check_block_exclusivity(S, st->as.for_in.body, is_param_map); break;
            case STMT_FOR_RANGE: check_block_exclusivity(S, st->as.for_range.body, is_param_map); break;
            case STMT_FOR_COND: check_block_exclusivity(S, st->as.for_cond.body, is_param_map); break;
            case STMT_ARENA: check_block_exclusivity(S, st->as.arena_stmt.body, is_param_map); break;
            default: break;
        }
    }
}

/* Collect callee indices for fixed-point effect propagation */
static EffectMask collect_expr_callee_effects(const Program *p, const Expr *e) {
    if (!e) return EFF_NONE;
    EffectMask m = EFF_NONE;
    switch (e->kind) {
        case EXPR_CALL:
            if (e->as.call.fn_idx >= 0) m |= p->fns[e->as.call.fn_idx].inferred_effects;
            for (size_t i = 0; i < e->as.call.count; i++)
                m |= collect_expr_callee_effects(p, e->as.call.args[i]);
            break;
        case EXPR_METHOD_CALL:
            if (e->as.mcall.fn_idx >= 0) m |= p->fns[e->as.mcall.fn_idx].inferred_effects;
            m |= collect_expr_callee_effects(p, e->as.mcall.recv);
            for (size_t i = 0; i < e->as.mcall.count; i++)
                m |= collect_expr_callee_effects(p, e->as.mcall.args[i]);
            break;
        case EXPR_BINARY:
            m |= collect_expr_callee_effects(p, e->as.binary.lhs);
            m |= collect_expr_callee_effects(p, e->as.binary.rhs);
            break;
        case EXPR_UNARY:
            m |= collect_expr_callee_effects(p, e->as.unary.operand);
            break;
        case EXPR_INTERP:
            for (size_t i = 0; i < e->as.interp.count; i++)
                m |= collect_expr_callee_effects(p, e->as.interp.parts[i]);
            break;
        case EXPR_SEQ_LIT:
            for (size_t i = 0; i < e->as.seq_lit.count; i++)
                m |= collect_expr_callee_effects(p, e->as.seq_lit.elems[i]);
            break;
        case EXPR_RECORD_LIT:
            for (size_t i = 0; i < e->as.rec_lit.count; i++)
                m |= collect_expr_callee_effects(p, e->as.rec_lit.args[i].value);
            break;
        case EXPR_FIELD:
            m |= collect_expr_callee_effects(p, e->as.field.obj);
            break;
        case EXPR_INDEX:
            m |= collect_expr_callee_effects(p, e->as.index.obj);
            m |= collect_expr_callee_effects(p, e->as.index.index);
            break;
        case EXPR_CAST:
            m |= collect_expr_callee_effects(p, e->as.cast.expr);
            break;
        default:
            break;
    }
    return m;
}

static EffectMask collect_block_callee_effects(const Program *p, const Block *b) {
    if (!b) return EFF_NONE;
    EffectMask m = EFF_NONE;
    for (size_t i = 0; i < b->count; i++) {
        const Stmt *st = b->stmts[i];
        switch (st->kind) {
            case STMT_ASSIGN: m |= collect_expr_callee_effects(p, st->as.assign.value); break;
            case STMT_AUG_ASSIGN: m |= collect_expr_callee_effects(p, st->as.aug.value); break;
            case STMT_FIELD_ASSIGN:
                m |= collect_expr_callee_effects(p, st->as.field_assign.obj);
                m |= collect_expr_callee_effects(p, st->as.field_assign.value);
                break;
            case STMT_INDEX_ASSIGN:
                m |= collect_expr_callee_effects(p, st->as.index_assign.obj);
                m |= collect_expr_callee_effects(p, st->as.index_assign.index);
                m |= collect_expr_callee_effects(p, st->as.index_assign.value);
                break;
            case STMT_IF:
                m |= collect_expr_callee_effects(p, st->as.if_stmt.cond);
                m |= collect_block_callee_effects(p, st->as.if_stmt.then_blk);
                for (size_t j = 0; j < st->as.if_stmt.elif_count; j++) {
                    m |= collect_expr_callee_effects(p, st->as.if_stmt.elifs[j].cond);
                    m |= collect_block_callee_effects(p, st->as.if_stmt.elifs[j].body);
                }
                m |= collect_block_callee_effects(p, st->as.if_stmt.else_blk);
                break;
            case STMT_FOR_IN:
                m |= collect_expr_callee_effects(p, st->as.for_in.iter);
                m |= collect_block_callee_effects(p, st->as.for_in.body);
                break;
            case STMT_FOR_RANGE:
                m |= collect_expr_callee_effects(p, st->as.for_range.start);
                m |= collect_expr_callee_effects(p, st->as.for_range.end);
                m |= collect_block_callee_effects(p, st->as.for_range.body);
                break;
            case STMT_FOR_COND:
                m |= collect_expr_callee_effects(p, st->as.for_cond.cond);
                m |= collect_block_callee_effects(p, st->as.for_cond.body);
                break;
            case STMT_RETURN: m |= collect_expr_callee_effects(p, st->as.ret.value); break;
            case STMT_GIVEN:
            case STMT_ENSURE: m |= collect_expr_callee_effects(p, st->as.contract.cond); break;
            case STMT_ARENA: m |= collect_block_callee_effects(p, st->as.arena_stmt.body); break;
            case STMT_PARALLEL: m |= collect_block_callee_effects(p, st->as.parallel_stmt.body); break;
            case STMT_EXPR: m |= collect_expr_callee_effects(p, st->as.expr_stmt.expr); break;
            default: break;
        }
    }
    return m;
}

static uint32_t align_up(uint32_t v, uint32_t a) {
    if (a <= 1) return v;
    return (v + a - 1) & ~(a - 1);
}

bool sema_analyze(Arena *arena, DiagList *diags, Program *prog) {
    SemaCtx S;
    memset(&S, 0, sizeof(S));
    S.arena = arena;
    S.diags = diags;
    S.prog = prog;
    S.cur_record = -1;
    uint32_t dummy_p = 0, dummy_r = 0;
    EffectMask dummy_e = EFF_NONE;
    S.cur_effects = &dummy_e;
    S.cur_proven = &dummy_p;
    S.cur_runtime = &dummy_r;

    /* Pass 1: Record field type resolution & compiler-chosen auto-packed physical layout */
    for (size_t i = 0; i < prog->record_count; i++) {
        RecordDecl *rd = &prog->records[i];
        rd->naive_size = (uint32_t)(rd->field_count * 8);
        if (rd->naive_size == 0) rd->naive_size = 8;

        for (size_t f = 0; f < rd->field_count; f++) {
            RecordField *rf = &rd->fields[f];
            if (rf->default_val) {
                Type *dt = check_expr(&S, rf->default_val);
                if (!rf->type) rf->type = dt;
                else {
                    resolve_type(&S, rf->type, rf->span);
                    if (!types_assignable(rf->type, dt)) {
                        diag_error(diags, "E0301", "type", rf->default_val->span,
                                   "match the field's declared type",
                                   "default value for field '%s' does not match declared type", rf->name);
                    } else {
                        check_range_fit(&S, rf->type, rf->default_val, rf->default_val->span);
                    }
                }
            } else {
                resolve_type(&S, rf->type, rf->span);
            }
            rf->phys_size = rf->type->phys_bytes;
            rf->phys_align = rf->type->phys_align ? rf->type->phys_align : 1;
        }

        /* Auto-pack: lay out fields in descending alignment order to eliminate padding */
        size_t order[64];
        for (size_t f = 0; f < rd->field_count; f++) order[f] = f;
        for (size_t a = 0; a < rd->field_count; a++) {
            for (size_t b = a + 1; b < rd->field_count; b++) {
                if (rd->fields[order[b]].phys_align > rd->fields[order[a]].phys_align) {
                    size_t tmp = order[a]; order[a] = order[b]; order[b] = tmp;
                }
            }
        }
        uint32_t off = 0;
        uint32_t max_align = 1;
        for (size_t k = 0; k < rd->field_count; k++) {
            RecordField *rf = &rd->fields[order[k]];
            if (rf->phys_align > max_align) max_align = rf->phys_align;
            off = align_up(off, rf->phys_align);
            rf->phys_offset = off;
            off += rf->phys_size;
        }
        rd->packed_align = max_align;
        rd->packed_size = off > 0 ? align_up(off, max_align) : 8;
    }

    /* Check record `check` invariants */
    for (size_t i = 0; i < prog->record_count; i++) {
        RecordDecl *rd = &prog->records[i];
        S.cur_record = (int32_t)i;
        for (size_t c = 0; c < rd->check_count; c++) {
            Type *ct = check_expr(&S, rd->checks[c]);
            if (ct->kind != TY_BOOL && ct->kind != TY_ERROR) {
                diag_error(diags, "E0301", "type", rd->checks[c]->span,
                           "record `check` invariant must be a bool expression",
                           "check clause in record '%s' must be bool", rd->name);
            }
        }
        S.cur_record = -1;
    }

    /* Resolve all function signatures */
    for (size_t i = 0; i < prog->fn_count; i++) {
        FnDecl *fn = &prog->fns[i];
        for (size_t p = 0; p < fn->param_count; p++) {
            resolve_type(&S, fn->params[p].type, fn->params[p].span);
        }
        resolve_type(&S, fn->ret_type, fn->span);
    }

    /* Pass 2: Typecheck every function body */
    for (size_t i = 0; i < prog->fn_count; i++) {
        FnDecl *fn = &prog->fns[i];
        S.cur_fn = fn;
        S.cur_record = fn->owner_record;
        S.in_run = false;
        S.in_example = false;
        S.cur_ret_type = fn->ret_type;
        S.cur_effects = &fn->inferred_effects;
        S.cur_proven = &fn->proven_checks;
        S.cur_runtime = &fn->runtime_checks;
        S.local_count = 0;
        S.next_slot = 0;
        S.scope_depth = 0;
        S.loop_depth = 0;

        for (size_t p = 0; p < fn->param_count; p++) {
            LocalVar *lv = add_local(&S, fn->params[p].name, fn->params[p].type, true);
            fn->params[p].local_slot = lv->slot;
        }
        check_block(&S, fn->body);
        fn->num_locals = (uint32_t)S.next_slot;
        prog->total_proven_checks += fn->proven_checks;
        prog->total_runtime_checks += fn->runtime_checks;
    }

    /* Pass 2b: Check `example` blocks */
    for (size_t i = 0; i < prog->example_count; i++) {
        ExampleDecl *ex = &prog->examples[i];
        S.cur_fn = NULL;
        S.cur_record = -1;
        S.in_run = false;
        S.in_example = true;
        S.cur_ret_type = type_make_prim(arena, TY_VOID);
        EffectMask ex_eff = EFF_NONE;
        uint32_t ex_p = 0, ex_r = 0;
        S.cur_effects = &ex_eff;
        S.cur_proven = &ex_p;
        S.cur_runtime = &ex_r;
        S.local_count = 0;
        S.next_slot = 0;
        S.scope_depth = 0;
        for (size_t a = 0; a < ex->count; a++) {
            Type *at = check_expr(&S, ex->assertions[a]);
            if (at->kind != TY_BOOL && at->kind != TY_ERROR) {
                diag_error(diags, "E0301", "type", ex->assertions[a]->span,
                           "each line in an `example` block must be a boolean assertion, e.g. `f(1) == 2`",
                           "example assertion must evaluate to bool");
            }
        }
    }

    /* Pass 2c: Check `run` block */
    if (prog->run_block) {
        S.cur_fn = NULL;
        S.cur_record = -1;
        S.in_run = true;
        S.in_example = false;
        S.cur_ret_type = type_make_prim(arena, TY_VOID);
        uint32_t rp = 0, rr = 0;
        S.cur_effects = &prog->run_effects;
        S.cur_proven = &rp;
        S.cur_runtime = &rr;
        S.local_count = 0;
        S.next_slot = 0;
        S.scope_depth = 0;
        S.loop_depth = 0;
        check_block(&S, prog->run_block);
        prog->run_num_locals = (uint32_t)S.next_slot;
        prog->total_proven_checks += rp;
        prog->total_runtime_checks += rr;
    }

    /* Pass 2d: Mutating-method exclusivity & read-only param check */
    for (size_t i = 0; i < prog->fn_count; i++) {
        FnDecl *fn = &prog->fns[i];
        bool is_param_map[512] = {0};
        for (size_t p = 0; p < fn->param_count; p++) {
            if (fn->params[p].local_slot >= 0 && fn->params[p].local_slot < 512) {
                is_param_map[fn->params[p].local_slot] = true;
            }
        }
        check_block_exclusivity(&S, fn->body, is_param_map);
    }
    if (prog->run_block) {
        bool empty_params[512] = {0};
        check_block_exclusivity(&S, prog->run_block, empty_params);
    }

    /* Pass 3: Call-graph transitive effect inference (fixed point) */
    bool changed = true;
    while (changed) {
        changed = false;
        for (size_t i = 0; i < prog->fn_count; i++) {
            EffectMask sub = collect_block_callee_effects(prog, prog->fns[i].body);
            EffectMask next = prog->fns[i].inferred_effects | sub;
            if (next != prog->fns[i].inferred_effects) {
                prog->fns[i].inferred_effects = next;
                changed = true;
            }
        }
    }
    if (prog->run_block) {
        prog->run_effects |= collect_block_callee_effects(prog, prog->run_block);
    }

    /* Enforce `pure fn` and file-level `allow` trust boundaries */
    /* Also verify `par_map` callees and `parallel` blocks are strictly pure (data-race free)! */
    for (size_t i = 0; i < prog->fn_count; i++) {
        const Block *b = prog->fns[i].body;
        for (size_t s = 0; b && s < b->count; s++) {
            const Stmt *st = b->stmts[s];
            if (st->kind == STMT_PARALLEL) {
                EffectMask pe = collect_block_callee_effects(prog, st->as.parallel_stmt.body);
                if (pe != EFF_NONE) {
                    diag_error(diags, "E0503", "safety", st->span,
                               "call only pure functions inside `parallel { ... }` to guarantee data-race freedom",
                               "parallel block contains side-effecting call");
                }
            }
            if (st->kind == STMT_ASSIGN && st->as.assign.value &&
                st->as.assign.value->kind == EXPR_CALL &&
                st->as.assign.value->as.call.fn_idx == -34 &&
                st->as.assign.value->as.call.count == 2) {
                int32_t mfi = st->as.assign.value->as.call.args[1]->as.ident.local_slot;
                if (mfi >= 0 && prog->fns[mfi].inferred_effects != EFF_NONE) {
                    diag_error(diags, "E0405", "safety", st->as.assign.value->span,
                               "par_map requires a pure function with zero side effects",
                               "impure function '%s' cannot be passed to par_map", prog->fns[mfi].full_name);
                }
            }
        }
    }
    if (prog->run_block) {
        const Block *b = prog->run_block;
        for (size_t s = 0; s < b->count; s++) {
            const Stmt *st = b->stmts[s];
            if (st->kind == STMT_PARALLEL) {
                EffectMask pe = collect_block_callee_effects(prog, st->as.parallel_stmt.body);
                if (pe != EFF_NONE) {
                    diag_error(diags, "E0503", "safety", st->span,
                               "call only pure functions inside `parallel { ... }` to guarantee data-race freedom",
                               "parallel block contains side-effecting call");
                }
            }
            if (st->kind == STMT_ASSIGN && st->as.assign.value &&
                st->as.assign.value->kind == EXPR_CALL &&
                st->as.assign.value->as.call.fn_idx == -34 &&
                st->as.assign.value->as.call.count == 2) {
                int32_t mfi = st->as.assign.value->as.call.args[1]->as.ident.local_slot;
                if (mfi >= 0 && prog->fns[mfi].inferred_effects != EFF_NONE) {
                    diag_error(diags, "E0405", "safety", st->as.assign.value->span,
                               "par_map requires a pure function with zero side effects",
                               "impure function '%s' cannot be passed to par_map", prog->fns[mfi].full_name);
                }
            }
        }
    }
    for (size_t i = 0; i < prog->fn_count; i++) {
        FnDecl *fn = &prog->fns[i];
        if (fn->is_pure && fn->inferred_effects != EFF_NONE) {
            char ebuf[128];
            effect_format_list(fn->inferred_effects, ebuf, sizeof(ebuf));
            diag_error(diags, "E0402", "effect", fn->span,
                       "remove side effects from this function or drop the `pure` modifier",
                       "pure function '%s' uses disallowed effects: %s", fn->full_name, ebuf);
        }
        EffectMask missing = fn->inferred_effects & ~prog->allowed_mask;
        if (missing != EFF_NONE) {
            char ebuf[128], hint[200];
            effect_format_list(missing, ebuf, sizeof(ebuf));
            snprintf(hint, sizeof(hint), "add `allow %s` at the top of the file", ebuf);
            diag_error(diags, "E0401", "effect", fn->span, hint,
                       "function '%s' uses effect(s) [%s] not permitted by file trust boundary",
                       fn->full_name, ebuf);
        }
    }
    if (prog->run_block) {
        EffectMask missing = prog->run_effects & ~prog->allowed_mask;
        if (missing != EFF_NONE) {
            char ebuf[128], hint[200];
            effect_format_list(missing, ebuf, sizeof(ebuf));
            snprintf(hint, sizeof(hint), "add `allow %s` at the top of the file", ebuf);
            diag_error(diags, "E0401", "effect", prog->run_span, hint,
                       "`run` block uses effect(s) [%s] not permitted by file trust boundary", ebuf);
        }
    }

    return diags->error_count == 0;
}

/* =========================================================================
 * `neo inspect` (Human & JSON Compiler Introspection)
 * ========================================================================= */

void inspect_print_human(const Program *prog, FILE *out) {
    char ebuf[128];
    effect_format_list(prog->allowed_mask, ebuf, sizeof(ebuf));
    fprintf(out, "=== NeoLang Introspection: %s ===\n", prog->file);
    fprintf(out, "Trust Boundary (allow): [%s]\n", ebuf);
    if (prog->alloc_budget > 0) {
        fprintf(out, "Alloc Budget Cap:       %llu bytes\n", (unsigned long long)prog->alloc_budget);
    }
    fprintf(out, "Verification Summary:   %u statically proven checks, %u runtime guards\n\n",
            prog->total_proven_checks, prog->total_runtime_checks);

    if (prog->record_count > 0) {
        fprintf(out, "Records (Compiler-Chosen Auto-Packed Layouts):\n");
        for (size_t i = 0; i < prog->record_count; i++) {
            const RecordDecl *r = &prog->records[i];
            int saved = (int)r->naive_size - (int)r->packed_size;
            fprintf(out, "  record %s: %u bytes (align %u) [naive: %u bytes, saved: %d bytes]\n",
                    r->name, r->packed_size, r->packed_align, r->naive_size, saved > 0 ? saved : 0);
            for (size_t f = 0; f < r->field_count; f++) {
                const RecordField *rf = &r->fields[f];
                char tbuf[64];
                type_format(rf->type, tbuf, sizeof(tbuf));
                fprintf(out, "    +%-2u  %-12s : %-12s -> %uB physical (%s)\n",
                        rf->phys_offset, rf->name, tbuf, rf->phys_size,
                        rf->type->kind == TY_RANGE_INT ? "auto-packed range" : "native");
            }
        }
        fputc('\n', out);
    }

    fprintf(out, "Functions (Inferred Effects, Mutability & Verification):\n");
    for (size_t i = 0; i < prog->fn_count; i++) {
        const FnDecl *fn = &prog->fns[i];
        effect_format_list(fn->inferred_effects, ebuf, sizeof(ebuf));
        fprintf(out, "  fn %-20s  effects=[%s]  mode=%s  proven=%u  runtime=%u\n",
                fn->full_name, ebuf,
                fn->is_method ? (fn->is_mutating ? "mutating" : "read-only") : "value",
                fn->proven_checks, fn->runtime_checks);
    }
    if (prog->run_block) {
        effect_format_list(prog->run_effects, ebuf, sizeof(ebuf));
        fprintf(out, "  run                     effects=[%s]\n", ebuf);
    }
}

void inspect_print_json(const Program *prog, FILE *out) {
    char ebuf[128];
    effect_format_list(prog->allowed_mask, ebuf, sizeof(ebuf));
    fprintf(out, "{\"file\":\"%s\",\"allowed\":\"%s\",\"alloc_budget\":%llu,"
                 "\"proven_checks\":%u,\"runtime_checks\":%u,\"records\":[",
            prog->file, ebuf, (unsigned long long)prog->alloc_budget,
            prog->total_proven_checks, prog->total_runtime_checks);
    for (size_t i = 0; i < prog->record_count; i++) {
        const RecordDecl *r = &prog->records[i];
        fprintf(out, "%s{\"name\":\"%s\",\"packed_bytes\":%u,\"naive_bytes\":%u,\"align\":%u,\"fields\":[",
                i ? "," : "", r->name, r->packed_size, r->naive_size, r->packed_align);
        for (size_t f = 0; f < r->field_count; f++) {
            const RecordField *rf = &r->fields[f];
            char tbuf[64];
            type_format(rf->type, tbuf, sizeof(tbuf));
            fprintf(out, "%s{\"name\":\"%s\",\"type\":\"%s\",\"offset\":%u,\"bytes\":%u}",
                    f ? "," : "", rf->name, tbuf, rf->phys_offset, rf->phys_size);
        }
        fputs("]}", out);
    }
    fputs("],\"functions\":[", out);
    for (size_t i = 0; i < prog->fn_count; i++) {
        const FnDecl *fn = &prog->fns[i];
        effect_format_list(fn->inferred_effects, ebuf, sizeof(ebuf));
        fprintf(out, "%s{\"name\":\"%s\",\"pure\":%s,\"mutating\":%s,\"effects\":\"%s\","
                     "\"proven_checks\":%u,\"runtime_checks\":%u}",
                i ? "," : "", fn->full_name, fn->is_pure ? "true" : "false",
                fn->is_mutating ? "true" : "false", ebuf,
                fn->proven_checks, fn->runtime_checks);
    }
    fputs("]}\n", out);
}
