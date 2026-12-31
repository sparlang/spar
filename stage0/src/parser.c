#include "neo.h"
#include <string.h>

/* =========================================================================
 * Type Helpers
 * ========================================================================= */

Type *type_make_prim(Arena *a, TypeKind kind) {
    Type *t = (Type *)arena_calloc(a, 1, sizeof(Type));
    t->kind = kind;
    t->record_idx = -1;
    t->static_len = -1;
    switch (kind) {
        case TY_VOID:  t->phys_bytes = 0; t->phys_align = 1; break;
        case TY_BOOL:  t->phys_bytes = 1; t->phys_align = 1; break;
        case TY_INT:   t->phys_bytes = 8; t->phys_align = 8; t->phys_signed = true; break;
        case TY_FLOAT: t->phys_bytes = 8; t->phys_align = 8; break;
        case TY_STR:   t->phys_bytes = 16; t->phys_align = 8; break;
        case TY_BYTES: t->phys_bytes = 16; t->phys_align = 8; break;
        default:       t->phys_bytes = 8; t->phys_align = 8; break;
    }
    return t;
}

Type *type_make_range(Arena *a, int64_t lo, int64_t hi) {
    Type *t = (Type *)arena_calloc(a, 1, sizeof(Type));
    t->kind = TY_RANGE_INT;
    t->range_lo = lo;
    t->range_hi = hi;
    t->record_idx = -1;
    t->static_len = -1;
    /* Compiler chooses tightest physical storage width automatically! */
    if (lo >= 0 && hi <= 255) {
        t->phys_bytes = 1; t->phys_align = 1; t->phys_signed = false;
    } else if (lo >= -128 && hi <= 127) {
        t->phys_bytes = 1; t->phys_align = 1; t->phys_signed = true;
    } else if (lo >= 0 && hi <= 65535) {
        t->phys_bytes = 2; t->phys_align = 2; t->phys_signed = false;
    } else if (lo >= -32768 && hi <= 32767) {
        t->phys_bytes = 2; t->phys_align = 2; t->phys_signed = true;
    } else if (lo >= 0 && hi <= 4294967295LL) {
        t->phys_bytes = 4; t->phys_align = 4; t->phys_signed = false;
    } else if (lo >= -2147483648LL && hi <= 2147483647LL) {
        t->phys_bytes = 4; t->phys_align = 4; t->phys_signed = true;
    } else {
        t->phys_bytes = 8; t->phys_align = 8; t->phys_signed = true;
    }
    return t;
}

Type *type_make_seq(Arena *a, Type *elem) {
    Type *t = (Type *)arena_calloc(a, 1, sizeof(Type));
    t->kind = TY_SEQ;
    t->elem = elem;
    t->phys_bytes = 16; /* {ptr, len} view by default */
    t->phys_align = 8;
    t->seq_repr = SEQ_ZERO_COPY_VIEW;
    t->static_len = -1;
    t->record_idx = -1;
    return t;
}

Type *type_make_map(Arena *a, Type *key, Type *val) {
    Type *t = (Type *)arena_calloc(a, 1, sizeof(Type));
    t->kind = TY_MAP;
    t->key = key;
    t->elem = val;
    t->phys_bytes = 8;
    t->phys_align = 8;
    t->record_idx = -1;
    t->static_len = -1;
    return t;
}

Type *type_make_opt(Arena *a, Type *inner) {
    Type *t = (Type *)arena_calloc(a, 1, sizeof(Type));
    t->kind = TY_OPT;
    t->elem = inner;
    t->phys_bytes = 8; /* niche-optimized sentinel! */
    t->phys_align = 8;
    t->record_idx = -1;
    t->static_len = -1;
    return t;
}

Type *type_make_record_ref(Arena *a, const char *name) {
    Type *t = (Type *)arena_calloc(a, 1, sizeof(Type));
    t->kind = TY_RECORD;
    t->record_name = name;
    t->record_idx = -1;
    t->static_len = -1;
    t->phys_bytes = 8;
    t->phys_align = 8;
    return t;
}

bool type_is_int_like(const Type *t) {
    return t && (t->kind == TY_INT || t->kind == TY_RANGE_INT);
}

bool type_equals(const Type *a, const Type *b) {
    if (!a || !b) return false;
    if (a->kind == TY_ERROR || b->kind == TY_ERROR) return true;
    if (a->kind != b->kind) return false;
    switch (a->kind) {
        case TY_RANGE_INT:
            return a->range_lo == b->range_lo && a->range_hi == b->range_hi;
        case TY_SEQ:
        case TY_OPT:
            return type_equals(a->elem, b->elem);
        case TY_MAP:
            return type_equals(a->key, b->key) && type_equals(a->elem, b->elem);
        case TY_RECORD:
            return a->record_name && b->record_name &&
                   strcmp(a->record_name, b->record_name) == 0;
        default:
            return true;
    }
}

void type_format(const Type *t, char *buf, size_t sz) {
    if (!t) { snprintf(buf, sz, "void"); return; }
    switch (t->kind) {
        case TY_VOID:  snprintf(buf, sz, "void"); break;
        case TY_INT:   snprintf(buf, sz, "int"); break;
        case TY_RANGE_INT:
            snprintf(buf, sz, "%lld..%lld", (long long)t->range_lo, (long long)t->range_hi);
            break;
        case TY_FLOAT: snprintf(buf, sz, "float"); break;
        case TY_BOOL:  snprintf(buf, sz, "bool"); break;
        case TY_STR:   snprintf(buf, sz, "str"); break;
        case TY_BYTES: snprintf(buf, sz, "bytes"); break;
        case TY_SEQ: {
            char inner[64];
            type_format(t->elem, inner, sizeof(inner));
            snprintf(buf, sz, "[%s]", inner);
            break;
        }
        case TY_MAP: {
            char kb[32], vb[32];
            type_format(t->key, kb, sizeof(kb));
            type_format(t->elem, vb, sizeof(vb));
            snprintf(buf, sz, "{%s: %s}", kb, vb);
            break;
        }
        case TY_OPT: {
            char inner[64];
            type_format(t->elem, inner, sizeof(inner));
            snprintf(buf, sz, "%s?", inner);
            break;
        }
        case TY_RECORD:
            snprintf(buf, sz, "%s", t->record_name ? t->record_name : "<record>");
            break;
        default:
            snprintf(buf, sz, "<error>");
            break;
    }
}

/* =========================================================================
 * Parser State
 * ========================================================================= */

typedef struct Parser {
    Arena *arena;
    DiagList *diags;
    const char *file;
    const Token *toks;
    size_t count;
    size_t pos;
} Parser;

static const Token *peek(const Parser *P) {
    return P->pos < P->count ? &P->toks[P->pos] : &P->toks[P->count - 1];
}

static const Token *peek_n(const Parser *P, size_t off) {
    size_t idx = P->pos + off;
    return idx < P->count ? &P->toks[idx] : &P->toks[P->count - 1];
}

static const Token *advance(Parser *P) {
    const Token *t = peek(P);
    if (P->pos + 1 < P->count) P->pos++;
    return t;
}

static bool check(const Parser *P, TokenKind k) { return peek(P)->kind == k; }

static bool match(Parser *P, TokenKind k) {
    if (check(P, k)) { advance(P); return true; }
    return false;
}

static void skip_newlines(Parser *P) {
    while (check(P, TOK_NEWLINE)) advance(P);
}

static bool expect(Parser *P, TokenKind k, const char *what) {
    if (check(P, k)) { advance(P); return true; }
    diag_error(P->diags, "E0105", "syntax", peek(P)->span,
               "check surrounding syntax and delimiters",
               "expected %s, found '%s'", what, peek(P)->text);
    return false;
}

static Expr *parse_expr(Parser *P);
static Block *parse_block(Parser *P);

/* =========================================================================
 * Type Parsing
 * ========================================================================= */

static Type *parse_type(Parser *P) {
    Type *t = NULL;
    if (match(P, TOK_LBRACKET)) {
        Type *elem = parse_type(P);
        expect(P, TOK_RBRACKET, "']'");
        t = type_make_seq(P->arena, elem);
    } else if (match(P, TOK_LBRACE)) {
        Type *kt = parse_type(P);
        expect(P, TOK_COLON, "':'");
        Type *vt = parse_type(P);
        expect(P, TOK_RBRACE, "'}'");
        t = type_make_map(P->arena, kt, vt);
    } else if (check(P, TOK_INT_LIT) || (check(P, TOK_MINUS) && peek_n(P, 1)->kind == TOK_INT_LIT)) {
        /* Semantic range type: lo..hi */
        int64_t lo = 0;
        if (match(P, TOK_MINUS)) lo = -advance(P)->int_val;
        else lo = advance(P)->int_val;
        expect(P, TOK_DOTDOT, "'..'");
        int64_t hi = 0;
        if (match(P, TOK_MINUS)) {
            if (check(P, TOK_INT_LIT)) hi = -advance(P)->int_val;
            else {
                diag_error(P->diags, "E0106", "syntax", peek(P)->span,
                           "range upper bound must be an integer", "expected integer after '-'");
            }
        } else if (check(P, TOK_INT_LIT)) {
            hi = advance(P)->int_val;
        } else {
            diag_error(P->diags, "E0106", "syntax", peek(P)->span,
                       "write range type as lo..hi, e.g. 0..255", "expected integer upper bound");
        }
        if (lo > hi) {
            diag_error(P->diags, "E0602", "contract", peek(P)->span,
                       "ensure lower bound <= upper bound",
                       "invalid range type %lld..%lld (lower bound exceeds upper bound)",
                       (long long)lo, (long long)hi);
        }
        t = type_make_range(P->arena, lo, hi);
    } else if (check(P, TOK_IDENT)) {
        const Token *id = advance(P);
        if (strcmp(id->text, "int") == 0) t = type_make_prim(P->arena, TY_INT);
        else if (strcmp(id->text, "float") == 0) t = type_make_prim(P->arena, TY_FLOAT);
        else if (strcmp(id->text, "bool") == 0) t = type_make_prim(P->arena, TY_BOOL);
        else if (strcmp(id->text, "str") == 0) t = type_make_prim(P->arena, TY_STR);
        else if (strcmp(id->text, "bytes") == 0) t = type_make_prim(P->arena, TY_BYTES);
        else if (strcmp(id->text, "void") == 0) t = type_make_prim(P->arena, TY_VOID);
        else t = type_make_record_ref(P->arena, id->text);
    } else {
        diag_error(P->diags, "E0107", "syntax", peek(P)->span,
                   "use a valid type: int, 0..255, float, bool, str, [T], or record name",
                   "expected type, found '%s'", peek(P)->text);
        return type_make_prim(P->arena, TY_ERROR);
    }

    if (match(P, TOK_QUESTION)) {
        t = type_make_opt(P->arena, t);
    }
    return t;
}

/* =========================================================================
 * Expression Parsing + Strict Anti-Footgun Precedence Guards
 * ========================================================================= */

static bool is_arith_op(BinOp op) {
    return op == BOP_ADD || op == BOP_SUB || op == BOP_MUL || op == BOP_DIV ||
           op == BOP_MOD || op == BOP_ADD_WRAP || op == BOP_SUB_WRAP || op == BOP_MUL_WRAP;
}

static bool is_bit_op(BinOp op) {
    return op == BOP_BITAND || op == BOP_BITOR || op == BOP_BITXOR ||
           op == BOP_SHL || op == BOP_SHR;
}

static bool is_cmp_op(BinOp op) {
    return op == BOP_EQ || op == BOP_NE || op == BOP_LT ||
           op == BOP_LE || op == BOP_GT || op == BOP_GE;
}

static void check_mixed_precedence(Parser *P, BinOp op, Expr *lhs, Expr *rhs, Span sp) {
    /* 1. Mixing arithmetic & bitwise without parentheses */
    if (is_arith_op(op)) {
        if ((lhs->kind == EXPR_BINARY && !lhs->parenthesized && is_bit_op(lhs->as.binary.op)) ||
            (rhs->kind == EXPR_BINARY && !rhs->parenthesized && is_bit_op(rhs->as.binary.op))) {
            diag_error(P->diags, "E0201", "precedence", sp,
                       "add explicit parentheses when mixing arithmetic and bitwise operators",
                       "ambiguous precedence: mixing arithmetic and bitwise operators without parentheses");
        }
    }
    if (is_bit_op(op)) {
        if ((lhs->kind == EXPR_BINARY && !lhs->parenthesized && is_arith_op(lhs->as.binary.op)) ||
            (rhs->kind == EXPR_BINARY && !rhs->parenthesized && is_arith_op(rhs->as.binary.op))) {
            diag_error(P->diags, "E0201", "precedence", sp,
                       "add explicit parentheses when mixing bitwise and arithmetic operators",
                       "ambiguous precedence: mixing bitwise and arithmetic operators without parentheses");
        }
    }
    /* 2. Mixing 'and' & 'or' without parentheses */
    if (op == BOP_AND) {
        if ((lhs->kind == EXPR_BINARY && !lhs->parenthesized && lhs->as.binary.op == BOP_OR) ||
            (rhs->kind == EXPR_BINARY && !rhs->parenthesized && rhs->as.binary.op == BOP_OR)) {
            diag_error(P->diags, "E0201", "precedence", sp,
                       "add explicit parentheses when combining 'and' with 'or'",
                       "ambiguous precedence: mixing 'and' and 'or' without parentheses");
        }
    }
    if (op == BOP_OR) {
        if ((lhs->kind == EXPR_BINARY && !lhs->parenthesized && lhs->as.binary.op == BOP_AND) ||
            (rhs->kind == EXPR_BINARY && !rhs->parenthesized && rhs->as.binary.op == BOP_AND)) {
            diag_error(P->diags, "E0201", "precedence", sp,
                       "add explicit parentheses when combining 'or' with 'and'",
                       "ambiguous precedence: mixing 'or' and 'and' without parentheses");
        }
    }
    /* 3. Chained comparisons (a < b < c) */
    if (is_cmp_op(op)) {
        if (lhs->kind == EXPR_BINARY && !lhs->parenthesized && is_cmp_op(lhs->as.binary.op)) {
            diag_error(P->diags, "E0201", "precedence", sp,
                       "write chained comparisons explicitly with 'and', e.g. 'a < b and b < c'",
                       "chained comparison operators are not allowed");
        }
    }
}

static Expr *make_binary(Parser *P, BinOp op, Expr *lhs, Expr *rhs, Span sp) {
    check_mixed_precedence(P, op, lhs, rhs, sp);
    Expr *e = (Expr *)arena_calloc(P->arena, 1, sizeof(Expr));
    e->kind = EXPR_BINARY;
    e->span = sp;
    e->as.binary.op = op;
    e->as.binary.lhs = lhs;
    e->as.binary.rhs = rhs;
    return e;
}

static Expr *parse_primary(Parser *P) {
    const Token *t = peek(P);
    if (t->kind == TOK_INT_LIT) {
        advance(P);
        Expr *e = (Expr *)arena_calloc(P->arena, 1, sizeof(Expr));
        e->kind = EXPR_INT;
        e->span = t->span;
        e->as.int_val = t->int_val;
        return e;
    }
    if (t->kind == TOK_FLOAT_LIT) {
        advance(P);
        Expr *e = (Expr *)arena_calloc(P->arena, 1, sizeof(Expr));
        e->kind = EXPR_FLOAT;
        e->span = t->span;
        e->as.float_val = t->float_val;
        return e;
    }
    if (t->kind == TOK_TRUE || t->kind == TOK_FALSE) {
        advance(P);
        Expr *e = (Expr *)arena_calloc(P->arena, 1, sizeof(Expr));
        e->kind = EXPR_BOOL;
        e->span = t->span;
        e->as.bool_val = (t->kind == TOK_TRUE);
        return e;
    }
    if (t->kind == TOK_NONE) {
        advance(P);
        Expr *e = (Expr *)arena_calloc(P->arena, 1, sizeof(Expr));
        e->kind = EXPR_NONE;
        e->span = t->span;
        return e;
    }
    if (t->kind == TOK_STR_LIT) {
        advance(P);
        Expr *e = (Expr *)arena_calloc(P->arena, 1, sizeof(Expr));
        e->kind = EXPR_STR;
        e->span = t->span;
        e->as.str_val.data = t->text;
        e->as.str_val.len = t->len;
        return e;
    }
    if (t->kind == TOK_STR_PART) {
        Span sp = t->span;
        Expr *parts[64];
        size_t n = 0;
        while (check(P, TOK_STR_PART)) {
            const Token *pt = advance(P);
            if (pt->len > 0 && n < 64) {
                Expr *se = (Expr *)arena_calloc(P->arena, 1, sizeof(Expr));
                se->kind = EXPR_STR;
                se->span = pt->span;
                se->as.str_val.data = pt->text;
                se->as.str_val.len = pt->len;
                parts[n++] = se;
            }
            Expr *sub = parse_expr(P);
            if (n < 64) parts[n++] = sub;
        }
        if (check(P, TOK_STR_END)) {
            const Token *et = advance(P);
            if (et->len > 0 && n < 64) {
                Expr *se = (Expr *)arena_calloc(P->arena, 1, sizeof(Expr));
                se->kind = EXPR_STR;
                se->span = et->span;
                se->as.str_val.data = et->text;
                se->as.str_val.len = et->len;
                parts[n++] = se;
            }
        }
        Expr *e = (Expr *)arena_calloc(P->arena, 1, sizeof(Expr));
        e->kind = EXPR_INTERP;
        e->span = sp;
        e->as.interp.count = n;
        e->as.interp.parts = (Expr **)arena_calloc(P->arena, n ? n : 1, sizeof(Expr *));
        if (n > 0) memcpy(e->as.interp.parts, parts, n * sizeof(Expr *));
        return e;
    }
    if (t->kind == TOK_LPAREN) {
        advance(P);
        Expr *inner = parse_expr(P);
        expect(P, TOK_RPAREN, "')'");
        inner->parenthesized = true;
        return inner;
    }
    if (t->kind == TOK_LBRACKET) {
        Span sp = t->span;
        advance(P);
        Expr *elems[128];
        size_t n = 0;
        if (!check(P, TOK_RBRACKET)) {
            do {
                if (check(P, TOK_RBRACKET)) break;
                Expr *el = parse_expr(P);
                if (n < 128) elems[n++] = el;
            } while (match(P, TOK_COMMA));
        }
        expect(P, TOK_RBRACKET, "']'");
        Expr *e = (Expr *)arena_calloc(P->arena, 1, sizeof(Expr));
        e->kind = EXPR_SEQ_LIT;
        e->span = sp;
        e->as.seq_lit.count = n;
        e->as.seq_lit.elems = (Expr **)arena_calloc(P->arena, n ? n : 1, sizeof(Expr *));
        if (n > 0) memcpy(e->as.seq_lit.elems, elems, n * sizeof(Expr *));
        return e;
    }
    if (t->kind == TOK_LBRACE) {
        /* Map literal: {k1: v1, k2: v2} or {} */
        Span sp = t->span;
        advance(P);
        Expr *keys[64], *vals[64];
        size_t n = 0;
        skip_newlines(P);
        if (!check(P, TOK_RBRACE)) {
            do {
                skip_newlines(P);
                if (check(P, TOK_RBRACE)) break;
                Expr *ke = parse_expr(P);
                expect(P, TOK_COLON, "':'");
                Expr *ve = parse_expr(P);
                if (n < 64) { keys[n] = ke; vals[n] = ve; n++; }
                skip_newlines(P);
            } while (match(P, TOK_COMMA));
        }
        expect(P, TOK_RBRACE, "'}'");
        Expr *e = (Expr *)arena_calloc(P->arena, 1, sizeof(Expr));
        e->kind = EXPR_MAP_LIT;
        e->span = sp;
        e->as.map_lit.count = n;
        e->as.map_lit.keys = (Expr **)arena_calloc(P->arena, n ? n : 1, sizeof(Expr *));
        e->as.map_lit.vals = (Expr **)arena_calloc(P->arena, n ? n : 1, sizeof(Expr *));
        if (n > 0) {
            memcpy(e->as.map_lit.keys, keys, n * sizeof(Expr *));
            memcpy(e->as.map_lit.vals, vals, n * sizeof(Expr *));
        }
        return e;
    }
    if (t->kind == TOK_IDENT) {
        advance(P);
        /* Check call or record literal: Ident(...) */
        if (match(P, TOK_LPAREN)) {
            /* Peek whether arguments use named `field: val` syntax */
            bool has_named = (check(P, TOK_IDENT) && peek_n(P, 1)->kind == TOK_COLON);
            if (has_named) {
                NamedArg args[64];
                size_t n = 0;
                if (!check(P, TOK_RPAREN)) {
                    do {
                        if (check(P, TOK_RPAREN)) break;
                        const Token *fn = peek(P);
                        if (!check(P, TOK_IDENT)) {
                            diag_error(P->diags, "E0108", "syntax", fn->span,
                                       "use named fields: Record(field: value)",
                                       "expected field name in record literal");
                            break;
                        }
                        advance(P);
                        expect(P, TOK_COLON, "':'");
                        Expr *val = parse_expr(P);
                        if (n < 64) {
                            args[n].name = fn->text;
                            args[n].value = val;
                            args[n].span = fn->span;
                            n++;
                        }
                    } while (match(P, TOK_COMMA));
                }
                expect(P, TOK_RPAREN, "')'");
                Expr *e = (Expr *)arena_calloc(P->arena, 1, sizeof(Expr));
                e->kind = EXPR_RECORD_LIT;
                e->span = t->span;
                e->as.rec_lit.rec_name = t->text;
                e->as.rec_lit.rec_idx = -1;
                e->as.rec_lit.count = n;
                e->as.rec_lit.args = (NamedArg *)arena_calloc(P->arena, n ? n : 1, sizeof(NamedArg));
                if (n > 0) memcpy(e->as.rec_lit.args, args, n * sizeof(NamedArg));
                return e;
            } else {
                Expr *args[32];
                size_t n = 0;
                if (!check(P, TOK_RPAREN)) {
                    do {
                        if (check(P, TOK_RPAREN)) break;
                        Expr *a = parse_expr(P);
                        if (n < 32) args[n++] = a;
                    } while (match(P, TOK_COMMA));
                }
                expect(P, TOK_RPAREN, "')'");
                Expr *e = (Expr *)arena_calloc(P->arena, 1, sizeof(Expr));
                e->kind = EXPR_CALL;
                e->span = t->span;
                e->as.call.callee = t->text;
                e->as.call.fn_idx = -1;
                e->as.call.count = n;
                e->as.call.args = (Expr **)arena_calloc(P->arena, n ? n : 1, sizeof(Expr *));
                if (n > 0) memcpy(e->as.call.args, args, n * sizeof(Expr *));
                return e;
            }
        }
        Expr *e = (Expr *)arena_calloc(P->arena, 1, sizeof(Expr));
        e->kind = EXPR_IDENT;
        e->span = t->span;
        e->as.ident.name = t->text;
        e->as.ident.local_slot = -1;
        e->as.ident.field_idx = -1;
        return e;
    }

    diag_error(P->diags, "E0109", "syntax", t->span,
               "expected a value, variable, or expression",
               "unexpected token '%s' in expression", t->text);
    advance(P);
    Expr *err = (Expr *)arena_calloc(P->arena, 1, sizeof(Expr));
    err->kind = EXPR_INT;
    err->span = t->span;
    return err;
}

static Expr *parse_postfix(Parser *P) {
    Expr *e = parse_primary(P);
    for (;;) {
        if (match(P, TOK_DOT)) {
            const Token *f = peek(P);
            if (!check(P, TOK_IDENT)) {
                diag_error(P->diags, "E0110", "syntax", f->span,
                           "expected field or method name after '.'",
                           "expected identifier after '.'");
                break;
            }
            advance(P);
            if (match(P, TOK_LPAREN)) {
                Expr *args[32];
                size_t n = 0;
                if (!check(P, TOK_RPAREN)) {
                    do {
                        if (check(P, TOK_RPAREN)) break;
                        Expr *a = parse_expr(P);
                        if (n < 32) args[n++] = a;
                    } while (match(P, TOK_COMMA));
                }
                expect(P, TOK_RPAREN, "')'");
                Expr *mc = (Expr *)arena_calloc(P->arena, 1, sizeof(Expr));
                mc->kind = EXPR_METHOD_CALL;
                mc->span = f->span;
                mc->as.mcall.recv = e;
                mc->as.mcall.method = f->text;
                mc->as.mcall.fn_idx = -1;
                mc->as.mcall.count = n;
                mc->as.mcall.args = (Expr **)arena_calloc(P->arena, n ? n : 1, sizeof(Expr *));
                if (n > 0) memcpy(mc->as.mcall.args, args, n * sizeof(Expr *));
                e = mc;
            } else {
                Expr *fe = (Expr *)arena_calloc(P->arena, 1, sizeof(Expr));
                fe->kind = EXPR_FIELD;
                fe->span = f->span;
                fe->as.field.obj = e;
                fe->as.field.field = f->text;
                fe->as.field.field_idx = -1;
                e = fe;
            }
        } else if (match(P, TOK_LBRACKET)) {
            Span sp = peek(P)->span;
            Expr *idx = parse_expr(P);
            expect(P, TOK_RBRACKET, "']'");
            Expr *ie = (Expr *)arena_calloc(P->arena, 1, sizeof(Expr));
            ie->kind = EXPR_INDEX;
            ie->span = sp;
            ie->as.index.obj = e;
            ie->as.index.index = idx;
            e = ie;
        } else if (match(P, TOK_AS)) {
            Span sp = peek(P)->span;
            Type *ty = parse_type(P);
            Expr *ce = (Expr *)arena_calloc(P->arena, 1, sizeof(Expr));
            ce->kind = EXPR_CAST;
            ce->span = sp;
            ce->as.cast.expr = e;
            ce->as.cast.target_type = ty;
            e = ce;
        } else {
            break;
        }
    }
    return e;
}

static Expr *parse_unary(Parser *P) {
    if (check(P, TOK_MINUS) || check(P, TOK_NOT) || check(P, TOK_TILDE)) {
        const Token *op = advance(P);
        Expr *sub = parse_unary(P);
        Expr *e = (Expr *)arena_calloc(P->arena, 1, sizeof(Expr));
        e->kind = EXPR_UNARY;
        e->span = op->span;
        e->as.unary.op = (op->kind == TOK_MINUS) ? UOP_NEG :
                         (op->kind == TOK_NOT) ? UOP_NOT : UOP_BITNOT;
        e->as.unary.operand = sub;
        return e;
    }
    return parse_postfix(P);
}

static Expr *parse_mul(Parser *P) {
    Expr *lhs = parse_unary(P);
    while (check(P, TOK_STAR) || check(P, TOK_SLASH) || check(P, TOK_PERCENT) || check(P, TOK_STAR_WRAP)) {
        const Token *op = advance(P);
        Expr *rhs = parse_unary(P);
        BinOp bo = (op->kind == TOK_STAR) ? BOP_MUL :
                   (op->kind == TOK_SLASH) ? BOP_DIV :
                   (op->kind == TOK_PERCENT) ? BOP_MOD : BOP_MUL_WRAP;
        lhs = make_binary(P, bo, lhs, rhs, op->span);
    }
    return lhs;
}

static Expr *parse_add(Parser *P) {
    Expr *lhs = parse_mul(P);
    while (check(P, TOK_PLUS) || check(P, TOK_MINUS) || check(P, TOK_PLUS_WRAP) || check(P, TOK_MINUS_WRAP)) {
        const Token *op = advance(P);
        Expr *rhs = parse_mul(P);
        BinOp bo = (op->kind == TOK_PLUS) ? BOP_ADD :
                   (op->kind == TOK_MINUS) ? BOP_SUB :
                   (op->kind == TOK_PLUS_WRAP) ? BOP_ADD_WRAP : BOP_SUB_WRAP;
        lhs = make_binary(P, bo, lhs, rhs, op->span);
    }
    return lhs;
}

static Expr *parse_bit(Parser *P) {
    Expr *lhs = parse_add(P);
    while (check(P, TOK_AMP) || check(P, TOK_PIPE) || check(P, TOK_CARET) ||
           check(P, TOK_SHL) || check(P, TOK_SHR)) {
        const Token *op = advance(P);
        Expr *rhs = parse_add(P);
        BinOp bo = (op->kind == TOK_AMP) ? BOP_BITAND :
                   (op->kind == TOK_PIPE) ? BOP_BITOR :
                   (op->kind == TOK_CARET) ? BOP_BITXOR :
                   (op->kind == TOK_SHL) ? BOP_SHL : BOP_SHR;
        lhs = make_binary(P, bo, lhs, rhs, op->span);
    }
    return lhs;
}

static Expr *parse_cmp(Parser *P) {
    Expr *lhs = parse_bit(P);
    while (check(P, TOK_EQEQ) || check(P, TOK_NEQ) || check(P, TOK_LT) ||
           check(P, TOK_LE) || check(P, TOK_GT) || check(P, TOK_GE)) {
        const Token *op = advance(P);
        Expr *rhs = parse_bit(P);
        BinOp bo = (op->kind == TOK_EQEQ) ? BOP_EQ :
                   (op->kind == TOK_NEQ) ? BOP_NE :
                   (op->kind == TOK_LT) ? BOP_LT :
                   (op->kind == TOK_LE) ? BOP_LE :
                   (op->kind == TOK_GT) ? BOP_GT : BOP_GE;
        lhs = make_binary(P, bo, lhs, rhs, op->span);
    }
    return lhs;
}

static Expr *parse_logic(Parser *P) {
    Expr *lhs = parse_cmp(P);
    while (check(P, TOK_AND) || check(P, TOK_OR)) {
        const Token *op = advance(P);
        Expr *rhs = parse_cmp(P);
        BinOp bo = (op->kind == TOK_AND) ? BOP_AND : BOP_OR;
        lhs = make_binary(P, bo, lhs, rhs, op->span);
    }
    return lhs;
}

static Expr *parse_expr(Parser *P) {
    return parse_logic(P);
}

/* =========================================================================
 * Statement & Block Parsing
 * ========================================================================= */

static Stmt *parse_stmt(Parser *P) {
    const Token *t = peek(P);

    if (match(P, TOK_GIVEN)) {
        Stmt *s = (Stmt *)arena_calloc(P->arena, 1, sizeof(Stmt));
        s->kind = STMT_GIVEN;
        s->span = t->span;
        s->as.contract.cond = parse_expr(P);
        return s;
    }
    if (match(P, TOK_ENSURE)) {
        Stmt *s = (Stmt *)arena_calloc(P->arena, 1, sizeof(Stmt));
        s->kind = STMT_ENSURE;
        s->span = t->span;
        s->as.contract.cond = parse_expr(P);
        return s;
    }
    if (match(P, TOK_RETURN)) {
        Stmt *s = (Stmt *)arena_calloc(P->arena, 1, sizeof(Stmt));
        s->kind = STMT_RETURN;
        s->span = t->span;
        if (!check(P, TOK_NEWLINE) && !check(P, TOK_RBRACE) && !check(P, TOK_EOF)) {
            s->as.ret.value = parse_expr(P);
        }
        return s;
    }
    if (match(P, TOK_BREAK)) {
        Stmt *s = (Stmt *)arena_calloc(P->arena, 1, sizeof(Stmt));
        s->kind = STMT_BREAK;
        s->span = t->span;
        return s;
    }
    if (match(P, TOK_CONTINUE)) {
        Stmt *s = (Stmt *)arena_calloc(P->arena, 1, sizeof(Stmt));
        s->kind = STMT_CONTINUE;
        s->span = t->span;
        return s;
    }
    if (match(P, TOK_IF)) {
        Stmt *s = (Stmt *)arena_calloc(P->arena, 1, sizeof(Stmt));
        s->kind = STMT_IF;
        s->span = t->span;
        s->as.if_stmt.cond = parse_expr(P);
        s->as.if_stmt.then_blk = parse_block(P);
        ElifBranch elifs[32];
        size_t ec = 0;
        for (;;) {
            size_t saved = P->pos;
            skip_newlines(P);
            if (match(P, TOK_ELIF)) {
                Span esp = peek(P)->span;
                Expr *c = parse_expr(P);
                Block *b = parse_block(P);
                if (ec < 32) {
                    elifs[ec].cond = c;
                    elifs[ec].body = b;
                    elifs[ec].span = esp;
                    ec++;
                }
            } else if (match(P, TOK_ELSE)) {
                s->as.if_stmt.else_blk = parse_block(P);
                break;
            } else {
                P->pos = saved;
                break;
            }
        }
        if (ec > 0) {
            s->as.if_stmt.elif_count = ec;
            s->as.if_stmt.elifs = (ElifBranch *)arena_calloc(P->arena, ec, sizeof(ElifBranch));
            memcpy(s->as.if_stmt.elifs, elifs, ec * sizeof(ElifBranch));
        }
        return s;
    }
    if (match(P, TOK_FOR)) {
        Stmt *s = (Stmt *)arena_calloc(P->arena, 1, sizeof(Stmt));
        s->span = t->span;
        if (check(P, TOK_LBRACE)) {
            s->kind = STMT_FOR_COND;
            s->as.for_cond.cond = NULL;
            s->as.for_cond.body = parse_block(P);
            return s;
        }
        /* Check `for ident in expr` or `for ident in a..b` */
        if (check(P, TOK_IDENT) && peek_n(P, 1)->kind == TOK_IN) {
            const Token *var = advance(P);
            advance(P); /* consume 'in' */
            Expr *first = parse_expr(P);
            if (match(P, TOK_DOTDOT)) {
                Expr *end = parse_expr(P);
                s->kind = STMT_FOR_RANGE;
                s->as.for_range.var_name = var->text;
                s->as.for_range.start = first;
                s->as.for_range.end = end;
                s->as.for_range.body = parse_block(P);
                s->as.for_range.var_slot = -1;
            } else {
                s->kind = STMT_FOR_IN;
                s->as.for_in.var_name = var->text;
                s->as.for_in.iter = first;
                s->as.for_in.body = parse_block(P);
                s->as.for_in.var_slot = -1;
            }
            return s;
        }
        s->kind = STMT_FOR_COND;
        s->as.for_cond.cond = parse_expr(P);
        s->as.for_cond.body = parse_block(P);
        return s;
    }
    if (match(P, TOK_ARENA)) {
        Stmt *s = (Stmt *)arena_calloc(P->arena, 1, sizeof(Stmt));
        s->kind = STMT_ARENA;
        s->span = t->span;
        s->as.arena_stmt.budget_bytes = 65536;
        if (check(P, TOK_INT_LIT)) {
            s->as.arena_stmt.budget_bytes = (uint64_t)advance(P)->int_val;
        }
        s->as.arena_stmt.body = parse_block(P);
        return s;
    }
    if (match(P, TOK_PARALLEL)) {
        Stmt *s = (Stmt *)arena_calloc(P->arena, 1, sizeof(Stmt));
        s->kind = STMT_PARALLEL;
        s->span = t->span;
        s->as.parallel_stmt.body = parse_block(P);
        return s;
    }

    /* Typed declaration: name: Type = expr */
    if (check(P, TOK_IDENT) && peek_n(P, 1)->kind == TOK_COLON) {
        const Token *id = advance(P);
        advance(P); /* ':' */
        Type *ty = parse_type(P);
        expect(P, TOK_EQ, "'='");
        Expr *val = parse_expr(P);
        Stmt *s = (Stmt *)arena_calloc(P->arena, 1, sizeof(Stmt));
        s->kind = STMT_ASSIGN;
        s->span = id->span;
        s->as.assign.name = id->text;
        s->as.assign.type_ann = ty;
        s->as.assign.value = val;
        s->as.assign.local_slot = -1;
        return s;
    }

    /* Simple or augmented assignment to identifier */
    if (check(P, TOK_IDENT) &&
        (peek_n(P, 1)->kind == TOK_EQ || peek_n(P, 1)->kind == TOK_PLUS_EQ ||
         peek_n(P, 1)->kind == TOK_MINUS_EQ || peek_n(P, 1)->kind == TOK_STAR_EQ)) {
        const Token *id = advance(P);
        const Token *op = advance(P);
        Expr *val = parse_expr(P);
        Stmt *s = (Stmt *)arena_calloc(P->arena, 1, sizeof(Stmt));
        s->span = id->span;
        if (op->kind == TOK_EQ) {
            s->kind = STMT_ASSIGN;
            s->as.assign.name = id->text;
            s->as.assign.value = val;
            s->as.assign.local_slot = -1;
        } else {
            s->kind = STMT_AUG_ASSIGN;
            s->as.aug.name = id->text;
            s->as.aug.op = (op->kind == TOK_PLUS_EQ) ? BOP_ADD :
                           (op->kind == TOK_MINUS_EQ) ? BOP_SUB : BOP_MUL;
            s->as.aug.value = val;
            s->as.aug.local_slot = -1;
            s->as.aug.field_idx = -1;
        }
        return s;
    }

    /* Expression, or field/index assignment */
    Expr *lhs = parse_expr(P);
    if (check(P, TOK_EQ) || check(P, TOK_PLUS_EQ) || check(P, TOK_MINUS_EQ) || check(P, TOK_STAR_EQ)) {
        const Token *op = advance(P);
        Expr *val = parse_expr(P);
        Stmt *s = (Stmt *)arena_calloc(P->arena, 1, sizeof(Stmt));
        s->span = op->span;
        if (lhs->kind == EXPR_FIELD) {
            s->kind = STMT_FIELD_ASSIGN;
            s->as.field_assign.obj = lhs->as.field.obj;
            s->as.field_assign.field = lhs->as.field.field;
            s->as.field_assign.field_idx = -1;
            s->as.field_assign.op = (op->kind == TOK_EQ) ? BOP_EQ :
                                    (op->kind == TOK_PLUS_EQ) ? BOP_ADD :
                                    (op->kind == TOK_MINUS_EQ) ? BOP_SUB : BOP_MUL;
            s->as.field_assign.value = val;
            return s;
        }
        if (lhs->kind == EXPR_INDEX && op->kind == TOK_EQ) {
            s->kind = STMT_INDEX_ASSIGN;
            s->as.index_assign.obj = lhs->as.index.obj;
            s->as.index_assign.index = lhs->as.index.index;
            s->as.index_assign.value = val;
            return s;
        }
        diag_error(P->diags, "E0111", "syntax", op->span,
                   "assign to a variable, record field, or sequence index",
                   "invalid assignment target");
    }

    Stmt *s = (Stmt *)arena_calloc(P->arena, 1, sizeof(Stmt));
    s->kind = STMT_EXPR;
    s->span = lhs->span;
    s->as.expr_stmt.expr = lhs;
    return s;
}

static Block *parse_block(Parser *P) {
    Span sp = peek(P)->span;
    expect(P, TOK_LBRACE, "'{'");
    size_t cap = 64, n = 0;
    Stmt **stmts = (Stmt **)arena_calloc(P->arena, cap, sizeof(Stmt *));
    skip_newlines(P);
    while (!check(P, TOK_RBRACE) && !check(P, TOK_EOF)) {
        Stmt *s = parse_stmt(P);
        if (n >= cap) {
            size_t ncap = cap * 2;
            Stmt **ns = (Stmt **)arena_calloc(P->arena, ncap, sizeof(Stmt *));
            memcpy(ns, stmts, n * sizeof(Stmt *));
            stmts = ns;
            cap = ncap;
        }
        stmts[n++] = s;
        if (!check(P, TOK_RBRACE) && !check(P, TOK_EOF)) {
            if (!match(P, TOK_NEWLINE)) {
                /* allow single-line `{ return limit }` */
                if (!check(P, TOK_RBRACE)) {
                    diag_error(P->diags, "E0112", "syntax", peek(P)->span,
                               "put each statement on its own line",
                               "expected newline or '}' after statement, found '%s'", peek(P)->text);
                    advance(P);
                }
            }
        }
        skip_newlines(P);
    }
    expect(P, TOK_RBRACE, "'}'");
    Block *b = (Block *)arena_calloc(P->arena, 1, sizeof(Block));
    b->span = sp;
    b->count = n;
    b->stmts = stmts;
    return b;
}

/* =========================================================================
 * Top-Level Declarations
 * ========================================================================= */

static FnDecl parse_fn(Parser *P, bool is_pure, int32_t owner_record, const char *rec_name) {
    FnDecl fn;
    memset(&fn, 0, sizeof(fn));
    fn.is_pure = is_pure;
    fn.is_method = (owner_record >= 0);
    fn.owner_record = owner_record;
    fn.span = peek(P)->span;
    expect(P, TOK_FN, "'fn'");

    if (check(P, TOK_IDENT)) {
        fn.name = advance(P)->text;
    } else {
        diag_error(P->diags, "E0113", "syntax", peek(P)->span,
                   "provide a function name after 'fn'", "expected function name");
        fn.name = "<anon>";
    }

    if (rec_name) {
        char buf[128];
        snprintf(buf, sizeof(buf), "%s.%s", rec_name, fn.name);
        fn.full_name = arena_strndup(P->arena, buf, strlen(buf));
    } else {
        fn.full_name = fn.name;
    }

    expect(P, TOK_LPAREN, "'('");
    Param params[32];
    size_t pc = 0;
    if (!check(P, TOK_RPAREN)) {
        do {
            if (check(P, TOK_RPAREN)) break;
            const Token *pn = peek(P);
            if (!check(P, TOK_IDENT)) {
                diag_error(P->diags, "E0114", "syntax", pn->span,
                           "write parameters as `name: Type`", "expected parameter name");
                break;
            }
            advance(P);
            expect(P, TOK_COLON, "':'");
            Type *pty = parse_type(P);
            if (pc < 32) {
                params[pc].name = pn->text;
                params[pc].type = pty;
                params[pc].span = pn->span;
                params[pc].local_slot = -1;
                pc++;
            }
        } while (match(P, TOK_COMMA));
    }
    expect(P, TOK_RPAREN, "')'");

    fn.param_count = pc;
    fn.params = (Param *)arena_calloc(P->arena, pc ? pc : 1, sizeof(Param));
    if (pc > 0) memcpy(fn.params, params, pc * sizeof(Param));

    if (!check(P, TOK_LBRACE)) {
        fn.ret_type = parse_type(P);
    } else {
        fn.ret_type = type_make_prim(P->arena, TY_VOID);
    }

    fn.body = parse_block(P);
    return fn;
}

bool parse_program(Arena *arena, DiagList *diags, const char *file,
                   const TokenList *tokens, Program *out) {
    memset(out, 0, sizeof(*out));
    out->file = file;

    Parser P;
    memset(&P, 0, sizeof(P));
    P.arena = arena;
    P.diags = diags;
    P.file = file;
    P.toks = tokens->items;
    P.count = tokens->count;

    AllowDecl allows[32]; size_t allow_c = 0;
    RecordDecl recs[64];  size_t rec_c = 0;
    FnDecl fns[512];      size_t fn_c = 0;
    ExampleDecl exs[64];  size_t ex_c = 0;

    skip_newlines(&P);
    while (!check(&P, TOK_EOF)) {
        if (match(&P, TOK_ALLOW)) {
            Span sp = peek(&P)->span;
            char namebuf[64] = {0};
            if (check(&P, TOK_IDENT)) {
                const Token *p1 = advance(&P);
                snprintf(namebuf, sizeof(namebuf), "%s", p1->text);
                if (match(&P, TOK_DOT) && check(&P, TOK_IDENT)) {
                    const Token *p2 = advance(&P);
                    snprintf(namebuf, sizeof(namebuf), "%s.%s", p1->text, p2->text);
                }
            }
            EffectMask eff = effect_from_name(namebuf);
            if (eff == EFF_NONE) {
                diag_error(diags, "E0403", "effect", sp,
                           "valid permissions: stdout, stderr, stdin, fs.read, fs.write, alloc, clock, net, env, proc",
                           "unknown permission '%s' in allow declaration", namebuf);
            }
            AllowDecl ad;
            memset(&ad, 0, sizeof(ad));
            ad.effect = eff;
            ad.name = arena_strndup(arena, namebuf, strlen(namebuf));
            ad.span = sp;
            if (check(&P, TOK_STR_LIT)) {
                ad.scope_path = advance(&P)->text;
            } else if (check(&P, TOK_INT_LIT)) {
                ad.budget_bytes = (uint64_t)advance(&P)->int_val;
                if (eff == EFF_ALLOC) out->alloc_budget = ad.budget_bytes;
            }
            out->allowed_mask |= eff;
            if (allow_c < 32) allows[allow_c++] = ad;
        } else if (match(&P, TOK_RECORD)) {
            Span sp = peek(&P)->span;
            const char *rname = "<anon>";
            if (check(&P, TOK_IDENT)) rname = advance(&P)->text;
            else diag_error(diags, "E0115", "syntax", sp, "provide a record name", "expected record name");

            int32_t rec_idx = (int32_t)rec_c;
            expect(&P, TOK_LBRACE, "'{'");
            RecordField fields[64]; size_t fc = 0;
            Expr *checks[32];       size_t cc = 0;
            int32_t methods[32];    size_t mc = 0;

            skip_newlines(&P);
            while (!check(&P, TOK_RBRACE) && !check(&P, TOK_EOF)) {
                if (match(&P, TOK_CHECK)) {
                    Expr *ce = parse_expr(&P);
                    if (cc < 32) checks[cc++] = ce;
                } else if (check(&P, TOK_FN) || check(&P, TOK_PURE)) {
                    bool mpure = match(&P, TOK_PURE);
                    FnDecl m = parse_fn(&P, mpure, rec_idx, rname);
                    if (fn_c < 512) {
                        if (mc < 32) methods[mc++] = (int32_t)fn_c;
                        fns[fn_c++] = m;
                    }
                } else if (check(&P, TOK_IDENT)) {
                    const Token *fn = advance(&P);
                    RecordField rf;
                    memset(&rf, 0, sizeof(rf));
                    rf.name = fn->text;
                    rf.span = fn->span;
                    rf.decl_index = (uint32_t)fc;
                    if (match(&P, TOK_COLON)) {
                        rf.type = parse_type(&P);
                    }
                    if (match(&P, TOK_EQ)) {
                        rf.default_val = parse_expr(&P);
                    }
                    if (!rf.type && !rf.default_val) {
                        diag_error(diags, "E0116", "syntax", fn->span,
                                   "specify a type or default value, e.g. `count = 0` or `port: 1024..65535 = 8080`",
                                   "field '%s' needs either a type annotation or default value", fn->text);
                    }
                    if (fc < 64) fields[fc++] = rf;
                } else {
                    diag_error(diags, "E0117", "syntax", peek(&P)->span,
                               "expected field, `check`, or `fn` inside record",
                               "unexpected token '%s' in record '%s'", peek(&P)->text, rname);
                    advance(&P);
                }
                skip_newlines(&P);
            }
            expect(&P, TOK_RBRACE, "'}'");

            RecordDecl rd;
            memset(&rd, 0, sizeof(rd));
            rd.name = rname;
            rd.span = sp;
            rd.field_count = fc;
            rd.fields = (RecordField *)arena_calloc(arena, fc ? fc : 1, sizeof(RecordField));
            if (fc > 0) memcpy(rd.fields, fields, fc * sizeof(RecordField));
            rd.check_count = cc;
            rd.checks = (Expr **)arena_calloc(arena, cc ? cc : 1, sizeof(Expr *));
            if (cc > 0) memcpy(rd.checks, checks, cc * sizeof(Expr *));
            rd.method_count = mc;
            rd.method_indices = (int32_t *)arena_calloc(arena, mc ? mc : 1, sizeof(int32_t));
            if (mc > 0) memcpy(rd.method_indices, methods, mc * sizeof(int32_t));
            if (rec_c < 64) recs[rec_c++] = rd;
        } else if (check(&P, TOK_PURE) || check(&P, TOK_FN)) {
            bool fpure = match(&P, TOK_PURE);
            FnDecl fn = parse_fn(&P, fpure, -1, NULL);
            if (fn_c < 512) fns[fn_c++] = fn;
        } else if (match(&P, TOK_EXAMPLE)) {
            Span sp = peek(&P)->span;
            const char *ename = "example";
            if (check(&P, TOK_IDENT) || check(&P, TOK_STR_LIT)) {
                ename = advance(&P)->text;
            }
            expect(&P, TOK_LBRACE, "'{'");
            Expr *asserts[64];
            size_t ac = 0;
            skip_newlines(&P);
            while (!check(&P, TOK_RBRACE) && !check(&P, TOK_EOF)) {
                Expr *ae = parse_expr(&P);
                if (ac < 64) asserts[ac++] = ae;
                skip_newlines(&P);
            }
            expect(&P, TOK_RBRACE, "'}'");
            ExampleDecl ed;
            memset(&ed, 0, sizeof(ed));
            ed.name = ename;
            ed.span = sp;
            ed.count = ac;
            ed.assertions = (Expr **)arena_calloc(arena, ac ? ac : 1, sizeof(Expr *));
            if (ac > 0) memcpy(ed.assertions, asserts, ac * sizeof(Expr *));
            if (ex_c < 64) exs[ex_c++] = ed;
        } else if (match(&P, TOK_RUN)) {
            out->run_span = peek(&P)->span;
            out->run_block = parse_block(&P);
        } else {
            diag_error(diags, "E0118", "syntax", peek(&P)->span,
                       "top-level declarations: allow, record, fn, pure fn, example, run",
                       "unexpected token '%s' at top level", peek(&P)->text);
            advance(&P);
        }
        skip_newlines(&P);
    }

    out->allow_count = allow_c;
    out->allows = (AllowDecl *)arena_calloc(arena, allow_c ? allow_c : 1, sizeof(AllowDecl));
    if (allow_c > 0) memcpy(out->allows, allows, allow_c * sizeof(AllowDecl));

    out->record_count = rec_c;
    out->records = (RecordDecl *)arena_calloc(arena, rec_c ? rec_c : 1, sizeof(RecordDecl));
    if (rec_c > 0) memcpy(out->records, recs, rec_c * sizeof(RecordDecl));

    out->fn_count = fn_c;
    out->fns = (FnDecl *)arena_calloc(arena, fn_c ? fn_c : 1, sizeof(FnDecl));
    if (fn_c > 0) memcpy(out->fns, fns, fn_c * sizeof(FnDecl));

    out->example_count = ex_c;
    out->examples = (ExampleDecl *)arena_calloc(arena, ex_c ? ex_c : 1, sizeof(ExampleDecl));
    if (ex_c > 0) memcpy(out->examples, exs, ex_c * sizeof(ExampleDecl));

    return diags->error_count == 0;
}
