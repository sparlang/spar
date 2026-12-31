#ifndef NEO_H
#define NEO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/* =========================================================================
 * 1. Arena Allocator & String Interner
 * ========================================================================= */

typedef struct ArenaSlab {
    struct ArenaSlab *next;
    size_t cap;
    size_t used;
    uint8_t data[];
} ArenaSlab;

typedef struct Arena {
    ArenaSlab *head;
    size_t total_allocated;
} Arena;

void arena_init(Arena *a);
void *arena_alloc(Arena *a, size_t size);
void *arena_calloc(Arena *a, size_t count, size_t size);
char *arena_strndup(Arena *a, const char *s, size_t len);
void arena_free(Arena *a);

typedef struct InternEntry {
    const char *str;
    uint32_t len;
    uint32_t hash;
    uint32_t id;
} InternEntry;

typedef struct Interner {
    Arena *arena;
    InternEntry *buckets;
    uint32_t cap;
    uint32_t count;
    const char **by_id;
    uint32_t by_id_cap;
} Interner;

void interner_init(Interner *in, Arena *a);
uint32_t intern_str(Interner *in, const char *s, size_t len);
uint32_t intern_cstr(Interner *in, const char *s);
const char *intern_get(const Interner *in, uint32_t id);

/* =========================================================================
 * 2. Source Spans & Structured Diagnostics (--diag=human / --diag=json)
 * ========================================================================= */

typedef struct Span {
    const char *file;
    uint32_t line;
    uint32_t col;
    uint32_t end_col;
} Span;

typedef struct Diag {
    const char *code;
    const char *severity;
    const char *category;
    Span span;
    const char *message;
    const char *fix_hint;
} Diag;

typedef struct DiagList {
    Arena *arena;
    Diag *items;
    size_t count;
    size_t cap;
    size_t error_count;
} DiagList;

void diag_init(DiagList *dl, Arena *a);
void diag_error(DiagList *dl, const char *code, const char *category,
                Span span, const char *fix_hint, const char *fmt, ...);
void diag_print_human(const DiagList *dl, const char *src, FILE *out);
void diag_print_json(const DiagList *dl, FILE *out);

/* =========================================================================
 * 3. Effects & Capabilities
 * ========================================================================= */

typedef uint32_t EffectMask;

enum {
    EFF_NONE     = 0,
    EFF_STDOUT   = 1u << 0,
    EFF_STDERR   = 1u << 1,
    EFF_STDIN    = 1u << 2,
    EFF_FS_READ  = 1u << 3,
    EFF_FS_WRITE = 1u << 4,
    EFF_ALLOC    = 1u << 5,
    EFF_CLOCK    = 1u << 6,
    EFF_NET      = 1u << 7,
    EFF_ENV      = 1u << 8,
    EFF_PROC     = 1u << 9
};

const char *effect_name(EffectMask single_bit);
EffectMask effect_from_name(const char *name);
void effect_format_list(EffectMask mask, char *buf, size_t buf_sz);

/* =========================================================================
 * 4. Lexer Tokens
 * ========================================================================= */

typedef enum TokenKind {
    TOK_EOF = 0,
    TOK_NEWLINE,
    TOK_IDENT,
    TOK_INT_LIT,
    TOK_FLOAT_LIT,
    TOK_STR_LIT,
    TOK_STR_PART,   /* text chunk before { in interpolated string */
    TOK_STR_END,    /* final text chunk after } in interpolated string */

    /* Keywords */
    TOK_ALLOW,
    TOK_IMPORT,
    TOK_PUB,
    TOK_PURE,
    TOK_RECORD,
    TOK_ENUM,
    TOK_TYPE,
    TOK_FN,
    TOK_RUN,
    TOK_IF,
    TOK_ELIF,
    TOK_ELSE,
    TOK_FOR,
    TOK_IN,
    TOK_MATCH,
    TOK_BREAK,
    TOK_CONTINUE,
    TOK_RETURN,
    TOK_GIVEN,
    TOK_ENSURE,
    TOK_CHECK,
    TOK_EXAMPLE,
    TOK_ARENA,
    TOK_PARALLEL,
    TOK_AND,
    TOK_OR,
    TOK_NOT,
    TOK_AS,
    TOK_TRUE,
    TOK_FALSE,
    TOK_NONE,

    /* Operators & Punctuation */
    TOK_PLUS,       /* + */
    TOK_MINUS,      /* - */
    TOK_STAR,       /* * */
    TOK_SLASH,      /* / */
    TOK_PERCENT,    /* % */
    TOK_PLUS_WRAP,  /* +% */
    TOK_MINUS_WRAP, /* -% */
    TOK_STAR_WRAP,  /* *% */
    TOK_EQ,         /* = */
    TOK_PLUS_EQ,    /* += */
    TOK_MINUS_EQ,   /* -= */
    TOK_STAR_EQ,    /* *= */
    TOK_EQEQ,       /* == */
    TOK_NEQ,        /* != */
    TOK_LT,         /* < */
    TOK_LE,         /* <= */
    TOK_GT,         /* > */
    TOK_GE,         /* >= */
    TOK_AMP,        /* & */
    TOK_PIPE,       /* | */
    TOK_CARET,      /* ^ */
    TOK_TILDE,      /* ~ */
    TOK_SHL,        /* << */
    TOK_SHR,        /* >> */
    TOK_DOTDOT,     /* .. */
    TOK_DOT,        /* . */
    TOK_COMMA,      /* , */
    TOK_COLON,      /* : */
    TOK_QUESTION,   /* ? */
    TOK_LPAREN,     /* ( */
    TOK_RPAREN,     /* ) */
    TOK_LBRACKET,   /* [ */
    TOK_RBRACKET,   /* ] */
    TOK_LBRACE,     /* { */
    TOK_RBRACE      /* } */
} TokenKind;

typedef struct Token {
    TokenKind kind;
    const char *text;
    uint32_t len;
    int64_t int_val;
    double float_val;
    Span span;
} Token;

typedef struct TokenList {
    Token *items;
    size_t count;
    size_t cap;
} TokenList;

bool lex_source(Arena *arena, DiagList *diags, const char *file,
                const char *src, TokenList *out);

/* =========================================================================
 * 5. Type System (Logical Types + Compiler-Chosen Physical Layouts)
 * ========================================================================= */

typedef enum TypeKind {
    TY_VOID = 0,
    TY_INT,
    TY_RANGE_INT,   /* lo..hi — auto-packed to 1/2/4/8 bytes */
    TY_FLOAT,
    TY_BOOL,
    TY_STR,
    TY_BYTES,
    TY_SEQ,         /* unified [T] */
    TY_MAP,         /* unified {K: V} */
    TY_OPT,         /* T? */
    TY_RECORD,
    TY_ERROR
} TypeKind;

typedef enum SeqRepr {
    SEQ_ZERO_COPY_VIEW = 0,
    SEQ_STACK_INLINE,
    SEQ_ARENA_BUF
} SeqRepr;

typedef struct Type Type;
struct Type {
    TypeKind kind;
    int64_t range_lo;
    int64_t range_hi;
    uint32_t phys_bytes;   /* compiler-chosen storage size */
    uint32_t phys_align;   /* compiler-chosen alignment */
    bool phys_signed;
    Type *elem;            /* for TY_SEQ, TY_OPT, TY_MAP (val) */
    Type *key;             /* for TY_MAP */
    SeqRepr seq_repr;      /* for TY_SEQ */
    int32_t static_len;    /* >=0 for stack-inline known-length seq */
    const char *record_name;
    int32_t record_idx;
};

Type *type_make_prim(Arena *a, TypeKind kind);
Type *type_make_range(Arena *a, int64_t lo, int64_t hi);
Type *type_make_seq(Arena *a, Type *elem);
Type *type_make_map(Arena *a, Type *key, Type *val);
Type *type_make_opt(Arena *a, Type *inner);
Type *type_make_record_ref(Arena *a, const char *name);
bool type_equals(const Type *a, const Type *b);
bool type_is_int_like(const Type *t);
void type_format(const Type *t, char *buf, size_t sz);

/* =========================================================================
 * 6. AST
 * ========================================================================= */

typedef enum UnaryOp {
    UOP_NEG,
    UOP_NOT,
    UOP_BITNOT
} UnaryOp;

typedef enum BinOp {
    BOP_ADD, BOP_SUB, BOP_MUL, BOP_DIV, BOP_MOD,
    BOP_ADD_WRAP, BOP_SUB_WRAP, BOP_MUL_WRAP,
    BOP_EQ, BOP_NE, BOP_LT, BOP_LE, BOP_GT, BOP_GE,
    BOP_AND, BOP_OR,
    BOP_BITAND, BOP_BITOR, BOP_BITXOR, BOP_SHL, BOP_SHR,
    BOP_OR_FALLBACK
} BinOp;

typedef enum ExprKind {
    EXPR_INT,
    EXPR_FLOAT,
    EXPR_BOOL,
    EXPR_STR,
    EXPR_NONE,
    EXPR_IDENT,
    EXPR_INTERP,
    EXPR_SEQ_LIT,
    EXPR_MAP_LIT,
    EXPR_RECORD_LIT,
    EXPR_UNARY,
    EXPR_BINARY,
    EXPR_CALL,
    EXPR_METHOD_CALL,
    EXPR_FIELD,
    EXPR_INDEX,
    EXPR_CAST
} ExprKind;

typedef struct Expr Expr;
typedef struct Stmt Stmt;

typedef struct NamedArg {
    const char *name; /* NULL if positional */
    Expr *value;
    Span span;
} NamedArg;

struct Expr {
    ExprKind kind;
    Span span;
    Type *type;        /* filled by sema */
    bool parenthesized;/* for mixed-precedence enforcement */
    bool has_interval;
    int64_t iv_min;
    int64_t iv_max;

    union {
        int64_t int_val;
        double float_val;
        bool bool_val;
        struct { const char *data; uint32_t len; } str_val;
        struct { const char *name; int32_t local_slot; bool is_self_field; int32_t field_idx; } ident;
        struct { Expr **parts; size_t count; } interp;
        struct { Expr **elems; size_t count; } seq_lit;
        struct { Expr **keys; Expr **vals; size_t count; } map_lit;
        struct { const char *rec_name; int32_t rec_idx; NamedArg *args; size_t count; } rec_lit;
        struct { UnaryOp op; Expr *operand; } unary;
        struct { BinOp op; Expr *lhs; Expr *rhs; bool overflow_proven_safe; } binary;
        struct { const char *callee; int32_t fn_idx; Expr **args; size_t count; } call;
        struct { Expr *recv; const char *method; int32_t fn_idx; Expr **args; size_t count; } mcall;
        struct { Expr *obj; const char *field; int32_t field_idx; } field;
        struct { Expr *obj; Expr *index; bool bounds_proven_safe; } index;
        struct { Expr *expr; Type *target_type; } cast;
    } as;
};

typedef enum StmtKind {
    STMT_ASSIGN,
    STMT_AUG_ASSIGN,
    STMT_FIELD_ASSIGN,
    STMT_INDEX_ASSIGN,
    STMT_IF,
    STMT_FOR_IN,
    STMT_FOR_RANGE,
    STMT_FOR_COND,
    STMT_BREAK,
    STMT_CONTINUE,
    STMT_RETURN,
    STMT_GIVEN,
    STMT_ENSURE,
    STMT_ARENA,
    STMT_PARALLEL,
    STMT_EXPR
} StmtKind;

typedef struct Block {
    Stmt **stmts;
    size_t count;
    Span span;
} Block;

typedef struct ElifBranch {
    Expr *cond;
    Block *body;
    Span span;
} ElifBranch;

struct Stmt {
    StmtKind kind;
    Span span;
    union {
        struct {
            const char *name;
            Type *type_ann;
            Expr *value;
            bool is_new_var;
            bool range_proven_safe;
            int32_t local_slot;
        } assign;
        struct {
            const char *name;
            BinOp op; /* BOP_ADD, BOP_SUB, BOP_MUL */
            Expr *value;
            int32_t local_slot;
            bool is_self_field;
            int32_t field_idx;
            bool range_proven_safe;
        } aug;
        struct {
            Expr *obj;
            const char *field;
            int32_t field_idx;
            BinOp op; /* BOP_EQ means simple =, else ADD/SUB/MUL */
            Expr *value;
            bool range_proven_safe;
        } field_assign;
        struct {
            Expr *obj;
            Expr *index;
            Expr *value;
            bool bounds_proven_safe;
        } index_assign;
        struct {
            Expr *cond;
            Block *then_blk;
            ElifBranch *elifs;
            size_t elif_count;
            Block *else_blk;
        } if_stmt;
        struct {
            const char *var_name;
            Expr *iter;
            Block *body;
            int32_t var_slot;
        } for_in;
        struct {
            const char *var_name;
            Expr *start;
            Expr *end;
            Block *body;
            int32_t var_slot;
        } for_range;
        struct {
            Expr *cond; /* NULL for infinite loop */
            Block *body;
        } for_cond;
        struct {
            Expr *value; /* NULL for void return */
        } ret;
        struct {
            Expr *cond;
            bool statically_proven;
        } contract;
        struct {
            uint64_t budget_bytes;
            Block *body;
        } arena_stmt;
        struct {
            Block *body;
        } parallel_stmt;
        struct {
            Expr *expr;
        } expr_stmt;
    } as;
};

typedef struct Param {
    const char *name;
    Type *type;
    Span span;
    int32_t local_slot;
} Param;

typedef struct FnDecl {
    const char *name;
    const char *full_name; /* e.g. "Stats.add" for methods */
    bool is_pure;
    bool is_method;
    bool is_mutating;      /* inferred by sema for record methods */
    int32_t owner_record;  /* -1 if free function */
    Param *params;
    size_t param_count;
    Type *ret_type;
    Block *body;
    Span span;

    /* Computed by sema */
    EffectMask inferred_effects;
    uint32_t num_locals;
    uint32_t proven_checks;
    uint32_t runtime_checks;
} FnDecl;

typedef struct RecordField {
    const char *name;
    Type *type;
    Expr *default_val;
    Span span;

    /* Compiler-chosen auto-packed physical layout */
    uint32_t phys_offset;
    uint32_t phys_size;
    uint32_t phys_align;
    uint32_t decl_index;
} RecordField;

typedef struct RecordDecl {
    const char *name;
    RecordField *fields;
    size_t field_count;
    Expr **checks;
    size_t check_count;
    int32_t *method_indices;
    size_t method_count;
    Span span;

    /* Layout stats computed by sema */
    uint32_t packed_size;
    uint32_t packed_align;
    uint32_t naive_size; /* if every field were unoptimized 8B */
} RecordDecl;

typedef struct AllowDecl {
    EffectMask effect;
    const char *name;
    const char *scope_path; /* optional path for fs.read/write */
    uint64_t budget_bytes;  /* optional memory budget for alloc */
    Span span;
} AllowDecl;

typedef struct ExampleDecl {
    const char *name;
    Expr **assertions;
    size_t count;
    Span span;
} ExampleDecl;

typedef struct Program {
    const char *file;
    AllowDecl *allows;
    size_t allow_count;
    EffectMask allowed_mask;
    uint64_t alloc_budget;

    RecordDecl *records;
    size_t record_count;

    FnDecl *fns;
    size_t fn_count;

    ExampleDecl *examples;
    size_t example_count;

    Block *run_block;
    EffectMask run_effects;
    uint32_t run_num_locals;
    Span run_span;

    /* Global verification counters */
    uint32_t total_proven_checks;
    uint32_t total_runtime_checks;
} Program;

bool parse_program(Arena *arena, DiagList *diags, const char *file,
                   const TokenList *tokens, Program *out);

/* =========================================================================
 * 7. Semantic Analysis, Layout, Effects, Safety & Introspection
 * ========================================================================= */

bool sema_analyze(Arena *arena, DiagList *diags, Program *prog);
void inspect_print_human(const Program *prog, FILE *out);
void inspect_print_json(const Program *prog, FILE *out);

/* =========================================================================
 * 8. NeoIR (Compact Three-Address SSA-Style IR + .ncir Binary Format)
 * ========================================================================= */

typedef enum IrOp {
    IR_NOP = 0,
    IR_CONST_INT,
    IR_CONST_FLOAT,
    IR_CONST_STR,      /* dst = string pool idx */
    IR_COPY,
    IR_ADD_CHK,
    IR_SUB_CHK,
    IR_MUL_CHK,
    IR_DIV_CHK,
    IR_MOD_CHK,
    IR_ADD_WRAP,
    IR_SUB_WRAP,
    IR_MUL_WRAP,
    IR_FADD,
    IR_FSUB,
    IR_FMUL,
    IR_FDIV,
    IR_INT_TO_FLOAT,
    IR_FLOAT_TO_INT,
    IR_NEG,
    IR_FNEG,
    IR_NOT,
    IR_BITNOT,
    IR_BITAND,
    IR_BITOR,
    IR_BITXOR,
    IR_SHL,
    IR_SHR,
    IR_CMP_EQ,
    IR_CMP_NE,
    IR_CMP_LT,
    IR_CMP_LE,
    IR_CMP_GT,
    IR_CMP_GE,
    IR_FCMP_EQ,
    IR_FCMP_NE,
    IR_FCMP_LT,
    IR_FCMP_LE,
    IR_FCMP_GT,
    IR_FCMP_GE,
    IR_ALLOCA_SEQ,     /* dst = stack ptr for seq of len a (elem size b) */
    IR_ALLOCA_REC,     /* dst = stack ptr for record of size a */
    IR_LOAD_MEM,       /* dst = *(src1 + imm) of size a (1/2/4/8), signed b */
    IR_STORE_MEM,      /* *(src1 + imm) = src2 of size a */
    IR_SEQ_GET,        /* dst = seq[idx] (bounds check if flags != 0) */
    IR_SEQ_SET,        /* seq[idx] = val (bounds check if flags != 0) */
    IR_SEQ_LEN,        /* dst = seq.len */
    IR_CALL,           /* dst = call fn_idx(args...) */
    IR_PRINT_STR,      /* write str lit/slice to stdout */
    IR_PRINT_INT,      /* write int to stdout */
    IR_PRINT_BOOL,     /* write bool to stdout */
    IR_PRINT_FLOAT,    /* write float to stdout */
    IR_PRINT_NL,       /* write '\n' to stdout */
    IR_CLOCK_NS,       /* dst = monotonic clock ns */
    IR_ARENA_ENTER,    /* dst = mmap(budget) */
    IR_ARENA_EXIT,     /* munmap(ptr, budget) */
    IR_ARG_COUNT,      /* dst = argc */
    IR_ARG_AT,         /* dst = str(argv[src1]) */
    IR_BYTES_NEW,      /* dst = bytes_new(src1 cap) */
    IR_BYTES_GET,      /* dst = byte at src1[src2] (works on bytes & str) */
    IR_BYTES_SET,      /* src1[src2] = dst (val in dst) */
    IR_BYTES_PUSH,     /* push byte src2 onto bytes src1 */
    IR_INTS_NEW,       /* dst = ints_new(src1 len) */
    IR_FS_READ,        /* dst = fs_read(src1 path str) -> bytes */
    IR_FS_WRITE_EXEC,  /* dst = fs_write_exec(src1 path str, src2 bytes) -> int */
    IR_SYS_CORES,      /* dst = available Linux CPU cores (sched_getaffinity) */
    IR_SYS_RAM_MB,     /* dst = host RAM in MB (sysinfo) */
    IR_SEQ_SUM_AUTO,   /* dst = auto NEON SIMD + multi-core parallel sum(src1) */
    IR_RANGE_SUM_NEON, /* dst = NEON 4-wide wrapping sum of [src1..src2) */
    IR_PAR_MAP,        /* dst = parallel map(src1 seq, imm fn_idx) */
    IR_PAR_SPAWN,      /* dst = slot_ptr; spawn fn_idx=imm(src1, src2) on clone thread */
    IR_PAR_JOIN,       /* dst = wait & collect result from slot_ptr=src1 */
    IR_MAP_NEW,        /* dst = map_new(imm = key_is_str) */
    IR_MAP_GET,        /* dst = map_get(src1 map, src2 key) -> val or NONE_SENTINEL */
    IR_MAP_SET,        /* map_set(src1 map, src2 key, dst val) */
    IR_MAP_HAS,        /* dst = map_has(src1 map, src2 key) -> bool */
    IR_SEQ_NEW,        /* dst = seq_new(src1 cap) -> growable [int] */
    IR_SEQ_PUSH,       /* seq_push(src1 seq, src2 val) */
    IR_EXIT,           /* exit_group(src1) */
    IR_CHECK_RANGE,    /* trap 105 if src1 < lo || src1 > hi */
    IR_CHECK_COND,     /* trap `imm` (104=contract, 106=example) if src1 == 0 */
    IR_LABEL,          /* label id = imm */
    IR_JMP,            /* jump to label imm */
    IR_JZ,             /* if src1 == 0 jump to label imm */
    IR_JNZ,            /* if src1 != 0 jump to label imm */
    IR_RET             /* return src1 (or void if src1 < 0) */
} IrOp;

typedef struct IrInst {
    IrOp op;
    int32_t dst;
    int32_t src1;
    int32_t src2;
    int64_t imm;
    int64_t imm2;
    double fimm;
    uint32_t flags;
    int32_t *args;
    uint32_t arg_count;
} IrInst;

typedef struct IrFunc {
    const char *name;
    uint32_t param_count;
    uint32_t num_vregs;
    uint32_t stack_bytes;
    EffectMask effects;
    bool is_float_ret;
    bool is_test_entry;
    bool has_add_tco;  /* pure binary additive self-recursion (e.g. f(n-1)+f(n-2)) */
    int64_t tco_base_hi; /* base threshold n <= tco_base_hi -> return n */
    int64_t tco_step1;   /* e.g. 1 in f(n-1) */
    int64_t tco_step2;   /* e.g. 2 in f(n-2) */
    IrInst *insts;
    size_t inst_count;
    size_t inst_cap;
} IrFunc;

typedef struct IrStrEntry {
    const char *data;
    uint32_t len;
} IrStrEntry;

typedef struct IrModule {
    Arena *arena;
    IrFunc *funcs;
    size_t fn_count;
    int32_t entry_fn; /* index of _neo_run or _neo_test_main */
    IrStrEntry *strings;
    size_t str_count;
    size_t str_cap;
    EffectMask total_effects;
} IrModule;

bool ir_lower(Arena *arena, const Program *prog, bool test_mode, IrModule *out);
void ir_optimize(IrModule *mod);
void ir_print_human(const IrModule *mod, FILE *out);
bool ir_write_ncir(const IrModule *mod, const char *path, size_t *out_bytes);

/* =========================================================================
 * 9. Direct AArch64 Machine Code & Linux ELF64 Emitter
 * ========================================================================= */

typedef struct CodeBuf {
    uint8_t *data;
    size_t len;
    size_t cap;
} CodeBuf;

bool codegen_aarch64_elf(const IrModule *mod, const char *out_path,
                         bool sandbox, size_t *out_file_size);
bool codegen_x86_64_elf(const IrModule *mod, const char *out_path,
                        size_t *out_file_size);

#endif /* NEO_H */
