#include "neo.h"
#include <ctype.h>
#include <stdlib.h>
#include <string.h>

static void tok_push(Arena *a, TokenList *list, Token tok) {
    if (list->count >= list->cap) {
        size_t ncap = list->cap ? list->cap * 2 : 256;
        Token *nitems = (Token *)arena_calloc(a, ncap, sizeof(Token));
        if (list->items) memcpy(nitems, list->items, list->count * sizeof(Token));
        list->items = nitems;
        list->cap = ncap;
    }
    list->items[list->count++] = tok;
}

static TokenKind lookup_keyword(const char *s, size_t len) {
    struct { const char *kw; TokenKind kind; } table[] = {
        {"allow",    TOK_ALLOW},
        {"import",   TOK_IMPORT},
        {"pub",      TOK_PUB},
        {"pure",     TOK_PURE},
        {"record",   TOK_RECORD},
        {"enum",     TOK_ENUM},
        {"type",     TOK_TYPE},
        {"fn",       TOK_FN},
        {"run",      TOK_RUN},
        {"if",       TOK_IF},
        {"elif",     TOK_ELIF},
        {"else",     TOK_ELSE},
        {"for",      TOK_FOR},
        {"in",       TOK_IN},
        {"match",    TOK_MATCH},
        {"break",    TOK_BREAK},
        {"continue", TOK_CONTINUE},
        {"return",   TOK_RETURN},
        {"given",    TOK_GIVEN},
        {"ensure",   TOK_ENSURE},
        {"check",    TOK_CHECK},
        {"example",  TOK_EXAMPLE},
        {"arena",    TOK_ARENA},
        {"parallel", TOK_PARALLEL},
        {"and",      TOK_AND},
        {"or",       TOK_OR},
        {"not",      TOK_NOT},
        {"as",       TOK_AS},
        {"true",     TOK_TRUE},
        {"false",    TOK_FALSE},
        {"none",     TOK_NONE}
    };
    for (size_t i = 0; i < sizeof(table) / sizeof(table[0]); i++) {
        if (strlen(table[i].kw) == len && memcmp(table[i].kw, s, len) == 0) {
            return table[i].kind;
        }
    }
    return TOK_IDENT;
}

static bool is_continuation_tok(TokenKind k) {
    switch (k) {
        case TOK_NEWLINE: case TOK_COMMA: case TOK_LPAREN: case TOK_LBRACKET:
        case TOK_LBRACE: case TOK_PLUS: case TOK_MINUS: case TOK_STAR:
        case TOK_SLASH: case TOK_PERCENT: case TOK_AND: case TOK_OR:
        case TOK_EQ: case TOK_PLUS_EQ: case TOK_MINUS_EQ: case TOK_STAR_EQ:
        case TOK_EQEQ: case TOK_NEQ: case TOK_LT: case TOK_LE:
        case TOK_GT: case TOK_GE: case TOK_AMP: case TOK_PIPE:
        case TOK_CARET: case TOK_SHL: case TOK_SHR: case TOK_DOTDOT:
        case TOK_STR_PART:
            return true;
        default:
            return false;
    }
}

typedef struct Lexer {
    Arena *arena;
    DiagList *diags;
    const char *file;
    const char *src;
    size_t pos;
    uint32_t line;
    uint32_t col;
    int paren_depth;
    int bracket_depth;
    int interp_depth;
    int interp_braces[16];
    TokenList *out;
} Lexer;

static char cur(const Lexer *L) { return L->src[L->pos]; }
static char peek_at(const Lexer *L, size_t off) {
    size_t i = L->pos;
    for (size_t k = 0; k < off; k++) {
        if (L->src[i] == '\0') return '\0';
        i++;
    }
    return L->src[i];
}

static char advance(Lexer *L) {
    char c = L->src[L->pos];
    if (c == '\0') return '\0';
    L->pos++;
    if (c == '\n') {
        L->line++;
        L->col = 1;
    } else {
        L->col++;
    }
    return c;
}

static void scan_string_segment(Lexer *L, bool resuming_interp) {
    uint32_t start_line = L->line;
    uint32_t start_col = L->col;
    char *buf = (char *)arena_alloc(L->arena, 256);
    size_t cap = 256;
    size_t len = 0;

    while (cur(L) != '\0' && cur(L) != '"') {
        char c = cur(L);
        if (c == '\n') {
            Span sp = {L->file, start_line, start_col, L->col};
            diag_error(L->diags, "E0101", "syntax", sp,
                       "close the string literal with '\"' before the end of the line",
                       "unterminated string literal");
            return;
        }
        if (c == '{') {
            advance(L); /* consume '{' */
            if (L->interp_depth >= 16) {
                Span sp = {L->file, L->line, L->col, L->col + 1};
                diag_error(L->diags, "E0102", "syntax", sp,
                           "simplify nested string interpolation",
                           "string interpolation nesting limit exceeded");
                return;
            }
            buf[len] = '\0';
            Token t;
            memset(&t, 0, sizeof(t));
            t.kind = TOK_STR_PART;
            t.text = buf;
            t.len = (uint32_t)len;
            t.span = (Span){L->file, start_line, start_col, L->col};
            tok_push(L->arena, L->out, t);
            L->interp_braces[L->interp_depth++] = 0;
            return;
        }
        if (len + 2 >= cap) {
            size_t ncap = cap * 2;
            char *nbuf = (char *)arena_alloc(L->arena, ncap);
            memcpy(nbuf, buf, len);
            buf = nbuf;
            cap = ncap;
        }
        if (c == '\\') {
            advance(L);
            char esc = advance(L);
            switch (esc) {
                case 'n':  buf[len++] = '\n'; break;
                case 'r':  buf[len++] = '\r'; break;
                case 't':  buf[len++] = '\t'; break;
                case '\\': buf[len++] = '\\'; break;
                case '"':  buf[len++] = '"';  break;
                case '{':  buf[len++] = '{';  break;
                case '}':  buf[len++] = '}';  break;
                case '0':  buf[len++] = '\0'; break;
                default: {
                    Span sp = {L->file, L->line, L->col - 1, L->col};
                    diag_error(L->diags, "E0103", "syntax", sp,
                               "use valid escapes: \\n, \\t, \\r, \\\\, \\\", \\{, \\}",
                               "unknown escape sequence '\\%c'", esc);
                    buf[len++] = esc;
                    break;
                }
            }
        } else {
            buf[len++] = advance(L);
        }
    }

    if (cur(L) != '"') {
        Span sp = {L->file, start_line, start_col, L->col};
        diag_error(L->diags, "E0101", "syntax", sp,
                   "add closing '\"' to terminate the string",
                   "unterminated string literal");
        return;
    }
    advance(L); /* consume closing '"' */
    buf[len] = '\0';

    Token t;
    memset(&t, 0, sizeof(t));
    t.kind = resuming_interp ? TOK_STR_END : TOK_STR_LIT;
    t.text = buf;
    t.len = (uint32_t)len;
    t.span = (Span){L->file, start_line, start_col, L->col};
    tok_push(L->arena, L->out, t);
}

bool lex_source(Arena *arena, DiagList *diags, const char *file,
                const char *src, TokenList *out) {
    memset(out, 0, sizeof(*out));
    Lexer L;
    memset(&L, 0, sizeof(L));
    L.arena = arena;
    L.diags = diags;
    L.file = file;
    L.src = src;
    L.line = 1;
    L.col = 1;
    L.out = out;

    while (cur(&L) != '\0') {
        char c = cur(&L);

        /* Whitespace (horizontal) */
        if (c == ' ' || c == '\t' || c == '\r') {
            advance(&L);
            continue;
        }

        /* Comment (# ...) */
        if (c == '#') {
            while (cur(&L) != '\0' && cur(&L) != '\n') advance(&L);
            continue;
        }

        /* Newline */
        if (c == '\n') {
            uint32_t nl_line = L.line;
            uint32_t nl_col = L.col;
            advance(&L);
            if (L.paren_depth == 0 && L.bracket_depth == 0 && L.interp_depth == 0) {
                if (out->count > 0 && !is_continuation_tok(out->items[out->count - 1].kind)) {
                    Token t;
                    memset(&t, 0, sizeof(t));
                    t.kind = TOK_NEWLINE;
                    t.text = "\\n";
                    t.len = 1;
                    t.span = (Span){file, nl_line, nl_col, nl_col + 1};
                    tok_push(arena, out, t);
                }
            }
            continue;
        }

        uint32_t start_line = L.line;
        uint32_t start_col = L.col;

        /* String literal (with optional {expr} interpolation) */
        if (c == '"') {
            advance(&L);
            scan_string_segment(&L, false);
            continue;
        }

        /* Closing '}' of string interpolation */
        if (c == '}' && L.interp_depth > 0 && L.interp_braces[L.interp_depth - 1] == 0) {
            advance(&L);
            L.interp_depth--;
            scan_string_segment(&L, true);
            continue;
        }

        /* Numbers */
        if (isdigit((unsigned char)c)) {
            size_t start_pos = L.pos;
            bool is_float = false;
            int base = 10;

            if (c == '0' && (peek_at(&L, 1) == 'x' || peek_at(&L, 1) == 'X')) {
                base = 16;
                advance(&L); advance(&L);
                while (isxdigit((unsigned char)cur(&L)) || cur(&L) == '_') advance(&L);
            } else if (c == '0' && (peek_at(&L, 1) == 'b' || peek_at(&L, 1) == 'B')) {
                base = 2;
                advance(&L); advance(&L);
                while (cur(&L) == '0' || cur(&L) == '1' || cur(&L) == '_') advance(&L);
            } else if (c == '0' && (peek_at(&L, 1) == 'o' || peek_at(&L, 1) == 'O')) {
                base = 8;
                advance(&L); advance(&L);
                while ((cur(&L) >= '0' && cur(&L) <= '7') || cur(&L) == '_') advance(&L);
            } else {
                while (isdigit((unsigned char)cur(&L)) || cur(&L) == '_') advance(&L);
                /* Check float dot, being careful NOT to consume '..' range operator */
                if (cur(&L) == '.' && peek_at(&L, 1) != '.' && isdigit((unsigned char)peek_at(&L, 1))) {
                    is_float = true;
                    advance(&L);
                    while (isdigit((unsigned char)cur(&L)) || cur(&L) == '_') advance(&L);
                }
                if (cur(&L) == 'e' || cur(&L) == 'E') {
                    is_float = true;
                    advance(&L);
                    if (cur(&L) == '+' || cur(&L) == '-') advance(&L);
                    while (isdigit((unsigned char)cur(&L)) || cur(&L) == '_') advance(&L);
                }
            }

            size_t num_len = L.pos - start_pos;
            char clean[128];
            size_t cl = 0;
            size_t skip = (base != 10) ? 2 : 0;
            for (size_t i = skip; i < num_len && cl + 1 < sizeof(clean); i++) {
                char ch = L.src[start_pos + i];
                if (ch != '_') clean[cl++] = ch;
            }
            clean[cl] = '\0';

            /* Check optional memory unit suffix: KB, MB, GB */
            uint64_t mult = 1;
            if (!is_float && base == 10) {
                if ((cur(&L) == 'K' || cur(&L) == 'k') && (peek_at(&L, 1) == 'B' || peek_at(&L, 1) == 'b') &&
                    !isalnum((unsigned char)peek_at(&L, 2))) {
                    mult = 1024ULL;
                    advance(&L); advance(&L);
                } else if ((cur(&L) == 'M' || cur(&L) == 'm') && (peek_at(&L, 1) == 'B' || peek_at(&L, 1) == 'b') &&
                           !isalnum((unsigned char)peek_at(&L, 2))) {
                    mult = 1024ULL * 1024ULL;
                    advance(&L); advance(&L);
                } else if ((cur(&L) == 'G' || cur(&L) == 'g') && (peek_at(&L, 1) == 'B' || peek_at(&L, 1) == 'b') &&
                           !isalnum((unsigned char)peek_at(&L, 2))) {
                    mult = 1024ULL * 1024ULL * 1024ULL;
                    advance(&L); advance(&L);
                }
            }

            Token t;
            memset(&t, 0, sizeof(t));
            t.text = arena_strndup(arena, L.src + start_pos, L.pos - start_pos);
            t.len = (uint32_t)(L.pos - start_pos);
            t.span = (Span){file, start_line, start_col, L.col};
            if (is_float) {
                t.kind = TOK_FLOAT_LIT;
                t.float_val = strtod(clean, NULL);
            } else {
                t.kind = TOK_INT_LIT;
                t.int_val = (int64_t)((uint64_t)strtoull(clean, NULL, base) * mult);
            }
            tok_push(arena, out, t);
            continue;
        }

        /* Identifiers & Keywords */
        if (isalpha((unsigned char)c) || c == '_') {
            size_t start_pos = L.pos;
            while (isalnum((unsigned char)cur(&L)) || cur(&L) == '_') advance(&L);
            size_t len = L.pos - start_pos;
            Token t;
            memset(&t, 0, sizeof(t));
            t.kind = lookup_keyword(L.src + start_pos, len);
            t.text = arena_strndup(arena, L.src + start_pos, len);
            t.len = (uint32_t)len;
            t.span = (Span){file, start_line, start_col, L.col};
            tok_push(arena, out, t);
            continue;
        }

        /* Two-character operators */
        char c2 = peek_at(&L, 1);
        TokenKind kind = TOK_EOF;
        int consumed = 0;

        if (c == '+' && c2 == '%') { kind = TOK_PLUS_WRAP; consumed = 2; }
        else if (c == '-' && c2 == '%') { kind = TOK_MINUS_WRAP; consumed = 2; }
        else if (c == '*' && c2 == '%') { kind = TOK_STAR_WRAP; consumed = 2; }
        else if (c == '+' && c2 == '=') { kind = TOK_PLUS_EQ; consumed = 2; }
        else if (c == '-' && c2 == '=') { kind = TOK_MINUS_EQ; consumed = 2; }
        else if (c == '*' && c2 == '=') { kind = TOK_STAR_EQ; consumed = 2; }
        else if (c == '=' && c2 == '=') { kind = TOK_EQEQ; consumed = 2; }
        else if (c == '!' && c2 == '=') { kind = TOK_NEQ; consumed = 2; }
        else if (c == '<' && c2 == '=') { kind = TOK_LE; consumed = 2; }
        else if (c == '>' && c2 == '=') { kind = TOK_GE; consumed = 2; }
        else if (c == '<' && c2 == '<') { kind = TOK_SHL; consumed = 2; }
        else if (c == '>' && c2 == '>') { kind = TOK_SHR; consumed = 2; }
        else if (c == '.' && c2 == '.') { kind = TOK_DOTDOT; consumed = 2; }
        else {
            consumed = 1;
            switch (c) {
                case '+': kind = TOK_PLUS; break;
                case '-': kind = TOK_MINUS; break;
                case '*': kind = TOK_STAR; break;
                case '/': kind = TOK_SLASH; break;
                case '%': kind = TOK_PERCENT; break;
                case '=': kind = TOK_EQ; break;
                case '<': kind = TOK_LT; break;
                case '>': kind = TOK_GT; break;
                case '&': kind = TOK_AMP; break;
                case '|': kind = TOK_PIPE; break;
                case '^': kind = TOK_CARET; break;
                case '~': kind = TOK_TILDE; break;
                case '.': kind = TOK_DOT; break;
                case ',': kind = TOK_COMMA; break;
                case ':': kind = TOK_COLON; break;
                case '?': kind = TOK_QUESTION; break;
                case '(': kind = TOK_LPAREN; L.paren_depth++; break;
                case ')': kind = TOK_RPAREN; if (L.paren_depth > 0) L.paren_depth--; break;
                case '[': kind = TOK_LBRACKET; L.bracket_depth++; break;
                case ']': kind = TOK_RBRACKET; if (L.bracket_depth > 0) L.bracket_depth--; break;
                case '{':
                    kind = TOK_LBRACE;
                    if (L.interp_depth > 0) L.interp_braces[L.interp_depth - 1]++;
                    break;
                case '}':
                    kind = TOK_RBRACE;
                    if (L.interp_depth > 0 && L.interp_braces[L.interp_depth - 1] > 0) {
                        L.interp_braces[L.interp_depth - 1]--;
                    }
                    break;
                default: {
                    Span sp = {file, start_line, start_col, start_col + 1};
                    diag_error(diags, "E0104", "syntax", sp,
                               "remove or replace the unexpected character",
                               "unexpected character '%c'", c);
                    advance(&L);
                    continue;
                }
            }
        }

        size_t start_pos = L.pos;
        for (int i = 0; i < consumed; i++) advance(&L);
        Token t;
        memset(&t, 0, sizeof(t));
        t.kind = kind;
        t.text = arena_strndup(arena, L.src + start_pos, (size_t)consumed);
        t.len = (uint32_t)consumed;
        t.span = (Span){file, start_line, start_col, L.col};
        tok_push(arena, out, t);
    }

    Token eof;
    memset(&eof, 0, sizeof(eof));
    eof.kind = TOK_EOF;
    eof.text = "";
    eof.span = (Span){file, L.line, L.col, L.col};
    tok_push(arena, out, eof);
    return diags->error_count == 0;
}
