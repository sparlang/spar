#include "neo.h"
#include <stdarg.h>
#include <string.h>

void diag_init(DiagList *dl, Arena *a) {
    dl->arena = a;
    dl->items = NULL;
    dl->count = 0;
    dl->cap = 0;
    dl->error_count = 0;
}

void diag_error(DiagList *dl, const char *code, const char *category,
                Span span, const char *fix_hint, const char *fmt, ...) {
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);

    if (dl->count >= dl->cap) {
        size_t ncap = dl->cap ? dl->cap * 2 : 16;
        Diag *nitems = (Diag *)arena_calloc(dl->arena, ncap, sizeof(Diag));
        if (dl->items) memcpy(nitems, dl->items, dl->count * sizeof(Diag));
        dl->items = nitems;
        dl->cap = ncap;
    }
    Diag *d = &dl->items[dl->count++];
    d->code = code;
    d->severity = "error";
    d->category = category;
    d->span = span;
    d->message = arena_strndup(dl->arena, buf, strlen(buf));
    d->fix_hint = fix_hint ? arena_strndup(dl->arena, fix_hint, strlen(fix_hint)) : NULL;
    dl->error_count++;
}

static void print_source_line(const char *src, uint32_t line, uint32_t col,
                              uint32_t end_col, FILE *out) {
    if (!src || line == 0) return;
    uint32_t cur = 1;
    const char *p = src;
    while (*p && cur < line) {
        if (*p == '\n') cur++;
        p++;
    }
    if (cur != line) return;
    const char *eol = p;
    while (*eol && *eol != '\n') eol++;
    fprintf(out, "  %4u | %.*s\n", line, (int)(eol - p), p);
    fprintf(out, "       | ");
    uint32_t c = col > 0 ? col - 1 : 0;
    for (uint32_t i = 0; i < c; i++) fputc(' ', out);
    uint32_t width = (end_col > col) ? (end_col - col) : 1;
    for (uint32_t i = 0; i < width; i++) fputc('^', out);
    fputc('\n', out);
}

void diag_print_human(const DiagList *dl, const char *src, FILE *out) {
    for (size_t i = 0; i < dl->count; i++) {
        const Diag *d = &dl->items[i];
        fprintf(out, "%s:%u:%u: %s[%s] (%s): %s\n",
                d->span.file ? d->span.file : "<input>",
                d->span.line, d->span.col,
                d->severity, d->code, d->category, d->message);
        print_source_line(src, d->span.line, d->span.col, d->span.end_col, out);
        if (d->fix_hint) {
            fprintf(out, "  hint: %s\n", d->fix_hint);
        }
    }
}

static void json_escape(const char *s, FILE *out) {
    fputc('"', out);
    if (s) {
        for (; *s; s++) {
            switch (*s) {
                case '"':  fputs("\\\"", out); break;
                case '\\': fputs("\\\\", out); break;
                case '\n': fputs("\\n", out); break;
                case '\r': fputs("\\r", out); break;
                case '\t': fputs("\\t", out); break;
                default:   fputc(*s, out); break;
            }
        }
    }
    fputc('"', out);
}

void diag_print_json(const DiagList *dl, FILE *out) {
    for (size_t i = 0; i < dl->count; i++) {
        const Diag *d = &dl->items[i];
        fputs("{\"code\":", out);
        json_escape(d->code, out);
        fputs(",\"severity\":", out);
        json_escape(d->severity, out);
        fputs(",\"category\":", out);
        json_escape(d->category, out);
        fputs(",\"span\":{\"file\":", out);
        json_escape(d->span.file ? d->span.file : "<input>", out);
        fprintf(out, ",\"line\":%u,\"col\":%u,\"end_col\":%u}",
                d->span.line, d->span.col, d->span.end_col);
        fputs(",\"message\":", out);
        json_escape(d->message, out);
        if (d->fix_hint) {
            fputs(",\"fix_hint\":", out);
            json_escape(d->fix_hint, out);
        }
        fputs("}\n", out);
    }
}

const char *effect_name(EffectMask single_bit) {
    switch (single_bit) {
        case EFF_STDOUT:   return "stdout";
        case EFF_STDERR:   return "stderr";
        case EFF_STDIN:    return "stdin";
        case EFF_FS_READ:  return "fs.read";
        case EFF_FS_WRITE: return "fs.write";
        case EFF_ALLOC:    return "alloc";
        case EFF_CLOCK:    return "clock";
        case EFF_NET:      return "net";
        case EFF_ENV:      return "env";
        case EFF_PROC:     return "proc";
        default:           return "none";
    }
}

EffectMask effect_from_name(const char *name) {
    if (strcmp(name, "stdout") == 0)   return EFF_STDOUT;
    if (strcmp(name, "stderr") == 0)   return EFF_STDERR;
    if (strcmp(name, "stdin") == 0)    return EFF_STDIN;
    if (strcmp(name, "fs.read") == 0)  return EFF_FS_READ;
    if (strcmp(name, "fs.write") == 0) return EFF_FS_WRITE;
    if (strcmp(name, "alloc") == 0)    return EFF_ALLOC;
    if (strcmp(name, "clock") == 0)    return EFF_CLOCK;
    if (strcmp(name, "net") == 0)      return EFF_NET;
    if (strcmp(name, "env") == 0)      return EFF_ENV;
    if (strcmp(name, "proc") == 0)     return EFF_PROC;
    return EFF_NONE;
}

void effect_format_list(EffectMask mask, char *buf, size_t buf_sz) {
    if (mask == EFF_NONE) {
        snprintf(buf, buf_sz, "pure");
        return;
    }
    buf[0] = '\0';
    size_t pos = 0;
    for (int bit = 0; bit < 10; bit++) {
        EffectMask b = 1u << bit;
        if (mask & b) {
            int n = snprintf(buf + pos, buf_sz - pos, "%s%s",
                             pos > 0 ? ", " : "", effect_name(b));
            if (n > 0 && pos + (size_t)n < buf_sz) pos += (size_t)n;
        }
    }
}
