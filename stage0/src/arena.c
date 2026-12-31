#include "neo.h"
#include <stdlib.h>
#include <string.h>

#define ARENA_DEFAULT_SLAB (256u * 1024u)

void arena_init(Arena *a) {
    a->head = NULL;
    a->total_allocated = 0;
}

void *arena_alloc(Arena *a, size_t size) {
    if (size == 0) size = 1;
    size = (size + 7u) & ~7u;
    if (!a->head || a->head->used + size > a->head->cap) {
        size_t cap = ARENA_DEFAULT_SLAB;
        if (size > cap) cap = size;
        ArenaSlab *slab = (ArenaSlab *)malloc(sizeof(ArenaSlab) + cap);
        if (!slab) {
            fprintf(stderr, "fatal: out of memory in arena_alloc\n");
            exit(2);
        }
        slab->next = a->head;
        slab->cap = cap;
        slab->used = 0;
        a->head = slab;
    }
    void *ptr = a->head->data + a->head->used;
    a->head->used += size;
    a->total_allocated += size;
    return ptr;
}

void *arena_calloc(Arena *a, size_t count, size_t size) {
    size_t total = count * size;
    void *p = arena_alloc(a, total);
    memset(p, 0, total);
    return p;
}

char *arena_strndup(Arena *a, const char *s, size_t len) {
    char *copy = (char *)arena_alloc(a, len + 1);
    if (len > 0) memcpy(copy, s, len);
    copy[len] = '\0';
    return copy;
}

void arena_free(Arena *a) {
    ArenaSlab *cur = a->head;
    while (cur) {
        ArenaSlab *next = cur->next;
        free(cur);
        cur = next;
    }
    a->head = NULL;
    a->total_allocated = 0;
}

static uint32_t fnv1a_hash(const char *s, size_t len) {
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint8_t)s[i];
        h *= 16777619u;
    }
    return h ? h : 1u;
}

void interner_init(Interner *in, Arena *a) {
    in->arena = a;
    in->cap = 256;
    in->count = 0;
    in->buckets = (InternEntry *)arena_calloc(a, in->cap, sizeof(InternEntry));
    in->by_id_cap = 256;
    in->by_id = (const char **)arena_calloc(a, in->by_id_cap, sizeof(const char *));
}

static void interner_grow(Interner *in) {
    uint32_t new_cap = in->cap * 2;
    InternEntry *nb = (InternEntry *)arena_calloc(in->arena, new_cap, sizeof(InternEntry));
    for (uint32_t i = 0; i < in->cap; i++) {
        if (in->buckets[i].str) {
            uint32_t idx = in->buckets[i].hash & (new_cap - 1);
            while (nb[idx].str) idx = (idx + 1) & (new_cap - 1);
            nb[idx] = in->buckets[i];
        }
    }
    in->buckets = nb;
    in->cap = new_cap;
}

uint32_t intern_str(Interner *in, const char *s, size_t len) {
    if ((in->count + 1) * 2 >= in->cap) {
        interner_grow(in);
    }
    uint32_t h = fnv1a_hash(s, len);
    uint32_t idx = h & (in->cap - 1);
    while (in->buckets[idx].str) {
        if (in->buckets[idx].hash == h &&
            in->buckets[idx].len == len &&
            memcmp(in->buckets[idx].str, s, len) == 0) {
            return in->buckets[idx].id;
        }
        idx = (idx + 1) & (in->cap - 1);
    }
    char *copy = arena_strndup(in->arena, s, len);
    uint32_t id = in->count++;
    in->buckets[idx].str = copy;
    in->buckets[idx].len = (uint32_t)len;
    in->buckets[idx].hash = h;
    in->buckets[idx].id = id;
    if (id >= in->by_id_cap) {
        uint32_t ncap = in->by_id_cap * 2;
        const char **nby = (const char **)arena_calloc(in->arena, ncap, sizeof(const char *));
        memcpy(nby, in->by_id, in->by_id_cap * sizeof(const char *));
        in->by_id = nby;
        in->by_id_cap = ncap;
    }
    in->by_id[id] = copy;
    return id;
}

uint32_t intern_cstr(Interner *in, const char *s) {
    return intern_str(in, s, strlen(s));
}

const char *intern_get(const Interner *in, uint32_t id) {
    if (id >= in->count) return "";
    return in->by_id[id];
}
