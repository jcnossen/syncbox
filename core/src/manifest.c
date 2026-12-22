#include "syncbox/manifest.h"
#include "syncbox/cdc.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#if defined(_WIN32)
#include <io.h>
#include <windows.h>
#define unlink _unlink
#else
#include <dirent.h>
#include <unistd.h>
#include <utime.h>
#endif

void sbx_manifest_free(sbx_manifest_t *m) {
    if (!m) return;
    for (size_t i = 0; i < m->file_count; i++) {
        free(m->files[i].chunks);
    }
    free(m->files);
    memset(m, 0, sizeof(*m));
}

/* ---------- Dynamic string builder for compact JSON ---------- */

typedef struct {
    char  *data;
    size_t len;
    size_t cap;
    bool   oom;
} strbuf_t;

static void sb_init(strbuf_t *sb) {
    sb->cap = 1024;
    sb->len = 0;
    sb->oom = false;
    sb->data = (char *)malloc(sb->cap);
    if (!sb->data) sb->oom = true;
    else sb->data[0] = '\0';
}

static void sb_append_n(strbuf_t *sb, const char *s, size_t n) {
    if (sb->oom) return;
    if (sb->len + n + 1 > sb->cap) {
        size_t ncap = sb->cap * 2;
        while (ncap < sb->len + n + 1) ncap *= 2;
        char *p = (char *)realloc(sb->data, ncap);
        if (!p) {
            sb->oom = true;
            return;
        }
        sb->data = p;
        sb->cap = ncap;
    }
    memcpy(sb->data + sb->len, s, n);
    sb->len += n;
    sb->data[sb->len] = '\0';
}

static void sb_append(strbuf_t *sb, const char *s) {
    sb_append_n(sb, s, strlen(s));
}

static void sb_append_json_str(strbuf_t *sb, const char *s) {
    sb_append_n(sb, "\"", 1);
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p == '"') sb_append_n(sb, "\\\"", 2);
        else if (*p == '\\') sb_append_n(sb, "\\\\", 2);
        else if (*p == '\n') sb_append_n(sb, "\\n", 2);
        else if (*p == '\r') sb_append_n(sb, "\\r", 2);
        else if (*p == '\t') sb_append_n(sb, "\\t", 2);
        else if (*p < 0x20) {
            char esc[8];
            snprintf(esc, sizeof(esc), "\\u%04x", *p);
            sb_append(sb, esc);
        } else {
            sb_append_n(sb, (const char *)p, 1);
        }
    }
    sb_append_n(sb, "\"", 1);
}

static void sb_append_u64(strbuf_t *sb, uint64_t v) {
    char buf[32];
    snprintf(buf, sizeof(buf), "%llu", (unsigned long long)v);
    sb_append(sb, buf);
}

sbx_err_t sbx_manifest_to_json(const sbx_manifest_t *m, char **out_json, size_t *out_len) {
    if (!m || !out_json || !out_len) return SBX_ERR_INVALID;

    strbuf_t sb;
    sb_init(&sb);

    sb_append(&sb, "{\"v\":1,\"folder_id\":");
    sb_append_json_str(&sb, m->folder_id);
    sb_append(&sb, ",\"folder_name\":");
    sb_append_json_str(&sb, m->folder_name);
    sb_append(&sb, ",\"revision\":");
    sb_append_u64(&sb, m->revision);
    sb_append(&sb, ",\"updated_at\":");
    sb_append_u64(&sb, m->updated_at);
    sb_append(&sb, ",\"updated_by\":");
    sb_append_json_str(&sb, m->updated_by);
    sb_append(&sb, ",\"files\":[");

    for (size_t i = 0; i < m->file_count; i++) {
        const sbx_file_entry_t *fe = &m->files[i];
        if (i > 0) sb_append_n(&sb, ",", 1);
        sb_append(&sb, "{\"path\":");
        sb_append_json_str(&sb, fe->path);
        sb_append(&sb, ",\"size\":");
        sb_append_u64(&sb, fe->size);
        sb_append(&sb, ",\"mtime_ms\":");
        sb_append_u64(&sb, fe->mtime_ms);
        sb_append(&sb, ",\"mode\":");
        sb_append_u64(&sb, fe->mode);
        sb_append(&sb, ",\"deleted\":");
        sb_append(&sb, fe->deleted ? "true" : "false");
        sb_append(&sb, ",\"file_hash\":");
        sb_append_json_str(&sb, fe->file_hash);
        sb_append(&sb, ",\"chunks\":[");
        for (size_t c = 0; c < fe->chunk_count; c++) {
            const sbx_chunk_ref_t *cr = &fe->chunks[c];
            if (c > 0) sb_append_n(&sb, ",", 1);
            sb_append(&sb, "{\"ct\":");
            sb_append_json_str(&sb, cr->ct_hash);
            sb_append(&sb, ",\"pt\":");
            sb_append_json_str(&sb, cr->pt_hash);
            sb_append(&sb, ",\"sz\":");
            sb_append_u64(&sb, cr->plain_size);
            sb_append_n(&sb, "}", 1);
        }
        sb_append(&sb, "]}");
    }

    sb_append(&sb, "]}");

    if (sb.oom) {
        free(sb.data);
        return SBX_ERR_NOMEM;
    }

    *out_json = sb.data;
    *out_len  = sb.len;
    return SBX_OK;
}

/* ---------- Minimal safe JSON parser for Syncbox manifests ---------- */

typedef struct {
    const char *p;
    const char *end;
} jcur_t;

static void j_ws(jcur_t *c) {
    while (c->p < c->end && isspace((unsigned char)*c->p)) c->p++;
}

static bool j_consume(jcur_t *c, char ch) {
    j_ws(c);
    if (c->p < c->end && *c->p == ch) {
        c->p++;
        return true;
    }
    return false;
}

static bool j_parse_str(jcur_t *c, char *out, size_t out_cap) {
    j_ws(c);
    if (c->p >= c->end || *c->p != '"') return false;
    c->p++;
    size_t w = 0;
    while (c->p < c->end) {
        char ch = *c->p++;
        if (ch == '"') {
            if (out && out_cap > 0) out[w < out_cap ? w : out_cap - 1] = '\0';
            return true;
        }
        if (ch == '\\') {
            if (c->p >= c->end) return false;
            char esc = *c->p++;
            switch (esc) {
                case '"': ch = '"'; break;
                case '\\': ch = '\\'; break;
                case '/': ch = '/'; break;
                case 'n': ch = '\n'; break;
                case 'r': ch = '\r'; break;
                case 't': ch = '\t'; break;
                case 'u': {
                    if (c->p + 4 > c->end) return false;
                    unsigned int code = 0;
                    for (int k = 0; k < 4; k++) {
                        char hc = c->p[k];
                        code <<= 4;
                        if (hc >= '0' && hc <= '9') code |= (unsigned)(hc - '0');
                        else if (hc >= 'a' && hc <= 'f') code |= (unsigned)(hc - 'a' + 10);
                        else if (hc >= 'A' && hc <= 'F') code |= (unsigned)(hc - 'A' + 10);
                        else return false;
                    }
                    c->p += 4;
                    ch = (char)(code & 0x7F);
                    break;
                }
                default: ch = esc; break;
            }
        }
        if (out && w + 1 < out_cap) out[w++] = ch;
    }
    return false;
}

static bool j_parse_u64(jcur_t *c, uint64_t *out) {
    j_ws(c);
    if (c->p >= c->end || !isdigit((unsigned char)*c->p)) return false;
    uint64_t v = 0;
    while (c->p < c->end && isdigit((unsigned char)*c->p)) {
        v = v * 10 + (uint64_t)(*c->p - '0');
        c->p++;
    }
    *out = v;
    return true;
}

static bool j_parse_bool(jcur_t *c, bool *out) {
    j_ws(c);
    if (c->p + 4 <= c->end && memcmp(c->p, "true", 4) == 0) {
        c->p += 4;
        *out = true;
        return true;
    }
    if (c->p + 5 <= c->end && memcmp(c->p, "false", 5) == 0) {
        c->p += 5;
        *out = false;
        return true;
    }
    return false;
}

static bool j_skip_value(jcur_t *c);

static bool j_skip_value(jcur_t *c) {
    j_ws(c);
    if (c->p >= c->end) return false;
    char ch = *c->p;
    if (ch == '"') {
        return j_parse_str(c, NULL, 0);
    } else if (ch == '{') {
        c->p++;
        if (j_consume(c, '}')) return true;
        while (true) {
            if (!j_parse_str(c, NULL, 0)) return false;
            if (!j_consume(c, ':')) return false;
            if (!j_skip_value(c)) return false;
            if (j_consume(c, ',')) continue;
            return j_consume(c, '}');
        }
    } else if (ch == '[') {
        c->p++;
        if (j_consume(c, ']')) return true;
        while (true) {
            if (!j_skip_value(c)) return false;
            if (j_consume(c, ',')) continue;
            return j_consume(c, ']');
        }
    } else if (ch == 't' && c->p + 4 <= c->end && memcmp(c->p, "true", 4) == 0) {
        c->p += 4;
        return true;
    } else if (ch == 'f' && c->p + 5 <= c->end && memcmp(c->p, "false", 5) == 0) {
        c->p += 5;
        return true;
    } else if (ch == 'n' && c->p + 4 <= c->end && memcmp(c->p, "null", 4) == 0) {
        c->p += 4;
        return true;
    } else if (ch == '-' || isdigit((unsigned char)ch)) {
        if (*c->p == '-') c->p++;
        while (c->p < c->end && (isdigit((unsigned char)*c->p) || *c->p == '.' || *c->p == 'e' || *c->p == 'E' || *c->p == '+' || *c->p == '-')) {
            c->p++;
        }
        return true;
    }
    return false;
}

static bool j_parse_chunk_ref(jcur_t *c, sbx_chunk_ref_t *out) {
    memset(out, 0, sizeof(*out));
    if (!j_consume(c, '{')) return false;
    if (j_consume(c, '}')) return true;
    while (true) {
        char key[32];
        if (!j_parse_str(c, key, sizeof(key))) return false;
        if (!j_consume(c, ':')) return false;
        if (strcmp(key, "ct") == 0) {
            if (!j_parse_str(c, out->ct_hash, sizeof(out->ct_hash))) return false;
        } else if (strcmp(key, "pt") == 0) {
            if (!j_parse_str(c, out->pt_hash, sizeof(out->pt_hash))) return false;
        } else if (strcmp(key, "sz") == 0) {
            uint64_t sz = 0;
            if (!j_parse_u64(c, &sz)) return false;
            out->plain_size = (uint32_t)sz;
        } else {
            if (!j_skip_value(c)) return false;
        }
        if (j_consume(c, ',')) continue;
        return j_consume(c, '}');
    }
}

static bool j_parse_file_entry(jcur_t *c, sbx_file_entry_t *out) {
    memset(out, 0, sizeof(*out));
    if (!j_consume(c, '{')) return false;
    if (j_consume(c, '}')) return true;
    while (true) {
        char key[32];
        if (!j_parse_str(c, key, sizeof(key))) return false;
        if (!j_consume(c, ':')) return false;
        if (strcmp(key, "path") == 0) {
            if (!j_parse_str(c, out->path, sizeof(out->path))) return false;
        } else if (strcmp(key, "size") == 0) {
            if (!j_parse_u64(c, &out->size)) return false;
        } else if (strcmp(key, "mtime_ms") == 0) {
            if (!j_parse_u64(c, &out->mtime_ms)) return false;
        } else if (strcmp(key, "mode") == 0) {
            uint64_t mode = 0;
            if (!j_parse_u64(c, &mode)) return false;
            out->mode = (uint32_t)mode;
        } else if (strcmp(key, "deleted") == 0) {
            if (!j_parse_bool(c, &out->deleted)) return false;
        } else if (strcmp(key, "file_hash") == 0) {
            if (!j_parse_str(c, out->file_hash, sizeof(out->file_hash))) return false;
        } else if (strcmp(key, "chunks") == 0) {
            if (!j_consume(c, '[')) return false;
            if (!j_consume(c, ']')) {
                size_t cap = 4;
                out->chunks = (sbx_chunk_ref_t *)calloc(cap, sizeof(sbx_chunk_ref_t));
                if (!out->chunks) return false;
                while (true) {
                    if (out->chunk_count == cap) {
                        cap *= 2;
                        sbx_chunk_ref_t *n = (sbx_chunk_ref_t *)realloc(out->chunks, cap * sizeof(sbx_chunk_ref_t));
                        if (!n) return false;
                        out->chunks = n;
                    }
                    if (!j_parse_chunk_ref(c, &out->chunks[out->chunk_count++])) return false;
                    if (j_consume(c, ',')) continue;
                    if (!j_consume(c, ']')) return false;
                    break;
                }
            }
        } else {
            if (!j_skip_value(c)) return false;
        }
        if (j_consume(c, ',')) continue;
        return j_consume(c, '}');
    }
}

sbx_err_t sbx_manifest_from_json(const char *json, size_t len, sbx_manifest_t *out) {
    if (!json || !out) return SBX_ERR_INVALID;
    memset(out, 0, sizeof(*out));

    jcur_t c = { json, json + len };
    if (!j_consume(&c, '{')) return SBX_ERR_INVALID;
    if (j_consume(&c, '}')) return SBX_OK;

    while (true) {
        char key[32];
        if (!j_parse_str(&c, key, sizeof(key))) goto fail;
        if (!j_consume(&c, ':')) goto fail;

        if (strcmp(key, "folder_id") == 0) {
            if (!j_parse_str(&c, out->folder_id, sizeof(out->folder_id))) goto fail;
        } else if (strcmp(key, "folder_name") == 0) {
            if (!j_parse_str(&c, out->folder_name, sizeof(out->folder_name))) goto fail;
        } else if (strcmp(key, "revision") == 0) {
            if (!j_parse_u64(&c, &out->revision)) goto fail;
        } else if (strcmp(key, "updated_at") == 0) {
            if (!j_parse_u64(&c, &out->updated_at)) goto fail;
        } else if (strcmp(key, "updated_by") == 0) {
            if (!j_parse_str(&c, out->updated_by, sizeof(out->updated_by))) goto fail;
        } else if (strcmp(key, "files") == 0) {
            if (!j_consume(&c, '[')) goto fail;
            if (!j_consume(&c, ']')) {
                size_t cap = 8;
                out->files = (sbx_file_entry_t *)calloc(cap, sizeof(sbx_file_entry_t));
                if (!out->files) goto fail;
                while (true) {
                    if (out->file_count == cap) {
                        cap *= 2;
                        sbx_file_entry_t *n = (sbx_file_entry_t *)realloc(out->files, cap * sizeof(sbx_file_entry_t));
                        if (!n) goto fail;
                        out->files = n;
                    }
                    if (!j_parse_file_entry(&c, &out->files[out->file_count++])) goto fail;
                    if (j_consume(&c, ',')) continue;
                    if (!j_consume(&c, ']')) goto fail;
                    break;
                }
            }
        } else {
            if (!j_skip_value(&c)) goto fail;
        }

        if (j_consume(&c, ',')) continue;
        if (j_consume(&c, '}')) return SBX_OK;
        goto fail;
    }

fail:
    sbx_manifest_free(out);
    return SBX_ERR_INVALID;
}

/* ---------- Folder Scanning & Chunking ---------- */

typedef struct {
    const sbx_folder_keys_t *fkeys;
    sbx_store_t             *store;
    sbx_file_entry_t        *entry;
    size_t                   chunk_cap;
    uint8_t                 *blob_buf;
} chunk_ingest_ctx_t;

static sbx_err_t on_file_chunk(const uint8_t *chunk, size_t chunk_len, uint64_t offset, void *vctx) {
    (void)offset;
    chunk_ingest_ctx_t *ctx = (chunk_ingest_ctx_t *)vctx;

    size_t blob_len = 0;
    uint8_t pt_hash[SBX_HASH_LEN];
    uint8_t ct_hash[SBX_HASH_LEN];

    sbx_err_t err = sbx_encrypt_chunk(
        ctx->fkeys,
        chunk,
        chunk_len,
        ctx->blob_buf,
        &blob_len,
        pt_hash,
        ct_hash
    );
    if (err != SBX_OK) return err;

    char ct_hex[SBX_HEX_HASH_LEN + 1];
    char pt_hex[SBX_HEX_HASH_LEN + 1];
    sbx_bytes_to_hex(ct_hash, SBX_HASH_LEN, ct_hex);
    sbx_bytes_to_hex(pt_hash, SBX_HASH_LEN, pt_hex);

    err = sbx_store_put(ctx->store, ct_hex, ctx->blob_buf, blob_len);
    if (err != SBX_OK) return err;

    if (ctx->entry->chunk_count == ctx->chunk_cap) {
        size_t ncap = ctx->chunk_cap == 0 ? 4 : ctx->chunk_cap * 2;
        sbx_chunk_ref_t *n = (sbx_chunk_ref_t *)realloc(ctx->entry->chunks, ncap * sizeof(sbx_chunk_ref_t));
        if (!n) return SBX_ERR_NOMEM;
        ctx->entry->chunks = n;
        ctx->chunk_cap = ncap;
    }

    sbx_chunk_ref_t *cr = &ctx->entry->chunks[ctx->entry->chunk_count++];
    memcpy(cr->ct_hash, ct_hex, sizeof(cr->ct_hash));
    memcpy(cr->pt_hash, pt_hex, sizeof(cr->pt_hash));
    cr->plain_size = (uint32_t)chunk_len;
    return SBX_OK;
}

typedef struct {
    const char              *root_dir;
    const sbx_folder_keys_t *fkeys;
    sbx_store_t             *store;
    sbx_manifest_t          *manifest;
    size_t                   file_cap;
    uint8_t                 *blob_buf;
} scan_ctx_t;

static sbx_err_t ingest_regular_file(
    scan_ctx_t *ctx,
    const char *rel_path,
    const char *full_path,
    uint64_t size_hint,
    uint64_t mtime_ms,
    uint32_t mode
) {
    if (ctx->manifest->file_count == ctx->file_cap) {
        size_t ncap = ctx->file_cap == 0 ? 16 : ctx->file_cap * 2;
        sbx_file_entry_t *n = (sbx_file_entry_t *)realloc(ctx->manifest->files, ncap * sizeof(sbx_file_entry_t));
        if (!n) return SBX_ERR_NOMEM;
        ctx->manifest->files = n;
        ctx->file_cap = ncap;
    }

    sbx_file_entry_t *fe = &ctx->manifest->files[ctx->manifest->file_count++];
    memset(fe, 0, sizeof(*fe));
    snprintf(fe->path, sizeof(fe->path), "%s", rel_path);
    fe->size     = size_hint;
    fe->mtime_ms = mtime_ms;
    fe->mode     = mode;
    fe->deleted  = false;

    chunk_ingest_ctx_t cctx = {
        .fkeys = ctx->fkeys,
        .store = ctx->store,
        .entry = fe,
        .chunk_cap = 0,
        .blob_buf = ctx->blob_buf
    };
    uint64_t total_sz = 0;
    sbx_err_t err = sbx_cdc_chunk_file(full_path, on_file_chunk, &cctx, &total_sz);
    if (err != SBX_OK) return err;
    fe->size = total_sz;

    uint8_t fhash[SBX_HASH_LEN];
    if (fe->chunk_count == 0) {
        sbx_blake3((const uint8_t *)"", 0, fhash);
    } else {
        size_t cat_len = fe->chunk_count * SBX_HEX_HASH_LEN;
        uint8_t *cat = (uint8_t *)malloc(cat_len);
        if (!cat) return SBX_ERR_NOMEM;
        for (size_t i = 0; i < fe->chunk_count; i++) {
            memcpy(cat + i * SBX_HEX_HASH_LEN, fe->chunks[i].pt_hash, SBX_HEX_HASH_LEN);
        }
        sbx_blake3(cat, cat_len, fhash);
        free(cat);
    }
    sbx_bytes_to_hex(fhash, SBX_HASH_LEN, fe->file_hash);
    return SBX_OK;
}

static bool should_ignore_name(const char *name) {
    if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) return true;
    if (strncmp(name, ".syncbox", 8) == 0) return true;
    if (strcmp(name, "desktop.ini") == 0 || strcmp(name, "Desktop.ini") == 0) return true;
    if (strcmp(name, "Thumbs.db") == 0) return true;
    return false;
}

static sbx_err_t scan_dir_recursive(scan_ctx_t *ctx, const char *rel_prefix) {
    char dir_path[SBX_MAX_PATH];
    if (rel_prefix[0]) {
        snprintf(dir_path, sizeof(dir_path), "%s/%s", ctx->root_dir, rel_prefix);
    } else {
        snprintf(dir_path, sizeof(dir_path), "%s", ctx->root_dir);
    }

#if defined(_WIN32)
    char pattern[SBX_MAX_PATH + 4];
    snprintf(pattern, sizeof(pattern), "%s/*", dir_path);
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(pattern, &fd);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError();
        return (e == ERROR_FILE_NOT_FOUND) ? SBX_OK : SBX_ERR_IO;
    }
    do {
        if (should_ignore_name(fd.cFileName)) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;

        char rel_path[SBX_MAX_PATH];
        if (rel_prefix[0]) {
            snprintf(rel_path, sizeof(rel_path), "%s/%s", rel_prefix, fd.cFileName);
        } else {
            snprintf(rel_path, sizeof(rel_path), "%s", fd.cFileName);
        }

        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            sbx_err_t err = scan_dir_recursive(ctx, rel_path);
            if (err != SBX_OK) {
                FindClose(h);
                return err;
            }
        } else {
            char full_path[SBX_MAX_PATH];
            snprintf(full_path, sizeof(full_path), "%s/%s", ctx->root_dir, rel_path);
            uint64_t fsz = ((uint64_t)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
            uint64_t ft = ((uint64_t)fd.ftLastWriteTime.dwHighDateTime << 32) | fd.ftLastWriteTime.dwLowDateTime;
            uint64_t mtime_ms = (ft > 116444736000000000ULL) ? ((ft - 116444736000000000ULL) / 10000ULL) : 0;
            sbx_err_t err = ingest_regular_file(ctx, rel_path, full_path, fsz, mtime_ms, 0644);
            if (err != SBX_OK) {
                FindClose(h);
                return err;
            }
        }
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    return SBX_OK;
#else
    DIR *d = opendir(dir_path);
    if (!d) return SBX_ERR_IO;

    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (should_ignore_name(ent->d_name)) continue;

        char rel_path[SBX_MAX_PATH];
        if (rel_prefix[0]) {
            snprintf(rel_path, sizeof(rel_path), "%s/%s", rel_prefix, ent->d_name);
        } else {
            snprintf(rel_path, sizeof(rel_path), "%s", ent->d_name);
        }

        char full_path[SBX_MAX_PATH];
        snprintf(full_path, sizeof(full_path), "%s/%s", ctx->root_dir, rel_path);

        struct stat st;
        if (lstat(full_path, &st) != 0) continue;

        if (S_ISDIR(st.st_mode)) {
            sbx_err_t err = scan_dir_recursive(ctx, rel_path);
            if (err != SBX_OK) {
                closedir(d);
                return err;
            }
        } else if (S_ISREG(st.st_mode)) {
            sbx_err_t err = ingest_regular_file(
                ctx,
                rel_path,
                full_path,
                (uint64_t)st.st_size,
                (uint64_t)st.st_mtime * 1000ULL,
                (uint32_t)(st.st_mode & 0777)
            );
            if (err != SBX_OK) {
                closedir(d);
                return err;
            }
        }
    }

    closedir(d);
    return SBX_OK;
#endif
}

static int cmp_file_entry(const void *a, const void *b) {
    const sbx_file_entry_t *fa = (const sbx_file_entry_t *)a;
    const sbx_file_entry_t *fb = (const sbx_file_entry_t *)b;
    return strcmp(fa->path, fb->path);
}

static bool manifests_files_equal(const sbx_manifest_t *a, const sbx_manifest_t *b) {
    if (!a || !b) return false;
    if (a->file_count != b->file_count) return false;
    for (size_t i = 0; i < a->file_count; i++) {
        if (strcmp(a->files[i].path, b->files[i].path) != 0) return false;
        if (a->files[i].deleted != b->files[i].deleted) return false;
        if (!a->files[i].deleted) {
            if (a->files[i].size != b->files[i].size) return false;
            if (strcmp(a->files[i].file_hash, b->files[i].file_hash) != 0) return false;
        }
    }
    return true;
}

sbx_err_t sbx_manifest_scan_folder(
    const char *folder_id,
    const char *folder_name,
    const char *local_dir,
    const char *device_id,
    const sbx_folder_keys_t *fkeys,
    sbx_store_t *store,
    const sbx_manifest_t *prev_manifest,
    sbx_manifest_t *out_manifest,
    char out_manifest_hash[SBX_HEX_HASH_LEN + 1],
    bool *out_changed
) {
    if (!folder_id || !local_dir || !fkeys || !store || !out_manifest) {
        return SBX_ERR_INVALID;
    }

    memset(out_manifest, 0, sizeof(*out_manifest));
    snprintf(out_manifest->folder_id, sizeof(out_manifest->folder_id), "%s", folder_id);
    snprintf(out_manifest->folder_name, sizeof(out_manifest->folder_name), "%s",
             folder_name ? folder_name : folder_id);
    snprintf(out_manifest->updated_by, sizeof(out_manifest->updated_by), "%s",
             device_id ? device_id : "local");
    out_manifest->updated_at = sbx_now_sec();
    out_manifest->revision = prev_manifest ? prev_manifest->revision : 0;

    uint8_t *blob_buf = (uint8_t *)malloc(SBX_CDC_MAX_SIZE + SBX_CHUNK_OVERHEAD);
    if (!blob_buf) return SBX_ERR_NOMEM;

    scan_ctx_t sctx = {
        .root_dir = local_dir,
        .fkeys = fkeys,
        .store = store,
        .manifest = out_manifest,
        .file_cap = 0,
        .blob_buf = blob_buf
    };

    sbx_err_t err = scan_dir_recursive(&sctx, "");
    free(blob_buf);
    if (err != SBX_OK) {
        sbx_manifest_free(out_manifest);
        return err;
    }

    /* Record tombstones for files present in prev_manifest that are no longer on disk */
    if (prev_manifest) {
        for (size_t i = 0; i < prev_manifest->file_count; i++) {
            const sbx_file_entry_t *pf = &prev_manifest->files[i];
            bool still_present = false;
            for (size_t j = 0; j < out_manifest->file_count; j++) {
                if (strcmp(out_manifest->files[j].path, pf->path) == 0) {
                    still_present = true;
                    break;
                }
            }
            if (!still_present) {
                sbx_file_entry_t *n = (sbx_file_entry_t *)realloc(
                    out_manifest->files,
                    (out_manifest->file_count + 1) * sizeof(sbx_file_entry_t)
                );
                if (!n) {
                    sbx_manifest_free(out_manifest);
                    return SBX_ERR_NOMEM;
                }
                out_manifest->files = n;
                sbx_file_entry_t *tomb = &out_manifest->files[out_manifest->file_count++];
                memset(tomb, 0, sizeof(*tomb));
                snprintf(tomb->path, sizeof(tomb->path), "%s", pf->path);
                tomb->deleted = true;
                tomb->mtime_ms = pf->deleted ? pf->mtime_ms : sbx_now_ms();
            }
        }
    }

    if (out_manifest->file_count > 1) {
        qsort(out_manifest->files, out_manifest->file_count, sizeof(sbx_file_entry_t), cmp_file_entry);
    }

    bool changed = !prev_manifest || !manifests_files_equal(prev_manifest, out_manifest);
    if (out_changed) *out_changed = changed;

    if (!changed && prev_manifest) {
        sbx_folder_head_t head;
        if (sbx_store_get_head(store, folder_id, &head) == SBX_OK) {
            out_manifest->revision = head.revision;
            if (out_manifest_hash) {
                memcpy(out_manifest_hash, head.manifest_hash, SBX_HEX_HASH_LEN + 1);
            }
            return SBX_OK;
        }
    }

    out_manifest->revision = prev_manifest ? (prev_manifest->revision + 1) : 1;

    char *json = NULL;
    size_t json_len = 0;
    err = sbx_manifest_to_json(out_manifest, &json, &json_len);
    if (err != SBX_OK) {
        sbx_manifest_free(out_manifest);
        return err;
    }

    uint8_t *mblob = (uint8_t *)malloc(json_len + SBX_CHUNK_OVERHEAD);
    if (!mblob) {
        free(json);
        sbx_manifest_free(out_manifest);
        return SBX_ERR_NOMEM;
    }

    size_t mblob_len = 0;
    uint8_t mhash[SBX_HASH_LEN];
    err = sbx_encrypt_manifest(fkeys, folder_id, (const uint8_t *)json, json_len, mblob, &mblob_len, mhash);
    free(json);
    if (err != SBX_OK) {
        free(mblob);
        sbx_manifest_free(out_manifest);
        return err;
    }

    char mhash_hex[SBX_HEX_HASH_LEN + 1];
    sbx_bytes_to_hex(mhash, SBX_HASH_LEN, mhash_hex);

    err = sbx_store_put(store, mhash_hex, mblob, mblob_len);
    free(mblob);
    if (err != SBX_OK) {
        sbx_manifest_free(out_manifest);
        return err;
    }

    sbx_folder_head_t head;
    memset(&head, 0, sizeof(head));
    snprintf(head.folder_id, sizeof(head.folder_id), "%s", folder_id);
    memcpy(head.manifest_hash, mhash_hex, sizeof(head.manifest_hash));
    head.revision = out_manifest->revision;
    head.updated_at = out_manifest->updated_at;
    snprintf(head.updated_by, sizeof(head.updated_by), "%s", out_manifest->updated_by);

    err = sbx_store_set_head(store, &head);
    if (err != SBX_OK) {
        sbx_manifest_free(out_manifest);
        return err;
    }

    if (out_manifest_hash) {
        memcpy(out_manifest_hash, mhash_hex, SBX_HEX_HASH_LEN + 1);
    }
    return SBX_OK;
}

static bool is_safe_rel_path(const char *p) {
    if (!p || !p[0] || p[0] == '/' || p[0] == '\\') return false;
    if (strstr(p, "..") != NULL) return false;
    return true;
}

sbx_err_t sbx_manifest_apply_to_folder(
    const sbx_manifest_t *manifest,
    const char *local_dir,
    const sbx_folder_keys_t *fkeys,
    sbx_store_t *store,
    sbx_fetch_chunk_fn fetch_fn,
    void *fetch_ctx
) {
    if (!manifest || !local_dir || !fkeys || !store) return SBX_ERR_INVALID;

    sbx_err_t err = sbx_mkdir_p(local_dir);
    if (err != SBX_OK) return err;

    uint8_t *plain_buf = (uint8_t *)malloc(SBX_CDC_MAX_SIZE + 64);
    if (!plain_buf) return SBX_ERR_NOMEM;

    for (size_t i = 0; i < manifest->file_count; i++) {
        const sbx_file_entry_t *fe = &manifest->files[i];
        if (!is_safe_rel_path(fe->path)) continue;

        char full_path[SBX_MAX_PATH];
        snprintf(full_path, sizeof(full_path), "%s/%s", local_dir, fe->path);

        if (fe->deleted) {
            unlink(full_path);
            continue;
        }

        /* Ensure parent directory exists */
        char parent[SBX_MAX_PATH];
        snprintf(parent, sizeof(parent), "%s", full_path);
        char *slash = strrchr(parent, '/');
        if (slash) {
            *slash = '\0';
            err = sbx_mkdir_p(parent);
            if (err != SBX_OK) {
                free(plain_buf);
                return err;
            }
        }

        char tmp_path[SBX_MAX_PATH + 32];
        snprintf(tmp_path, sizeof(tmp_path), "%s/.syncbox-tmp-%zu-%llu",
                 local_dir, i, (unsigned long long)sbx_now_ms());

        FILE *out = fopen(tmp_path, "wb");
        if (!out) {
            free(plain_buf);
            return SBX_ERR_IO;
        }

        for (size_t c = 0; c < fe->chunk_count; c++) {
            const sbx_chunk_ref_t *cr = &fe->chunks[c];
            uint8_t *blob = NULL;
            size_t blob_len = 0;

            err = sbx_store_get(store, cr->ct_hash, &blob, &blob_len);
            if (err == SBX_ERR_NOT_FOUND && fetch_fn) {
                err = fetch_fn(cr->ct_hash, &blob, &blob_len, fetch_ctx);
                if (err == SBX_OK) {
                    /* Cache locally (best effort if client has quota) */
                    (void)sbx_store_put(store, cr->ct_hash, blob, blob_len);
                }
            }
            if (err != SBX_OK) {
                fclose(out);
                unlink(tmp_path);
                free(plain_buf);
                return err;
            }

            uint8_t expected_pt[SBX_HASH_LEN];
            err = sbx_hex_to_bytes(cr->pt_hash, expected_pt, SBX_HASH_LEN);
            if (err != SBX_OK) {
                free(blob);
                fclose(out);
                unlink(tmp_path);
                free(plain_buf);
                return err;
            }

            size_t plain_len = 0;
            if (blob_len - SBX_CHUNK_OVERHEAD > SBX_CDC_MAX_SIZE + 64) {
                free(blob);
                fclose(out);
                unlink(tmp_path);
                free(plain_buf);
                return SBX_ERR_CORRUPT;
            }

            err = sbx_decrypt_chunk(fkeys, blob, blob_len, expected_pt, plain_buf, &plain_len);
            free(blob);
            if (err != SBX_OK) {
                fclose(out);
                unlink(tmp_path);
                free(plain_buf);
                return err;
            }

            if (plain_len > 0 && fwrite(plain_buf, 1, plain_len, out) != plain_len) {
                fclose(out);
                unlink(tmp_path);
                free(plain_buf);
                return SBX_ERR_IO;
            }
        }

        if (fclose(out) != 0) {
            unlink(tmp_path);
            free(plain_buf);
            return SBX_ERR_IO;
        }
        if (sbx_atomic_replace(tmp_path, full_path) != SBX_OK) {
            unlink(tmp_path);
            free(plain_buf);
            return SBX_ERR_IO;
        }
#if !defined(_WIN32)
        if (fe->mode) {
            chmod(full_path, (mode_t)(fe->mode & 0777));
        }
#endif
    }

    free(plain_buf);
    return SBX_OK;
}
