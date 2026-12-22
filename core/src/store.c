#include "syncbox/store.h"
#include "syncbox/crypto.h"

#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <io.h>
#define unlink _unlink
#else
#include <unistd.h>
#endif

struct sbx_store {
    char     data_dir[SBX_MAX_PATH];
    char     chunks_dir[SBX_MAX_PATH];
    sqlite3 *db;
    uint64_t quota_bytes;
};

static bool is_valid_hex64(const char *h) {
    if (!h) return false;
    for (int i = 0; i < SBX_HEX_HASH_LEN; i++) {
        char c = h[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            return false;
        }
    }
    return h[SBX_HEX_HASH_LEN] == '\0';
}

static void chunk_path(const sbx_store_t *store, const char *hash_hex, char *out, size_t cap) {
    snprintf(out, cap, "%s/%c%c/%c%c/%s",
             store->chunks_dir,
             hash_hex[0], hash_hex[1],
             hash_hex[2], hash_hex[3],
             hash_hex);
}

static void chunk_parent_dir(const sbx_store_t *store, const char *hash_hex, char *out, size_t cap) {
    snprintf(out, cap, "%s/%c%c/%c%c",
             store->chunks_dir,
             hash_hex[0], hash_hex[1],
             hash_hex[2], hash_hex[3]);
}

sbx_err_t sbx_store_open(const char *data_dir, uint64_t quota_bytes, sbx_store_t **out_store) {
    if (!data_dir || !out_store) return SBX_ERR_INVALID;

    sbx_store_t *st = (sbx_store_t *)calloc(1, sizeof(sbx_store_t));
    if (!st) return SBX_ERR_NOMEM;

    snprintf(st->data_dir, sizeof(st->data_dir), "%s", data_dir);
    snprintf(st->chunks_dir, sizeof(st->chunks_dir), "%s/chunks", data_dir);
    st->quota_bytes = quota_bytes;

    sbx_err_t err = sbx_mkdir_p(st->chunks_dir);
    if (err != SBX_OK) {
        free(st);
        return err;
    }

    char db_path[SBX_MAX_PATH];
    snprintf(db_path, sizeof(db_path), "%s/store.db", data_dir);

    if (sqlite3_open(db_path, &st->db) != SQLITE_OK) {
        if (st->db) sqlite3_close(st->db);
        free(st);
        return SBX_ERR_DB;
    }

    const char *schema =
        "PRAGMA journal_mode=WAL;"
        "PRAGMA synchronous=NORMAL;"
        "CREATE TABLE IF NOT EXISTS chunks ("
        "  hash TEXT PRIMARY KEY,"
        "  size INTEGER NOT NULL,"
        "  created_at INTEGER NOT NULL,"
        "  last_accessed INTEGER NOT NULL"
        ");"
        "CREATE TABLE IF NOT EXISTS folder_heads ("
        "  folder_id TEXT PRIMARY KEY,"
        "  manifest_hash TEXT NOT NULL,"
        "  revision INTEGER NOT NULL,"
        "  updated_at INTEGER NOT NULL,"
        "  updated_by TEXT NOT NULL"
        ");";

    char *errmsg = NULL;
    if (sqlite3_exec(st->db, schema, NULL, NULL, &errmsg) != SQLITE_OK) {
        if (errmsg) sqlite3_free(errmsg);
        sqlite3_close(st->db);
        free(st);
        return SBX_ERR_DB;
    }

    *out_store = st;
    return SBX_OK;
}

void sbx_store_close(sbx_store_t *store) {
    if (!store) return;
    if (store->db) sqlite3_close(store->db);
    free(store);
}

sbx_err_t sbx_store_set_quota(sbx_store_t *store, uint64_t quota_bytes) {
    if (!store) return SBX_ERR_INVALID;
    store->quota_bytes = quota_bytes;
    return SBX_OK;
}

sbx_err_t sbx_store_stats(sbx_store_t *store, sbx_store_stats_t *out_stats) {
    if (!store || !out_stats) return SBX_ERR_INVALID;
    memset(out_stats, 0, sizeof(*out_stats));
    out_stats->quota_bytes = store->quota_bytes;

    sqlite3_stmt *stmt = NULL;
    const char *sql = "SELECT COUNT(*), COALESCE(SUM(size), 0) FROM chunks;";
    if (sqlite3_prepare_v2(store->db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return SBX_ERR_DB;
    }
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        out_stats->chunk_count = (uint64_t)sqlite3_column_int64(stmt, 0);
        out_stats->used_bytes  = (uint64_t)sqlite3_column_int64(stmt, 1);
    }
    sqlite3_finalize(stmt);
    return SBX_OK;
}

bool sbx_store_has(sbx_store_t *store, const char hash_hex[SBX_HEX_HASH_LEN + 1]) {
    if (!store || !is_valid_hex64(hash_hex)) return false;

    sqlite3_stmt *stmt = NULL;
    const char *sql = "SELECT 1 FROM chunks WHERE hash = ?1;";
    if (sqlite3_prepare_v2(store->db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return false;
    }
    sqlite3_bind_text(stmt, 1, hash_hex, SBX_HEX_HASH_LEN, SQLITE_STATIC);
    bool found = (sqlite3_step(stmt) == SQLITE_ROW);
    sqlite3_finalize(stmt);
    return found;
}

sbx_err_t sbx_store_put(
    sbx_store_t *store,
    const char expected_hash_hex[SBX_HEX_HASH_LEN + 1],
    const uint8_t *blob,
    size_t blob_len
) {
    if (!store || !is_valid_hex64(expected_hash_hex) || (!blob && blob_len > 0)) {
        return SBX_ERR_INVALID;
    }

    /* Zero-knowledge integrity check: verify ciphertext hash matches blob bytes */
    uint8_t actual_hash[SBX_HASH_LEN];
    char actual_hex[SBX_HEX_HASH_LEN + 1];
    sbx_blake3(blob, blob_len, actual_hash);
    sbx_bytes_to_hex(actual_hash, SBX_HASH_LEN, actual_hex);
    if (strcmp(actual_hex, expected_hash_hex) != 0) {
        return SBX_ERR_CORRUPT;
    }

    /* Idempotent: already stored */
    if (sbx_store_has(store, expected_hash_hex)) {
        return SBX_OK;
    }

    /* Enforce quota */
    if (store->quota_bytes > 0) {
        sbx_store_stats_t stats;
        sbx_err_t serr = sbx_store_stats(store, &stats);
        if (serr != SBX_OK) return serr;
        if (stats.used_bytes + (uint64_t)blob_len > store->quota_bytes) {
            return SBX_ERR_QUOTA;
        }
    }

    char parent[SBX_MAX_PATH];
    char path[SBX_MAX_PATH];
    char tmp_path[SBX_MAX_PATH + 32];
    chunk_parent_dir(store, expected_hash_hex, parent, sizeof(parent));
    chunk_path(store, expected_hash_hex, path, sizeof(path));
    snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%llu", path, (unsigned long long)sbx_now_ms());

    sbx_err_t derr = sbx_mkdir_p(parent);
    if (derr != SBX_OK) return derr;

    FILE *f = fopen(tmp_path, "wb");
    if (!f) return SBX_ERR_IO;
    if (blob_len > 0 && fwrite(blob, 1, blob_len, f) != blob_len) {
        fclose(f);
        unlink(tmp_path);
        return SBX_ERR_IO;
    }
    if (fclose(f) != 0) {
        unlink(tmp_path);
        return SBX_ERR_IO;
    }
    if (sbx_atomic_replace(tmp_path, path) != SBX_OK) {
        unlink(tmp_path);
        return SBX_ERR_IO;
    }

    uint64_t now = sbx_now_sec();
    sqlite3_stmt *stmt = NULL;
    const char *sql =
        "INSERT OR REPLACE INTO chunks(hash, size, created_at, last_accessed) "
        "VALUES(?1, ?2, ?3, ?4);";
    if (sqlite3_prepare_v2(store->db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return SBX_ERR_DB;
    }
    sqlite3_bind_text(stmt, 1, expected_hash_hex, SBX_HEX_HASH_LEN, SQLITE_STATIC);
    sqlite3_bind_int64(stmt, 2, (sqlite3_int64)blob_len);
    sqlite3_bind_int64(stmt, 3, (sqlite3_int64)now);
    sqlite3_bind_int64(stmt, 4, (sqlite3_int64)now);

    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return (rc == SQLITE_DONE) ? SBX_OK : SBX_ERR_DB;
}

sbx_err_t sbx_store_get(
    sbx_store_t *store,
    const char hash_hex[SBX_HEX_HASH_LEN + 1],
    uint8_t **out_blob,
    size_t *out_len
) {
    if (!store || !is_valid_hex64(hash_hex) || !out_blob || !out_len) {
        return SBX_ERR_INVALID;
    }

    char path[SBX_MAX_PATH];
    chunk_path(store, hash_hex, path, sizeof(path));

    FILE *f = fopen(path, "rb");
    if (!f) return SBX_ERR_NOT_FOUND;

    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return SBX_ERR_IO;
    }
    long sz = ftell(f);
    if (sz < 0) {
        fclose(f);
        return SBX_ERR_IO;
    }
    rewind(f);

    uint8_t *buf = (uint8_t *)malloc((size_t)sz > 0 ? (size_t)sz : 1);
    if (!buf) {
        fclose(f);
        return SBX_ERR_NOMEM;
    }
    if (sz > 0 && fread(buf, 1, (size_t)sz, f) != (size_t)sz) {
        free(buf);
        fclose(f);
        return SBX_ERR_IO;
    }
    fclose(f);

    /* Verify integrity on read to detect bit rot or tampering on storage disk */
    uint8_t actual_hash[SBX_HASH_LEN];
    char actual_hex[SBX_HEX_HASH_LEN + 1];
    sbx_blake3(buf, (size_t)sz, actual_hash);
    sbx_bytes_to_hex(actual_hash, SBX_HASH_LEN, actual_hex);
    if (strcmp(actual_hex, hash_hex) != 0) {
        free(buf);
        return SBX_ERR_CORRUPT;
    }

    *out_blob = buf;
    *out_len  = (size_t)sz;
    return SBX_OK;
}

sbx_err_t sbx_store_delete(sbx_store_t *store, const char hash_hex[SBX_HEX_HASH_LEN + 1]) {
    if (!store || !is_valid_hex64(hash_hex)) return SBX_ERR_INVALID;

    char path[SBX_MAX_PATH];
    chunk_path(store, hash_hex, path, sizeof(path));
    unlink(path);

    sqlite3_stmt *stmt = NULL;
    const char *sql = "DELETE FROM chunks WHERE hash = ?1;";
    if (sqlite3_prepare_v2(store->db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return SBX_ERR_DB;
    }
    sqlite3_bind_text(stmt, 1, hash_hex, SBX_HEX_HASH_LEN, SQLITE_STATIC);
    sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return SBX_OK;
}

sbx_err_t sbx_store_set_head(sbx_store_t *store, const sbx_folder_head_t *head) {
    if (!store || !head || !head->folder_id[0] || !is_valid_hex64(head->manifest_hash)) {
        return SBX_ERR_INVALID;
    }

    sqlite3_stmt *stmt = NULL;
    const char *sql =
        "INSERT INTO folder_heads(folder_id, manifest_hash, revision, updated_at, updated_by) "
        "VALUES(?1, ?2, ?3, ?4, ?5) "
        "ON CONFLICT(folder_id) DO UPDATE SET "
        "manifest_hash=excluded.manifest_hash, revision=excluded.revision, "
        "updated_at=excluded.updated_at, updated_by=excluded.updated_by "
        "WHERE excluded.revision >= folder_heads.revision;";

    if (sqlite3_prepare_v2(store->db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return SBX_ERR_DB;
    }
    sqlite3_bind_text(stmt, 1, head->folder_id, -1, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 2, head->manifest_hash, SBX_HEX_HASH_LEN, SQLITE_STATIC);
    sqlite3_bind_int64(stmt, 3, (sqlite3_int64)head->revision);
    sqlite3_bind_int64(stmt, 4, (sqlite3_int64)head->updated_at);
    sqlite3_bind_text(stmt, 5, head->updated_by, -1, SQLITE_STATIC);

    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return (rc == SQLITE_DONE) ? SBX_OK : SBX_ERR_DB;
}

sbx_err_t sbx_store_get_head(sbx_store_t *store, const char *folder_id, sbx_folder_head_t *out_head) {
    if (!store || !folder_id || !out_head) return SBX_ERR_INVALID;

    sqlite3_stmt *stmt = NULL;
    const char *sql =
        "SELECT folder_id, manifest_hash, revision, updated_at, updated_by "
        "FROM folder_heads WHERE folder_id = ?1;";
    if (sqlite3_prepare_v2(store->db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return SBX_ERR_DB;
    }
    sqlite3_bind_text(stmt, 1, folder_id, -1, SQLITE_STATIC);

    int rc = sqlite3_step(stmt);
    if (rc != SQLITE_ROW) {
        sqlite3_finalize(stmt);
        return SBX_ERR_NOT_FOUND;
    }

    memset(out_head, 0, sizeof(*out_head));
    snprintf(out_head->folder_id, sizeof(out_head->folder_id), "%s", (const char *)sqlite3_column_text(stmt, 0));
    snprintf(out_head->manifest_hash, sizeof(out_head->manifest_hash), "%s", (const char *)sqlite3_column_text(stmt, 1));
    out_head->revision   = (uint64_t)sqlite3_column_int64(stmt, 2);
    out_head->updated_at = (uint64_t)sqlite3_column_int64(stmt, 3);
    snprintf(out_head->updated_by, sizeof(out_head->updated_by), "%s", (const char *)sqlite3_column_text(stmt, 4));
    sqlite3_finalize(stmt);
    return SBX_OK;
}

sbx_err_t sbx_store_list_heads(sbx_store_t *store, sbx_folder_head_t **out_heads, size_t *out_count) {
    if (!store || !out_heads || !out_count) return SBX_ERR_INVALID;
    *out_heads = NULL;
    *out_count = 0;

    sqlite3_stmt *stmt = NULL;
    const char *sql = "SELECT folder_id, manifest_hash, revision, updated_at, updated_by FROM folder_heads;";
    if (sqlite3_prepare_v2(store->db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return SBX_ERR_DB;
    }

    size_t cap = 8, count = 0;
    sbx_folder_head_t *arr = (sbx_folder_head_t *)calloc(cap, sizeof(sbx_folder_head_t));
    if (!arr) {
        sqlite3_finalize(stmt);
        return SBX_ERR_NOMEM;
    }

    while (sqlite3_step(stmt) == SQLITE_ROW) {
        if (count == cap) {
            cap *= 2;
            sbx_folder_head_t *n = (sbx_folder_head_t *)realloc(arr, cap * sizeof(sbx_folder_head_t));
            if (!n) {
                free(arr);
                sqlite3_finalize(stmt);
                return SBX_ERR_NOMEM;
            }
            arr = n;
        }
        sbx_folder_head_t *h = &arr[count++];
        memset(h, 0, sizeof(*h));
        snprintf(h->folder_id, sizeof(h->folder_id), "%s", (const char *)sqlite3_column_text(stmt, 0));
        snprintf(h->manifest_hash, sizeof(h->manifest_hash), "%s", (const char *)sqlite3_column_text(stmt, 1));
        h->revision   = (uint64_t)sqlite3_column_int64(stmt, 2);
        h->updated_at = (uint64_t)sqlite3_column_int64(stmt, 3);
        snprintf(h->updated_by, sizeof(h->updated_by), "%s", (const char *)sqlite3_column_text(stmt, 4));
    }

    sqlite3_finalize(stmt);
    *out_heads = arr;
    *out_count = count;
    return SBX_OK;
}
