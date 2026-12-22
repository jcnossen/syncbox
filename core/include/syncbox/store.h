#ifndef SYNCBOX_STORE_H
#define SYNCBOX_STORE_H

#include "syncbox/types.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct sbx_store sbx_store_t;

typedef struct {
    uint64_t quota_bytes;
    uint64_t used_bytes;
    uint64_t chunk_count;
} sbx_store_stats_t;

typedef struct {
    char     folder_id[128];
    char     manifest_hash[SBX_HEX_HASH_LEN + 1];
    uint64_t revision;
    uint64_t updated_at;
    char     updated_by[SBX_DEVICE_ID_LEN + 1];
} sbx_folder_head_t;

/* Open or create a zero-knowledge chunk store in data_dir.
 * quota_bytes == 0 means unlimited.
 * Notice: NO vault key is passed! Storage nodes remain strictly zero-knowledge. */
sbx_err_t sbx_store_open(const char *data_dir, uint64_t quota_bytes, sbx_store_t **out_store);
void      sbx_store_close(sbx_store_t *store);

/* Set or update quota at runtime. */
sbx_err_t sbx_store_set_quota(sbx_store_t *store, uint64_t quota_bytes);
sbx_err_t sbx_store_stats(sbx_store_t *store, sbx_store_stats_t *out_stats);

/* Store an encrypted blob addressed by its ciphertext hash.
 * Verifies BLAKE3(blob) == expected_hash_hex and enforces quota_bytes.
 * Idempotent if chunk already exists. */
sbx_err_t sbx_store_put(
    sbx_store_t *store,
    const char expected_hash_hex[SBX_HEX_HASH_LEN + 1],
    const uint8_t *blob,
    size_t blob_len
);

/* Check whether a chunk exists locally. */
bool sbx_store_has(sbx_store_t *store, const char hash_hex[SBX_HEX_HASH_LEN + 1]);

/* Read an encrypted blob from disk, verifying BLAKE3(blob) == hash_hex.
 * Caller frees *out_blob with free(). */
sbx_err_t sbx_store_get(
    sbx_store_t *store,
    const char hash_hex[SBX_HEX_HASH_LEN + 1],
    uint8_t **out_blob,
    size_t *out_len
);

/* Delete a chunk and reclaim quota space. */
sbx_err_t sbx_store_delete(sbx_store_t *store, const char hash_hex[SBX_HEX_HASH_LEN + 1]);

/* Folder head pointers (opaque metadata: folder_id -> latest encrypted manifest_hash) */
sbx_err_t sbx_store_set_head(sbx_store_t *store, const sbx_folder_head_t *head);
sbx_err_t sbx_store_get_head(sbx_store_t *store, const char *folder_id, sbx_folder_head_t *out_head);

/* List all known folder heads. Caller frees *out_heads. */
sbx_err_t sbx_store_list_heads(sbx_store_t *store, sbx_folder_head_t **out_heads, size_t *out_count);

#ifdef __cplusplus
}
#endif

#endif /* SYNCBOX_STORE_H */
