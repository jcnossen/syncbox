#ifndef SYNCBOX_MANIFEST_H
#define SYNCBOX_MANIFEST_H

#include "syncbox/crypto.h"
#include "syncbox/store.h"
#include "syncbox/types.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    char     ct_hash[SBX_HEX_HASH_LEN + 1]; /* ciphertext hash stored in chunk store */
    char     pt_hash[SBX_HEX_HASH_LEN + 1]; /* plaintext hash for key derivation & verify */
    uint32_t plain_size;                    /* plaintext bytes in this chunk */
} sbx_chunk_ref_t;

typedef struct {
    char            path[SBX_MAX_PATH];     /* relative POSIX path inside folder */
    uint64_t        size;
    uint64_t        mtime_ms;
    uint32_t        mode;
    bool            deleted;
    char            file_hash[SBX_HEX_HASH_LEN + 1];
    sbx_chunk_ref_t *chunks;
    size_t          chunk_count;
} sbx_file_entry_t;

typedef struct {
    char             folder_id[128];
    char             folder_name[256];
    uint64_t         revision;
    uint64_t         updated_at;
    char             updated_by[SBX_DEVICE_ID_LEN + 1];
    sbx_file_entry_t *files;
    size_t           file_count;
} sbx_manifest_t;

/* Callback used when applying a remote manifest and a chunk is missing locally */
typedef sbx_err_t (*sbx_fetch_chunk_fn)(
    const char ct_hash[SBX_HEX_HASH_LEN + 1],
    uint8_t **out_blob,
    size_t *out_len,
    void *ctx
);

void sbx_manifest_free(sbx_manifest_t *m);

/* Serialize / parse manifest to/from compact JSON (also compatible with Web Viewer JS) */
sbx_err_t sbx_manifest_to_json(const sbx_manifest_t *m, char **out_json, size_t *out_len);
sbx_err_t sbx_manifest_from_json(const char *json, size_t len, sbx_manifest_t *out);

/* Scan a local directory, chunk & encrypt all files into store using folder keys,
 * and produce a new manifest + store its encrypted manifest blob in store.
 * If prev_manifest is provided, deleted files are tracked as tombstones and revision increments. */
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
);

/* Reconstruct all files described in a decrypted manifest into local_dir.
 * Fetches missing encrypted chunks via fetch_fn (if non-NULL), stores them locally,
 * decrypts and verifies every chunk, and writes files atomically. */
sbx_err_t sbx_manifest_apply_to_folder(
    const sbx_manifest_t *manifest,
    const char *local_dir,
    const sbx_folder_keys_t *fkeys,
    sbx_store_t *store,
    sbx_fetch_chunk_fn fetch_fn,
    void *fetch_ctx
);

#ifdef __cplusplus
}
#endif

#endif /* SYNCBOX_MANIFEST_H */
