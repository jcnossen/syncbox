#ifndef SYNCBOX_CRYPTO_H
#define SYNCBOX_CRYPTO_H

#include "syncbox/types.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Vault Master Key (VMK).
 * Storage-only nodes NEVER hold this struct; they only hold vault_id. */
typedef struct {
    uint8_t master_key[SBX_KEY_LEN];
    uint8_t vault_id[SBX_HASH_LEN];
    char    vault_id_hex[SBX_HEX_HASH_LEN + 1];
} sbx_vault_keys_t;

/* Per-Folder Keys (FK).
 * Derived from VMK + folder_id (or standalone when opened from a #k=... share link).
 * Sharing FK reveals ONLY this single folder — never VMK or any other folder. */
typedef struct {
    uint8_t folder_key[SBX_KEY_LEN];
    uint8_t folder_key_id[SBX_HASH_LEN];
    uint8_t chunk_key_secret[SBX_KEY_LEN];
    uint8_t chunk_nonce_secret[SBX_KEY_LEN];
    uint8_t manifest_key[SBX_KEY_LEN];
} sbx_folder_keys_t;

/* Persistent device cryptographic identity */
typedef struct {
    uint8_t ed25519_sk[64];
    uint8_t ed25519_pk[32];
    uint8_t x25519_sk[32];
    uint8_t x25519_pk[32];
    char    device_id[SBX_DEVICE_ID_LEN + 1];
} sbx_device_identity_t;

/* BLAKE3 helpers */
void sbx_blake3(const uint8_t *data, size_t len, uint8_t out[SBX_HASH_LEN]);
void sbx_blake3_keyed(const uint8_t key[SBX_KEY_LEN], const uint8_t *data, size_t len, uint8_t out[SBX_HASH_LEN]);
void sbx_blake3_derive_key(const char *context, const uint8_t *material, size_t material_len, uint8_t out[SBX_KEY_LEN]);

/* Vault Master Key lifecycle & pairing phrase */
sbx_err_t sbx_vault_keygen(sbx_vault_keys_t *out);
void      sbx_vault_derive(const uint8_t master_key[SBX_KEY_LEN], sbx_vault_keys_t *out);
void      sbx_vault_wipe(sbx_vault_keys_t *keys);

/* Per-Folder Key derivation (from VMK + folder_id, or directly from a raw 32-byte FK) */
void sbx_folder_derive_from_vault(const sbx_vault_keys_t *vault, const char *folder_id, sbx_folder_keys_t *out);
void sbx_folder_derive_from_key(const uint8_t folder_key[SBX_KEY_LEN], sbx_folder_keys_t *out);
void sbx_folder_keys_wipe(sbx_folder_keys_t *fkeys);

/* URL-safe base64 encoding for #k=... share link fragments (32 bytes -> 43 chars, no padding) */
void      sbx_base64url_encode(const uint8_t *in, size_t in_len, char *out);
sbx_err_t sbx_base64url_decode(const char *in, uint8_t *out, size_t *out_len);

/* Pairing phrase format: "SBX1-" followed by 11 groups of 5 Crockford-Base32 chars. */
#define SBX_PHRASE_MAX_LEN 128
sbx_err_t sbx_encode_pairing_phrase(const uint8_t master_key[SBX_KEY_LEN], char *out, size_t out_cap);
sbx_err_t sbx_decode_pairing_phrase(const char *phrase, uint8_t master_key_out[SBX_KEY_LEN]);

/* Device identity */
sbx_err_t sbx_device_identity_generate(sbx_device_identity_t *out);
void      sbx_device_identity_from_seed(const uint8_t seed[32], sbx_device_identity_t *out);

/* Convergent per-folder chunk encryption/decryption (XChaCha20-Poly1305)
 * Encrypted blob layout: nonce[24] || mac[16] || ciphertext[plain_len]
 * Total blob size = plain_len + SBX_CHUNK_OVERHEAD (40 bytes). */
sbx_err_t sbx_encrypt_chunk(
    const sbx_folder_keys_t *fkeys,
    const uint8_t *plaintext,
    size_t plain_len,
    uint8_t *out_blob,
    size_t *out_blob_len,
    uint8_t out_plaintext_hash[SBX_HASH_LEN],
    uint8_t out_ciphertext_hash[SBX_HASH_LEN]
);

sbx_err_t sbx_decrypt_chunk(
    const sbx_folder_keys_t *fkeys,
    const uint8_t *blob,
    size_t blob_len,
    const uint8_t expected_plaintext_hash[SBX_HASH_LEN],
    uint8_t *out_plaintext,
    size_t *out_plain_len
);

/* Manifest & metadata encryption (random 24-byte nonce + XChaCha20-Poly1305)
 * Blob layout: nonce[24] || mac[16] || ciphertext[plain_len] */
sbx_err_t sbx_encrypt_manifest(
    const sbx_folder_keys_t *fkeys,
    const char *folder_id,
    const uint8_t *plaintext,
    size_t plain_len,
    uint8_t *out_blob,
    size_t *out_blob_len,
    uint8_t out_manifest_hash[SBX_HASH_LEN]
);

sbx_err_t sbx_decrypt_manifest(
    const sbx_folder_keys_t *fkeys,
    const char *folder_id,
    const uint8_t *blob,
    size_t blob_len,
    uint8_t *out_plaintext,
    size_t *out_plain_len
);

#ifdef __cplusplus
}
#endif

#endif /* SYNCBOX_CRYPTO_H */
