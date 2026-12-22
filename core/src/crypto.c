#include "syncbox/crypto.h"

#include "blake3.h"
#include "monocypher.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

void sbx_blake3(const uint8_t *data, size_t len, uint8_t out[SBX_HASH_LEN]) {
    blake3_hasher hasher;
    blake3_hasher_init(&hasher);
    if (len > 0) {
        blake3_hasher_update(&hasher, data, len);
    }
    blake3_hasher_finalize(&hasher, out, SBX_HASH_LEN);
}

void sbx_blake3_keyed(const uint8_t key[SBX_KEY_LEN], const uint8_t *data, size_t len, uint8_t out[SBX_HASH_LEN]) {
    blake3_hasher hasher;
    blake3_hasher_init_keyed(&hasher, key);
    if (len > 0) {
        blake3_hasher_update(&hasher, data, len);
    }
    blake3_hasher_finalize(&hasher, out, SBX_HASH_LEN);
}

void sbx_blake3_derive_key(const char *context, const uint8_t *material, size_t material_len, uint8_t out[SBX_KEY_LEN]) {
    blake3_hasher hasher;
    blake3_hasher_init_derive_key(&hasher, context);
    if (material_len > 0) {
        blake3_hasher_update(&hasher, material, material_len);
    }
    blake3_hasher_finalize(&hasher, out, SBX_KEY_LEN);
}

void sbx_vault_derive(const uint8_t master_key[SBX_KEY_LEN], sbx_vault_keys_t *out) {
    memcpy(out->master_key, master_key, SBX_KEY_LEN);
    sbx_blake3_derive_key("syncbox v1 vault-id", master_key, SBX_KEY_LEN, out->vault_id);
    sbx_bytes_to_hex(out->vault_id, SBX_HASH_LEN, out->vault_id_hex);
}

sbx_err_t sbx_vault_keygen(sbx_vault_keys_t *out) {
    if (!out) return SBX_ERR_INVALID;
    uint8_t raw[SBX_KEY_LEN];
    sbx_err_t err = sbx_random_bytes(raw, sizeof(raw));
    if (err != SBX_OK) return err;
    sbx_vault_derive(raw, out);
    crypto_wipe(raw, sizeof(raw));
    return SBX_OK;
}

void sbx_vault_wipe(sbx_vault_keys_t *keys) {
    if (!keys) return;
    crypto_wipe(keys, sizeof(*keys));
}

void sbx_folder_derive_from_key(const uint8_t folder_key[SBX_KEY_LEN], sbx_folder_keys_t *out) {
    memcpy(out->folder_key, folder_key, SBX_KEY_LEN);
    sbx_blake3_derive_key("syncbox v1 folder-key-id", folder_key, SBX_KEY_LEN, out->folder_key_id);
    sbx_blake3_derive_key("syncbox v1 folder-chunk-key", folder_key, SBX_KEY_LEN, out->chunk_key_secret);
    sbx_blake3_derive_key("syncbox v1 folder-chunk-nonce", folder_key, SBX_KEY_LEN, out->chunk_nonce_secret);
    sbx_blake3_derive_key("syncbox v1 folder-manifest-key", folder_key, SBX_KEY_LEN, out->manifest_key);
}

void sbx_folder_derive_from_vault(const sbx_vault_keys_t *vault, const char *folder_id, sbx_folder_keys_t *out) {
    char ctx[256];
    snprintf(ctx, sizeof(ctx), "syncbox v1 folder-key:%s", folder_id ? folder_id : "");
    uint8_t fk[SBX_KEY_LEN];
    sbx_blake3_derive_key(ctx, vault->master_key, SBX_KEY_LEN, fk);
    sbx_folder_derive_from_key(fk, out);
    crypto_wipe(fk, sizeof(fk));
}

void sbx_folder_keys_wipe(sbx_folder_keys_t *fkeys) {
    if (!fkeys) return;
    crypto_wipe(fkeys, sizeof(*fkeys));
}

void sbx_base64url_encode(const uint8_t *in, size_t in_len, char *out) {
    static const char tbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    size_t i = 0, j = 0;
    while (i < in_len) {
        size_t rem = in_len - i;
        uint32_t a = in[i++];
        uint32_t b = rem > 1 ? in[i++] : 0;
        uint32_t c = rem > 2 ? in[i++] : 0;
        uint32_t triple = (a << 16) | (b << 8) | c;
        out[j++] = tbl[(triple >> 18) & 0x3F];
        out[j++] = tbl[(triple >> 12) & 0x3F];
        if (rem > 1) out[j++] = tbl[(triple >> 6) & 0x3F];
        if (rem > 2) out[j++] = tbl[triple & 0x3F];
    }
    out[j] = '\0';
}

static int b64url_val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-' || c == '+') return 62;
    if (c == '_' || c == '/') return 63;
    return -1;
}

sbx_err_t sbx_base64url_decode(const char *in, uint8_t *out, size_t *out_len) {
    if (!in || !out || !out_len) return SBX_ERR_INVALID;
    size_t j = 0;
    uint32_t val = 0;
    int valb = -8;
    for (size_t i = 0; in[i]; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c == '=') break;
        if (isspace(c)) continue;
        int d = b64url_val(c);
        if (d < 0) return SBX_ERR_INVALID;
        val = (val << 6) | (uint32_t)d;
        valb += 6;
        if (valb >= 0) {
            out[j++] = (uint8_t)((val >> valb) & 0xFF);
            valb -= 8;
        }
    }
    *out_len = j;
    return SBX_OK;
}

/* Crockford Base32 alphabet (no I, L, O, U to avoid human transcription mistakes) */
static const char B32_ALPHA[33] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

static int b32_decode_char(char c) {
    c = (char)toupper((unsigned char)c);
    if (c == 'O') c = '0';
    if (c == 'I' || c == 'L') c = '1';
    for (int i = 0; i < 32; i++) {
        if (B32_ALPHA[i] == c) return i;
    }
    return -1;
}

sbx_err_t sbx_encode_pairing_phrase(const uint8_t master_key[SBX_KEY_LEN], char *out, size_t out_cap) {
    if (!master_key || !out || out_cap < 80) return SBX_ERR_INVALID;

    uint8_t checksum[SBX_HASH_LEN];
    sbx_blake3_derive_key("syncbox v1 phrase-checksum", master_key, SBX_KEY_LEN, checksum);

    uint8_t payload[34];
    memcpy(payload, master_key, 32);
    payload[32] = checksum[0];
    payload[33] = checksum[1];

    char raw_chars[56];
    uint32_t acc = 0;
    int bits = 0;
    size_t idx = 0;
    for (size_t i = 0; i < sizeof(payload); i++) {
        acc = (acc << 8) | payload[i];
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            raw_chars[idx++] = B32_ALPHA[(acc >> bits) & 0x1F];
        }
    }
    if (bits > 0) {
        raw_chars[idx++] = B32_ALPHA[(acc << (5 - bits)) & 0x1F];
    }
    raw_chars[idx] = '\0';

    size_t pos = 0;
    memcpy(out + pos, "SBX1-", 5);
    pos += 5;
    for (size_t i = 0; i < idx; i++) {
        if (i > 0 && (i % 5) == 0) {
            out[pos++] = '-';
        }
        out[pos++] = raw_chars[i];
    }
    out[pos] = '\0';

    crypto_wipe(payload, sizeof(payload));
    return SBX_OK;
}

sbx_err_t sbx_decode_pairing_phrase(const char *phrase, uint8_t master_key_out[SBX_KEY_LEN]) {
    if (!phrase || !master_key_out) return SBX_ERR_INVALID;

    const char *p = phrase;
    while (*p && isspace((unsigned char)*p)) p++;

    if ((p[0] == 'S' || p[0] == 's') &&
        (p[1] == 'B' || p[1] == 'b') &&
        (p[2] == 'X' || p[2] == 'x') &&
        p[3] == '1' && p[4] == '-') {
        p += 5;
    }

    uint8_t payload[36];
    size_t out_idx = 0;
    uint32_t acc = 0;
    int bits = 0;
    size_t sym_count = 0;

    for (; *p; p++) {
        if (*p == '-' || isspace((unsigned char)*p)) continue;
        int val = b32_decode_char(*p);
        if (val < 0) return SBX_ERR_INVALID;
        acc = (acc << 5) | (uint32_t)val;
        bits += 5;
        sym_count++;
        if (bits >= 8) {
            bits -= 8;
            if (out_idx >= sizeof(payload)) return SBX_ERR_INVALID;
            payload[out_idx++] = (uint8_t)((acc >> bits) & 0xFF);
        }
    }

    if (sym_count != 55 || out_idx != 34) {
        crypto_wipe(payload, sizeof(payload));
        return SBX_ERR_INVALID;
    }

    uint8_t checksum[SBX_HASH_LEN];
    sbx_blake3_derive_key("syncbox v1 phrase-checksum", payload, 32, checksum);
    if (checksum[0] != payload[32] || checksum[1] != payload[33]) {
        crypto_wipe(payload, sizeof(payload));
        return SBX_ERR_CRYPTO;
    }

    memcpy(master_key_out, payload, 32);
    crypto_wipe(payload, sizeof(payload));
    return SBX_OK;
}

void sbx_device_identity_from_seed(const uint8_t seed[32], sbx_device_identity_t *out) {
    uint8_t ed_seed[32];
    sbx_blake3_derive_key("syncbox v1 device-ed25519", seed, 32, ed_seed);
    crypto_eddsa_key_pair(out->ed25519_sk, out->ed25519_pk, ed_seed);
    crypto_wipe(ed_seed, sizeof(ed_seed));

    sbx_blake3_derive_key("syncbox v1 device-x25519", seed, 32, out->x25519_sk);
    crypto_x25519_public_key(out->x25519_pk, out->x25519_sk);

    uint8_t id_hash[SBX_HASH_LEN];
    sbx_blake3(out->ed25519_pk, 32, id_hash);
    sbx_bytes_to_hex(id_hash, 16, out->device_id);
}

sbx_err_t sbx_device_identity_generate(sbx_device_identity_t *out) {
    if (!out) return SBX_ERR_INVALID;
    uint8_t seed[32];
    sbx_err_t err = sbx_random_bytes(seed, sizeof(seed));
    if (err != SBX_OK) return err;
    sbx_device_identity_from_seed(seed, out);
    crypto_wipe(seed, sizeof(seed));
    return SBX_OK;
}

sbx_err_t sbx_encrypt_chunk(
    const sbx_folder_keys_t *fkeys,
    const uint8_t *plaintext,
    size_t plain_len,
    uint8_t *out_blob,
    size_t *out_blob_len,
    uint8_t out_plaintext_hash[SBX_HASH_LEN],
    uint8_t out_ciphertext_hash[SBX_HASH_LEN]
) {
    if (!fkeys || (!plaintext && plain_len > 0) || !out_blob || !out_blob_len) {
        return SBX_ERR_INVALID;
    }

    uint8_t pt_hash[SBX_HASH_LEN];
    sbx_blake3(plaintext, plain_len, pt_hash);

    uint8_t chunk_key[SBX_KEY_LEN];
    uint8_t nonce_full[SBX_HASH_LEN];
    sbx_blake3_keyed(fkeys->chunk_key_secret, pt_hash, SBX_HASH_LEN, chunk_key);
    sbx_blake3_keyed(fkeys->chunk_nonce_secret, pt_hash, SBX_HASH_LEN, nonce_full);

    uint8_t *nonce = out_blob;
    uint8_t *mac   = out_blob + SBX_NONCE_LEN;
    uint8_t *ct    = out_blob + SBX_CHUNK_OVERHEAD;

    memcpy(nonce, nonce_full, SBX_NONCE_LEN);

    crypto_aead_lock(
        ct,
        mac,
        chunk_key,
        nonce,
        fkeys->folder_key_id,
        SBX_HASH_LEN,
        plaintext,
        plain_len
    );

    size_t total_len = SBX_CHUNK_OVERHEAD + plain_len;
    *out_blob_len = total_len;

    if (out_plaintext_hash) {
        memcpy(out_plaintext_hash, pt_hash, SBX_HASH_LEN);
    }
    if (out_ciphertext_hash) {
        sbx_blake3(out_blob, total_len, out_ciphertext_hash);
    }

    crypto_wipe(chunk_key, sizeof(chunk_key));
    crypto_wipe(nonce_full, sizeof(nonce_full));
    return SBX_OK;
}

sbx_err_t sbx_decrypt_chunk(
    const sbx_folder_keys_t *fkeys,
    const uint8_t *blob,
    size_t blob_len,
    const uint8_t expected_plaintext_hash[SBX_HASH_LEN],
    uint8_t *out_plaintext,
    size_t *out_plain_len
) {
    if (!fkeys || !blob || blob_len < SBX_CHUNK_OVERHEAD || !expected_plaintext_hash || !out_plain_len) {
        return SBX_ERR_INVALID;
    }
    size_t plain_len = blob_len - SBX_CHUNK_OVERHEAD;
    if (plain_len > 0 && !out_plaintext) return SBX_ERR_INVALID;

    uint8_t chunk_key[SBX_KEY_LEN];
    sbx_blake3_keyed(fkeys->chunk_key_secret, expected_plaintext_hash, SBX_HASH_LEN, chunk_key);

    const uint8_t *nonce = blob;
    const uint8_t *mac   = blob + SBX_NONCE_LEN;
    const uint8_t *ct    = blob + SBX_CHUNK_OVERHEAD;

    int res = crypto_aead_unlock(
        out_plaintext,
        mac,
        chunk_key,
        nonce,
        fkeys->folder_key_id,
        SBX_HASH_LEN,
        ct,
        plain_len
    );
    crypto_wipe(chunk_key, sizeof(chunk_key));

    if (res != 0) {
        return SBX_ERR_CRYPTO;
    }

    uint8_t actual_pt_hash[SBX_HASH_LEN];
    sbx_blake3(out_plaintext, plain_len, actual_pt_hash);
    if (crypto_verify32(actual_pt_hash, expected_plaintext_hash) != 0) {
        return SBX_ERR_CORRUPT;
    }

    *out_plain_len = plain_len;
    return SBX_OK;
}

static size_t build_manifest_ad(const sbx_folder_keys_t *fkeys, const char *folder_id, uint8_t *ad_buf, size_t ad_cap) {
    size_t fid_len = folder_id ? strlen(folder_id) : 0;
    if (SBX_HASH_LEN + fid_len > ad_cap) {
        fid_len = ad_cap - SBX_HASH_LEN;
    }
    memcpy(ad_buf, fkeys->folder_key_id, SBX_HASH_LEN);
    if (fid_len > 0) {
        memcpy(ad_buf + SBX_HASH_LEN, folder_id, fid_len);
    }
    return SBX_HASH_LEN + fid_len;
}

sbx_err_t sbx_encrypt_manifest(
    const sbx_folder_keys_t *fkeys,
    const char *folder_id,
    const uint8_t *plaintext,
    size_t plain_len,
    uint8_t *out_blob,
    size_t *out_blob_len,
    uint8_t out_manifest_hash[SBX_HASH_LEN]
) {
    if (!fkeys || (!plaintext && plain_len > 0) || !out_blob || !out_blob_len) {
        return SBX_ERR_INVALID;
    }

    uint8_t *nonce = out_blob;
    uint8_t *mac   = out_blob + SBX_NONCE_LEN;
    uint8_t *ct    = out_blob + SBX_CHUNK_OVERHEAD;

    sbx_err_t err = sbx_random_bytes(nonce, SBX_NONCE_LEN);
    if (err != SBX_OK) return err;

    uint8_t ad[256];
    size_t ad_len = build_manifest_ad(fkeys, folder_id, ad, sizeof(ad));

    crypto_aead_lock(
        ct,
        mac,
        fkeys->manifest_key,
        nonce,
        ad,
        ad_len,
        plaintext,
        plain_len
    );

    size_t total_len = SBX_CHUNK_OVERHEAD + plain_len;
    *out_blob_len = total_len;
    if (out_manifest_hash) {
        sbx_blake3(out_blob, total_len, out_manifest_hash);
    }
    return SBX_OK;
}

sbx_err_t sbx_decrypt_manifest(
    const sbx_folder_keys_t *fkeys,
    const char *folder_id,
    const uint8_t *blob,
    size_t blob_len,
    uint8_t *out_plaintext,
    size_t *out_plain_len
) {
    if (!fkeys || !blob || blob_len < SBX_CHUNK_OVERHEAD || !out_plain_len) {
        return SBX_ERR_INVALID;
    }
    size_t plain_len = blob_len - SBX_CHUNK_OVERHEAD;
    if (plain_len > 0 && !out_plaintext) return SBX_ERR_INVALID;

    const uint8_t *nonce = blob;
    const uint8_t *mac   = blob + SBX_NONCE_LEN;
    const uint8_t *ct    = blob + SBX_CHUNK_OVERHEAD;

    uint8_t ad[256];
    size_t ad_len = build_manifest_ad(fkeys, folder_id, ad, sizeof(ad));

    int res = crypto_aead_unlock(
        out_plaintext,
        mac,
        fkeys->manifest_key,
        nonce,
        ad,
        ad_len,
        ct,
        plain_len
    );
    if (res != 0) return SBX_ERR_CRYPTO;

    *out_plain_len = plain_len;
    return SBX_OK;
}
