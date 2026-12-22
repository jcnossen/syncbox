#include "syncbox/cdc.h"
#include "syncbox/crypto.h"
#include "syncbox/manifest.h"
#include "syncbox/store.h"
#include "syncbox/types.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void test_pairing_phrase_and_keys(void) {
    sbx_vault_keys_t k1;
    assert(sbx_vault_keygen(&k1) == SBX_OK);

    char phrase[SBX_PHRASE_MAX_LEN];
    assert(sbx_encode_pairing_phrase(k1.master_key, phrase, sizeof(phrase)) == SBX_OK);
    assert(strncmp(phrase, "SBX1-", 5) == 0);

    uint8_t decoded[SBX_KEY_LEN];
    assert(sbx_decode_pairing_phrase(phrase, decoded) == SBX_OK);
    assert(memcmp(k1.master_key, decoded, SBX_KEY_LEN) == 0);

    /* Corrupt one character -> must fail checksum */
    char bad_phrase[SBX_PHRASE_MAX_LEN];
    snprintf(bad_phrase, sizeof(bad_phrase), "%s", phrase);
    bad_phrase[6] = (bad_phrase[6] == 'A') ? 'B' : 'A';
    assert(sbx_decode_pairing_phrase(bad_phrase, decoded) == SBX_ERR_CRYPTO);

    /* Per-folder key isolation: Folder A key != Folder B key */
    sbx_folder_keys_t fa, fb;
    sbx_folder_derive_from_vault(&k1, "folder-a", &fa);
    sbx_folder_derive_from_vault(&k1, "folder-b", &fb);
    assert(memcmp(fa.folder_key, fb.folder_key, SBX_KEY_LEN) != 0);

    /* Base64url roundtrip for #k=... URL fragment sharing */
    char fk_b64[64];
    sbx_base64url_encode(fa.folder_key, SBX_KEY_LEN, fk_b64);
    uint8_t fk_dec[64];
    size_t fk_dec_len = 0;
    assert(sbx_base64url_decode(fk_b64, fk_dec, &fk_dec_len) == SBX_OK);
    assert(fk_dec_len == SBX_KEY_LEN);
    assert(memcmp(fk_dec, fa.folder_key, SBX_KEY_LEN) == 0);

    printf("[PASS] test_pairing_phrase_and_keys\n");
}

static void test_convergent_chunk_aead_and_isolation(void) {
    sbx_vault_keys_t v1, v2;
    assert(sbx_vault_keygen(&v1) == SBX_OK);
    assert(sbx_vault_keygen(&v2) == SBX_OK);

    sbx_folder_keys_t f1a, f1b, f2a;
    sbx_folder_derive_from_vault(&v1, "docs", &f1a);
    sbx_folder_derive_from_vault(&v1, "photos", &f1b);
    sbx_folder_derive_from_vault(&v2, "docs", &f2a);

    const char *secret = "TOP_SECRET_FINANCIAL_REPORT_2026";
    size_t slen = strlen(secret);

    uint8_t blob1[256], blob2[256], blob_other_folder[256], blob_other_vault[256];
    size_t len1 = 0, len2 = 0, len_of = 0, len_ov = 0;
    uint8_t pt1[32], ct1[32], pt2[32], ct2[32], ct_of[32], ct_ov[32];

    /* Same folder + same plaintext -> identical ciphertext (dedup!) */
    assert(sbx_encrypt_chunk(&f1a, (const uint8_t *)secret, slen, blob1, &len1, pt1, ct1) == SBX_OK);
    assert(sbx_encrypt_chunk(&f1a, (const uint8_t *)secret, slen, blob2, &len2, pt2, ct2) == SBX_OK);
    assert(len1 == len2);
    assert(memcmp(ct1, ct2, 32) == 0);
    assert(memcmp(blob1, blob2, len1) == 0);

    /* Different folder -> different ciphertext (folder isolation!) */
    assert(sbx_encrypt_chunk(&f1b, (const uint8_t *)secret, slen, blob_other_folder, &len_of, NULL, ct_of) == SBX_OK);
    assert(memcmp(ct1, ct_of, 32) != 0);

    /* Different vault -> different ciphertext (no cross-user confirmation attack!) */
    assert(sbx_encrypt_chunk(&f2a, (const uint8_t *)secret, slen, blob_other_vault, &len_ov, NULL, ct_ov) == SBX_OK);
    assert(memcmp(ct1, ct_ov, 32) != 0);

    /* Decrypt succeeds with correct folder key */
    uint8_t plain[256];
    size_t plen = 0;
    assert(sbx_decrypt_chunk(&f1a, blob1, len1, pt1, plain, &plen) == SBX_OK);
    assert(plen == slen && memcmp(plain, secret, slen) == 0);

    /* Decrypt fails with wrong folder key */
    assert(sbx_decrypt_chunk(&f1b, blob1, len1, pt1, plain, &plen) == SBX_ERR_CRYPTO);

    /* Tamper 1 bit of ciphertext -> must fail MAC check */
    blob1[len1 - 1] ^= 0x01;
    assert(sbx_decrypt_chunk(&f1a, blob1, len1, pt1, plain, &plen) == SBX_ERR_CRYPTO);

    printf("[PASS] test_convergent_chunk_aead_and_isolation\n");
}

static void test_fastcdc_and_quota_store(void) {
    char tmp_dir[] = "/tmp/sbx_test_store_XXXXXX";
    assert(mkdtemp(tmp_dir) != NULL);

    /* Test FastCDC cuts deterministic multi-chunk file (~300 KiB) */
    size_t big_len = 300 * 1024;
    uint8_t *big = (uint8_t *)malloc(big_len);
    assert(big != NULL);
    for (size_t i = 0; i < big_len; i++) {
        big[i] = (uint8_t)((i * 131 + (i >> 7) * 17) & 0xFF);
    }

    size_t off = 0, chunks = 0;
    while (off < big_len) {
        size_t cut = sbx_cdc_next_cut(big + off, big_len - off);
        assert(cut > 0 && cut <= SBX_CDC_MAX_SIZE);
        off += cut;
        chunks++;
    }
    assert(chunks >= 2);
    free(big);

    /* Test quota-enforced zero-knowledge store (quota = 200 bytes) */
    sbx_store_t *st = NULL;
    assert(sbx_store_open(tmp_dir, 200, &st) == SBX_OK);

    const uint8_t d1[120] = { 1, 2, 3, 4 };
    uint8_t h1[32];
    char h1_hex[65];
    sbx_blake3(d1, sizeof(d1), h1);
    sbx_bytes_to_hex(h1, 32, h1_hex);

    /* Reject wrong hash */
    char bad_hex[65];
    memcpy(bad_hex, h1_hex, 65);
    bad_hex[0] = (bad_hex[0] == '0') ? '1' : '0';
    assert(sbx_store_put(st, bad_hex, d1, sizeof(d1)) == SBX_ERR_CORRUPT);

    /* Accept valid chunk */
    assert(sbx_store_put(st, h1_hex, d1, sizeof(d1)) == SBX_OK);
    assert(sbx_store_has(st, h1_hex));

    /* Second 120-byte chunk exceeds 200-byte quota -> SBX_ERR_QUOTA */
    uint8_t d2[120];
    memset(d2, 0xAB, sizeof(d2));
    uint8_t h2[32];
    char h2_hex[65];
    sbx_blake3(d2, sizeof(d2), h2);
    sbx_bytes_to_hex(h2, 32, h2_hex);
    assert(sbx_store_put(st, h2_hex, d2, sizeof(d2)) == SBX_ERR_QUOTA);

    /* Read back and verify */
    uint8_t *got = NULL;
    size_t got_len = 0;
    assert(sbx_store_get(st, h1_hex, &got, &got_len) == SBX_OK);
    assert(got_len == sizeof(d1) && memcmp(got, d1, sizeof(d1)) == 0);
    free(got);

    sbx_store_close(st);
    printf("[PASS] test_fastcdc_and_quota_store\n");
}

static void test_manifest_roundtrip(void) {
    char tmp_dir[] = "/tmp/sbx_test_man_XXXXXX";
    assert(mkdtemp(tmp_dir) != NULL);

    char src_dir[512], dst_dir[512], store_dir[512];
    snprintf(src_dir, sizeof(src_dir), "%s/src", tmp_dir);
    snprintf(dst_dir, sizeof(dst_dir), "%s/dst", tmp_dir);
    snprintf(store_dir, sizeof(store_dir), "%s/store", tmp_dir);
    assert(sbx_mkdir_p(src_dir) == SBX_OK);
    assert(sbx_mkdir_p(dst_dir) == SBX_OK);

    /* Create nested files */
    char sub[512];
    snprintf(sub, sizeof(sub), "%s/nested", src_dir);
    assert(sbx_mkdir_p(sub) == SBX_OK);

    char f1[512], f2[512];
    snprintf(f1, sizeof(f1), "%s/hello.txt", src_dir);
    snprintf(f2, sizeof(f2), "%s/nested/binary.dat", src_dir);

    FILE *fp = fopen(f1, "wb");
    assert(fp != NULL);
    const char *msg = "Syncbox secret note — never plaintext on Orange Pi!";
    fwrite(msg, 1, strlen(msg), fp);
    fclose(fp);

    /* 150 KiB multi-chunk binary file */
    size_t bin_len = 150 * 1024;
    uint8_t *bin = (uint8_t *)malloc(bin_len);
    for (size_t i = 0; i < bin_len; i++) bin[i] = (uint8_t)((i * 37 + 13) & 0xFF);
    fp = fopen(f2, "wb");
    assert(fp != NULL);
    fwrite(bin, 1, bin_len, fp);
    fclose(fp);

    sbx_vault_keys_t vk;
    assert(sbx_vault_keygen(&vk) == SBX_OK);
    sbx_folder_keys_t fk;
    sbx_folder_derive_from_vault(&vk, "work", &fk);

    sbx_store_t *st = NULL;
    assert(sbx_store_open(store_dir, 0, &st) == SBX_OK);

    sbx_manifest_t m1;
    char mhash[65];
    bool changed = false;
    assert(sbx_manifest_scan_folder("work", "Work", src_dir, "devA", &fk, st, NULL, &m1, mhash, &changed) == SBX_OK);
    assert(changed && m1.file_count == 2 && m1.revision == 1);

    /* Apply to dst_dir and verify byte-identical reconstruction */
    assert(sbx_manifest_apply_to_folder(&m1, dst_dir, &fk, st, NULL, NULL) == SBX_OK);

    char rf1[512], rf2[512];
    snprintf(rf1, sizeof(rf1), "%s/hello.txt", dst_dir);
    snprintf(rf2, sizeof(rf2), "%s/nested/binary.dat", dst_dir);

    fp = fopen(rf1, "rb");
    assert(fp != NULL);
    char rbuf[128] = {0};
    size_t rn = fread(rbuf, 1, sizeof(rbuf) - 1, fp);
    fclose(fp);
    assert(rn == strlen(msg) && strcmp(rbuf, msg) == 0);

    fp = fopen(rf2, "rb");
    assert(fp != NULL);
    uint8_t *rbin = (uint8_t *)malloc(bin_len);
    assert(fread(rbin, 1, bin_len, fp) == bin_len);
    fclose(fp);
    assert(memcmp(rbin, bin, bin_len) == 0);

    free(rbin);
    free(bin);
    sbx_manifest_free(&m1);
    sbx_store_close(st);
    printf("[PASS] test_manifest_roundtrip\n");
}

int main(void) {
    test_pairing_phrase_and_keys();
    test_convergent_chunk_aead_and_isolation();
    test_fastcdc_and_quota_store();
    test_manifest_roundtrip();
    printf("All core unit tests passed!\n");
    return 0;
}
