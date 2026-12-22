#include "syncbox/crypto.h"
#include "syncbox/net.h"
#include "syncbox/node.h"
#include "syncbox/store.h"

#include <assert.h>
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Recursively verify that a secret plaintext marker NEVER appears anywhere in a directory tree */
static bool dir_contains_string(const char *dir, const char *needle) {
    DIR *d = opendir(dir);
    if (!d) return false;
    struct dirent *ent;
    size_t nlen = strlen(needle);
    while ((ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
        char path[1024];
        snprintf(path, sizeof(path), "%s/%s", dir, ent->d_name);
        struct stat st;
        if (lstat(path, &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            if (dir_contains_string(path, needle)) {
                closedir(d);
                return true;
            }
        } else if (S_ISREG(st.st_mode)) {
            FILE *f = fopen(path, "rb");
            if (!f) continue;
            fseek(f, 0, SEEK_END);
            long sz = ftell(f);
            rewind(f);
            if (sz > 0 && sz < 2 * 1024 * 1024) {
                char *buf = (char *)malloc((size_t)sz + 1);
                if (buf) {
                    size_t r = fread(buf, 1, (size_t)sz, f);
                    buf[r] = '\0';
                    for (size_t i = 0; i + nlen <= r; i++) {
                        if (memcmp(buf + i, needle, nlen) == 0) {
                            free(buf);
                            fclose(f);
                            closedir(d);
                            return true;
                        }
                    }
                    free(buf);
                }
            }
            fclose(f);
        }
    }
    closedir(d);
    return false;
}

/* End-to-end 3-node P2P test:
 * - Node A (Laptop Sync Client): creates files including a 180 KiB multi-chunk file & secret text.
 * - Node B (Orange Pi Pure Storage Node): has NO vault key! Stores opaque encrypted chunks over UDP.
 * - Node C (Desktop Sync Client): connects ONLY to Node B over UDP, pulls encrypted manifest & chunks,
 *   reconstructs exact plaintext files!
 * Also verifies:
 * 1) UDP hole-punch handshake succeeds between nodes.
 * 2) Plaintext file content AND filenames NEVER appear on Node B's disk (zero-knowledge!).
 * 3) Modifying a file on Node C propagates back through Node B to Node A. */
int main(void) {
    char root[] = "/tmp/sbx_p2p_e2e_XXXXXX";
    assert(mkdtemp(root) != NULL);

    char dir_a[512], dir_b[512], dir_c[512];
    char fold_a[512], fold_c[512];
    snprintf(dir_a, sizeof(dir_a), "%s/node_a", root);
    snprintf(dir_b, sizeof(dir_b), "%s/node_b_orangepi", root);
    snprintf(dir_c, sizeof(dir_c), "%s/node_c", root);
    snprintf(fold_a, sizeof(fold_a), "%s/folder_a", root);
    snprintf(fold_c, sizeof(fold_c), "%s/folder_c", root);
    assert(sbx_mkdir_p(fold_a) == SBX_OK);
    assert(sbx_mkdir_p(fold_c) == SBX_OK);

    /* Generate vault master key */
    sbx_vault_keys_t vk;
    assert(sbx_vault_keygen(&vk) == SBX_OK);
    char phrase[SBX_PHRASE_MAX_LEN];
    assert(sbx_encode_pairing_phrase(vk.master_key, phrase, sizeof(phrase)) == SBX_OK);

    /* Ensure pure storage node REFUSES a vault key if accidentally passed */
    assert(sbx_node_init(dir_b, "orange-pi", SBX_ROLE_STORAGE, phrase, vk.vault_id_hex, 50 * 1024 * 1024, NULL, NULL) == SBX_ERR_INVALID);

    /* Initialize Node B (Orange Pi pure zero-knowledge storage node — NO vault key!) */
    assert(sbx_node_init(dir_b, "orange-pi", SBX_ROLE_STORAGE, NULL, vk.vault_id_hex, 50 * 1024 * 1024, NULL, NULL) == SBX_OK);

    /* Initialize Node A (Laptop) and Node C (Desktop) with the same pairing phrase */
    assert(sbx_node_init(dir_a, "laptop", SBX_ROLE_CLIENT, phrase, NULL, 0, NULL, NULL) == SBX_OK);
    assert(sbx_node_init(dir_c, "desktop", SBX_ROLE_CLIENT, phrase, NULL, 0, NULL, NULL) == SBX_OK);

    assert(sbx_node_folder_add(dir_a, "my-docs", "My Docs", fold_a) == SBX_OK);
    assert(sbx_node_folder_add(dir_c, "my-docs", "My Docs", fold_c) == SBX_OK);

    /* Start all 3 nodes on ephemeral UDP ports */
    sbx_node_t *node_b = NULL, *node_a = NULL, *node_c = NULL;
    assert(sbx_node_open(dir_b, 0, &node_b) == SBX_OK);
    assert(sbx_node_open(dir_a, 0, &node_a) == SBX_OK);
    assert(sbx_node_open(dir_c, 0, &node_c) == SBX_OK);

    uint16_t port_b = sbx_udp_peer_port(sbx_node_udp(node_b));
    assert(port_b > 0);

    /* Register Node B as a peer on Node A and Node C (Notice A & C do NOT connect directly!) */
    sbx_peer_info_t peer_b;
    memset(&peer_b, 0, sizeof(peer_b));
    snprintf(peer_b.device_id, sizeof(peer_b.device_id), "%s", sbx_node_config(node_b)->identity.device_id);
    snprintf(peer_b.name, sizeof(peer_b.name), "orange-pi");
    peer_b.role = SBX_ROLE_STORAGE;
    snprintf(peer_b.active_ep.ip, sizeof(peer_b.active_ep.ip), "127.0.0.1");
    peer_b.active_ep.port = port_b;
    peer_b.lan_ep = peer_b.active_ep;
    peer_b.tier = SBX_CONN_LAN_DIRECT;

    assert(sbx_node_add_peer(node_a, &peer_b) == SBX_OK);
    assert(sbx_node_add_peer(node_c, &peer_b) == SBX_OK);

    /* Test UDP hole-punch handshake between Node A and Node B */
    assert(sbx_udp_punch(sbx_node_udp(node_a), &peer_b.active_ep, 1500) == SBX_OK);
    printf("[PASS] UDP hole-punch handshake (Node A <-> Orange Pi)\n");

    /* Create secret text file + 180 KiB multi-chunk binary file on Node A */
    const char *secret_content = "SUPER_SECRET_DIARY_ENTRY_42918";
    const char *secret_filename = "secret_tax_return_2026.txt";

    char path_txt_a[600], path_bin_a[600];
    snprintf(path_txt_a, sizeof(path_txt_a), "%s/%s", fold_a, secret_filename);
    snprintf(path_bin_a, sizeof(path_bin_a), "%s/photo_180k.bin", fold_a);

    FILE *f = fopen(path_txt_a, "wb");
    assert(f != NULL);
    fwrite(secret_content, 1, strlen(secret_content), f);
    fclose(f);

    size_t bin_len = 180 * 1024;
    uint8_t *bin_data = (uint8_t *)malloc(bin_len);
    uint64_t rng = 0x123456789ABCDEF0ULL;
    for (size_t i = 0; i < bin_len; i++) {
        rng += 0x9E3779B97F4A7C15ULL;
        uint64_t z = rng;
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        bin_data[i] = (uint8_t)(z >> 31);
    }
    f = fopen(path_bin_a, "wb");
    assert(f != NULL);
    fwrite(bin_data, 1, bin_len, f);
    fclose(f);

    /* Sync Node A -> pushes encrypted chunks & encrypted manifest over UDP to Node B */
    assert(sbx_node_sync_once(node_a) == SBX_OK);

    sbx_store_stats_t b_stats;
    assert(sbx_store_stats(sbx_node_store(node_b), &b_stats) == SBX_OK);
    assert(b_stats.chunk_count >= 3);
    assert(b_stats.used_bytes > bin_len);
    printf("[PASS] Node A pushed %llu encrypted chunks (%llu bytes) over UDP to Orange Pi\n",
           (unsigned long long)b_stats.chunk_count, (unsigned long long)b_stats.used_bytes);

    /* ZERO-KNOWLEDGE ASSERTION: Neither file content NOR filename may exist anywhere on Orange Pi's disk! */
    assert(!dir_contains_string(dir_b, secret_content));
    assert(!dir_contains_string(dir_b, secret_filename));
    printf("[PASS] Zero-knowledge check: Orange Pi disk contains ZERO plaintext content or filenames\n");

    /* Sync Node C <- pulls encrypted manifest & encrypted chunks over UDP from Orange Pi & reconstructs */
    assert(sbx_node_sync_once(node_c) == SBX_OK);

    char path_txt_c[600], path_bin_c[600];
    snprintf(path_txt_c, sizeof(path_txt_c), "%s/%s", fold_c, secret_filename);
    snprintf(path_bin_c, sizeof(path_bin_c), "%s/photo_180k.bin", fold_c);

    f = fopen(path_txt_c, "rb");
    assert(f != NULL);
    char got_txt[128] = {0};
    size_t rn = fread(got_txt, 1, sizeof(got_txt) - 1, f);
    fclose(f);
    assert(rn == strlen(secret_content) && strcmp(got_txt, secret_content) == 0);

    f = fopen(path_bin_c, "rb");
    assert(f != NULL);
    uint8_t *got_bin = (uint8_t *)malloc(bin_len);
    assert(fread(got_bin, 1, bin_len, f) == bin_len);
    fclose(f);
    assert(memcmp(got_bin, bin_data, bin_len) == 0);
    printf("[PASS] Node C reconstructed both text & 180 KiB multi-chunk binary byte-identically from Orange Pi\n");

    /* Bidirectional test: modify file on Node C -> sync to Orange Pi -> sync to Node A */
    const char *updated = "UPDATED_FROM_DESKTOP_CLIENT_999";
    f = fopen(path_txt_c, "wb");
    assert(f != NULL);
    fwrite(updated, 1, strlen(updated), f);
    fclose(f);

    assert(sbx_node_sync_once(node_c) == SBX_OK);
    assert(sbx_node_sync_once(node_a) == SBX_OK);

    f = fopen(path_txt_a, "rb");
    assert(f != NULL);
    memset(got_txt, 0, sizeof(got_txt));
    rn = fread(got_txt, 1, sizeof(got_txt) - 1, f);
    fclose(f);
    assert(rn == strlen(updated) && strcmp(got_txt, updated) == 0);
    printf("[PASS] Bidirectional sync (Node C -> Orange Pi -> Node A) succeeded\n");

    free(got_bin);
    free(bin_data);
    sbx_node_close(node_a);
    sbx_node_close(node_c);
    sbx_node_close(node_b);
    printf("All P2P integration tests passed!\n");
    return 0;
}
