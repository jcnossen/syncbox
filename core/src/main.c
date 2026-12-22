#include "syncbox/crypto.h"
#include "syncbox/manifest.h"
#include "syncbox/net.h"
#include "syncbox/node.h"
#include "syncbox/store.h"
#include "syncbox/types.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <io.h>
#define sbx_file_exists(p) (_access((p), 0) == 0)
#else
#include <unistd.h>
#define sbx_file_exists(p) (access((p), F_OK) == 0)
#endif

static volatile sig_atomic_t g_stop = 0;

static void on_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

static void print_usage(void) {
    printf(
        "Syncbox — Zero-Knowledge P2P File Sync & Encrypted Storage Node\n\n"
        "Usage:\n"
        "  syncbox keygen\n"
        "      Generate a new Vault Master Key pairing phrase (keep secret on trusted devices).\n\n"
        "  syncbox init --data-dir <dir> --role <client|storage|both> [options]\n"
        "      --name <device-name>          Device display name\n"
        "      --vault-key <SBX1-...>        Vault pairing phrase (client/both ONLY; forbidden on storage)\n"
        "      --vault-id <64-hex>           Public vault ID namespace (optional for storage nodes)\n"
        "      --quota <size>                Max storage quota (e.g. 500G, 100M; default unlimited)\n"
        "      --coordinator <url>           Cloudflare coordinator URL (e.g. https://syncbox.workers.dev)\n"
        "      --token <bearer-token>        Device auth token from coordinator\n\n"
        "  syncbox storage-node --data-dir <dir> --quota <size> [--port <udp>] [--coordinator <url>] [--vault-id <hex>]\n"
        "      Initialize (if needed) and run a pure zero-knowledge storage node (Orange Pi / RPi).\n\n"
        "  syncbox folder add    --data-dir <dir> --id <folder-id> --name <label> --path <local-dir>\n"
        "  syncbox folder list   --data-dir <dir>\n"
        "  syncbox folder remove --data-dir <dir> --id <folder-id>\n\n"
        "  syncbox share-key     --data-dir <dir> --id <folder-id>\n"
        "      Output the per-folder #k=... fragment key for zero-knowledge link sharing.\n\n"
        "  syncbox sync          --data-dir <dir> [--peer <ip:port>] [--port <udp>]\n"
        "  syncbox daemon        --data-dir <dir> [--port <udp>] [--peer <ip:port>] [--interval <sec>]\n"
        "  syncbox status        --data-dir <dir>\n"
        "  syncbox test-vectors\n"
        "      Emit deterministic JSON crypto vectors to verify Web Viewer JS interoperability.\n"
    );
}

static const char *arg_val(int argc, char **argv, const char *flag) {
    for (int i = 1; i + 1 < argc; i++) {
        if (strcmp(argv[i], flag) == 0) return argv[i + 1];
    }
    return NULL;
}

static int cmd_keygen(void) {
    sbx_vault_keys_t keys;
    sbx_err_t err = sbx_vault_keygen(&keys);
    if (err != SBX_OK) {
        fprintf(stderr, "keygen failed: %s\n", sbx_err_str(err));
        return 1;
    }
    char phrase[SBX_PHRASE_MAX_LEN];
    sbx_encode_pairing_phrase(keys.master_key, phrase, sizeof(phrase));
    printf("Vault Master Key generated (store safely; NEVER place on pure storage nodes!):\n\n");
    printf("  Pairing Phrase : %s\n", phrase);
    printf("  Public Vault ID: %s\n\n", keys.vault_id_hex);
    printf("Use --vault-key with the Pairing Phrase on trusted clients and the Web Viewer.\n");
    printf("Use --vault-id  with the Public Vault ID on untrusted Storage Nodes (e.g. Orange Pi).\n");
    sbx_vault_wipe(&keys);
    return 0;
}

static int cmd_test_vectors(void) {
    uint8_t mk[SBX_KEY_LEN];
    for (int i = 0; i < SBX_KEY_LEN; i++) mk[i] = (uint8_t)(i + 1);

    sbx_vault_keys_t vk;
    sbx_vault_derive(mk, &vk);

    char phrase[SBX_PHRASE_MAX_LEN];
    sbx_encode_pairing_phrase(mk, phrase, sizeof(phrase));

    const char *folder_id = "docs-folder";
    sbx_folder_keys_t fk;
    sbx_folder_derive_from_vault(&vk, folder_id, &fk);

    char fk_b64[64];
    sbx_base64url_encode(fk.folder_key, SBX_KEY_LEN, fk_b64);

    const char *sample = "Hello Syncbox zero-knowledge world!";
    uint8_t blob[256];
    size_t blob_len = 0;
    uint8_t pt_hash[SBX_HASH_LEN], ct_hash[SBX_HASH_LEN];
    sbx_encrypt_chunk(&fk, (const uint8_t *)sample, strlen(sample), blob, &blob_len, pt_hash, ct_hash);

    char pt_hex[65], ct_hex[65], blob_hex[513], fk_hex[65], mk_hex[65];
    sbx_bytes_to_hex(pt_hash, 32, pt_hex);
    sbx_bytes_to_hex(ct_hash, 32, ct_hex);
    sbx_bytes_to_hex(blob, blob_len, blob_hex);
    sbx_bytes_to_hex(fk.folder_key, 32, fk_hex);
    sbx_bytes_to_hex(mk, 32, mk_hex);

    /* Manifest vector */
    const char *mjson = "{\"v\":1,\"folder_id\":\"docs-folder\",\"folder_name\":\"Documents\",\"revision\":1,\"updated_at\":1700000000,\"updated_by\":\"dev1\",\"files\":[]}";
    uint8_t mblob[512];
    size_t mblob_len = 0;
    uint8_t mhash[SBX_HASH_LEN];
    sbx_encrypt_manifest(&fk, folder_id, (const uint8_t *)mjson, strlen(mjson), mblob, &mblob_len, mhash);
    char mblob_hex[1025], mhash_hex[65];
    sbx_bytes_to_hex(mblob, mblob_len, mblob_hex);
    sbx_bytes_to_hex(mhash, 32, mhash_hex);

    printf(
        "{\n"
        "  \"master_key_hex\": \"%s\",\n"
        "  \"pairing_phrase\": \"%s\",\n"
        "  \"vault_id_hex\": \"%s\",\n"
        "  \"folder_id\": \"%s\",\n"
        "  \"folder_key_hex\": \"%s\",\n"
        "  \"folder_key_b64url\": \"%s\",\n"
        "  \"chunk_plaintext\": \"%s\",\n"
        "  \"chunk_pt_hash\": \"%s\",\n"
        "  \"chunk_ct_hash\": \"%s\",\n"
        "  \"chunk_blob_hex\": \"%s\",\n"
        "  \"manifest_plaintext\": %s,\n"
        "  \"manifest_hash\": \"%s\",\n"
        "  \"manifest_blob_hex\": \"%s\"\n"
        "}\n",
        mk_hex, phrase, vk.vault_id_hex, folder_id, fk_hex, fk_b64,
        sample, pt_hex, ct_hex, blob_hex, mjson, mhash_hex, mblob_hex
    );
    return 0;
}

static bool parse_peer_arg(const char *s, sbx_peer_info_t *out) {
    if (!s || !out) return false;
    const char *colon = strrchr(s, ':');
    if (!colon) return false;
    memset(out, 0, sizeof(*out));
    size_t ilen = (size_t)(colon - s);
    if (ilen == 0 || ilen >= sizeof(out->active_ep.ip)) return false;
    memcpy(out->active_ep.ip, s, ilen);
    out->active_ep.port = (uint16_t)atoi(colon + 1);
    out->lan_ep = out->active_ep;
    out->tier = SBX_CONN_LAN_DIRECT;
    snprintf(out->device_id, sizeof(out->device_id), "manual-%.*s-%u", 16, out->active_ep.ip, (unsigned)out->active_ep.port);
    snprintf(out->name, sizeof(out->name), "manual-peer");
    out->role = SBX_ROLE_STORAGE;
    return out->active_ep.port > 0;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        print_usage();
        return 1;
    }

    const char *cmd = argv[1];

    if (strcmp(cmd, "keygen") == 0) {
        return cmd_keygen();
    }
    if (strcmp(cmd, "test-vectors") == 0) {
        return cmd_test_vectors();
    }

    if (strcmp(cmd, "init") == 0) {
        const char *data_dir = arg_val(argc, argv, "--data-dir");
        const char *role_s   = arg_val(argc, argv, "--role");
        const char *name     = arg_val(argc, argv, "--name");
        const char *vkey     = arg_val(argc, argv, "--vault-key");
        const char *vid      = arg_val(argc, argv, "--vault-id");
        const char *quota_s  = arg_val(argc, argv, "--quota");
        const char *coord    = arg_val(argc, argv, "--coordinator");
        const char *token    = arg_val(argc, argv, "--token");

        if (!data_dir) {
            fprintf(stderr, "error: --data-dir is required\n");
            return 1;
        }
        uint64_t quota = 0;
        if (quota_s && sbx_parse_size(quota_s, &quota) != SBX_OK) {
            fprintf(stderr, "error: invalid --quota '%s'\n", quota_s);
            return 1;
        }
        sbx_role_t role = sbx_role_parse(role_s);
        sbx_err_t err = sbx_node_init(data_dir, name, role, vkey, vid, quota, coord, token);
        if (err != SBX_OK) {
            fprintf(stderr, "init failed: %s\n", sbx_err_str(err));
            return 1;
        }
        printf("Initialized Syncbox %s node in %s\n", sbx_role_str(role), data_dir);
        return 0;
    }

    if (strcmp(cmd, "folder") == 0 && argc >= 3) {
        const char *sub = argv[2];
        const char *data_dir = arg_val(argc, argv, "--data-dir");
        if (!data_dir) {
            fprintf(stderr, "error: --data-dir is required\n");
            return 1;
        }
        if (strcmp(sub, "add") == 0) {
            const char *id   = arg_val(argc, argv, "--id");
            const char *name = arg_val(argc, argv, "--name");
            const char *path = arg_val(argc, argv, "--path");
            if (!id || !path) {
                fprintf(stderr, "error: --id and --path are required\n");
                return 1;
            }
            sbx_err_t err = sbx_node_folder_add(data_dir, id, name ? name : id, path);
            if (err != SBX_OK) {
                fprintf(stderr, "folder add failed: %s\n", sbx_err_str(err));
                return 1;
            }
            printf("Enabled folder '%s' (%s) -> %s\n", id, name ? name : id, path);
            return 0;
        } else if (strcmp(sub, "remove") == 0) {
            const char *id = arg_val(argc, argv, "--id");
            if (!id) {
                fprintf(stderr, "error: --id is required\n");
                return 1;
            }
            sbx_err_t err = sbx_node_folder_remove(data_dir, id);
            if (err != SBX_OK) {
                fprintf(stderr, "folder remove failed: %s\n", sbx_err_str(err));
                return 1;
            }
            printf("Removed folder '%s'\n", id);
            return 0;
        } else if (strcmp(sub, "list") == 0) {
            sbx_node_t *node = NULL;
            sbx_err_t err = sbx_node_open(data_dir, 0, &node);
            if (err != SBX_OK) {
                fprintf(stderr, "open failed: %s\n", sbx_err_str(err));
                return 1;
            }
            const sbx_node_cfg_t *cfg = sbx_node_config(node);
            for (size_t i = 0; i < cfg->folder_count; i++) {
                printf("  %s  (%s)  -> %s\n",
                       cfg->folders[i].folder_id, cfg->folders[i].name, cfg->folders[i].local_path);
            }
            sbx_node_close(node);
            return 0;
        }
    }

    if (strcmp(cmd, "share-key") == 0) {
        const char *data_dir = arg_val(argc, argv, "--data-dir");
        const char *id = arg_val(argc, argv, "--id");
        if (!data_dir || !id) {
            fprintf(stderr, "error: --data-dir and --id are required\n");
            return 1;
        }
        sbx_node_t *node = NULL;
        sbx_err_t err = sbx_node_open(data_dir, 0, &node);
        if (err != SBX_OK) {
            fprintf(stderr, "open failed: %s\n", sbx_err_str(err));
            return 1;
        }
        char fk_b64[64];
        err = sbx_node_folder_share_key(node, id, fk_b64);
        sbx_node_close(node);
        if (err != SBX_OK) {
            fprintf(stderr, "share-key failed: %s\n", sbx_err_str(err));
            return 1;
        }
        printf("Zero-knowledge URL fragment for folder '%s':\n  #k=%s\n", id, fk_b64);
        return 0;
    }

    if (strcmp(cmd, "status") == 0) {
        const char *data_dir = arg_val(argc, argv, "--data-dir");
        if (!data_dir) {
            fprintf(stderr, "error: --data-dir is required\n");
            return 1;
        }
        sbx_node_t *node = NULL;
        sbx_err_t err = sbx_node_open(data_dir, 0, &node);
        if (err != SBX_OK) {
            fprintf(stderr, "open failed: %s\n", sbx_err_str(err));
            return 1;
        }
        const sbx_node_cfg_t *cfg = sbx_node_config(node);
        sbx_store_stats_t stats;
        sbx_store_stats(sbx_node_store(node), &stats);
        printf("Device ID  : %s\n", cfg->identity.device_id);
        printf("Name       : %s\n", cfg->name);
        printf("Role       : %s (vault_key=%s)\n", sbx_role_str(cfg->role), cfg->has_vault_key ? "present" : "none/zero-knowledge");
        printf("Vault ID   : %s\n", cfg->vault_id_hex[0] ? cfg->vault_id_hex : "(unset)");
        printf("Chunks     : %llu (%llu bytes used", (unsigned long long)stats.chunk_count, (unsigned long long)stats.used_bytes);
        if (stats.quota_bytes > 0) printf(" / %llu bytes quota)\n", (unsigned long long)stats.quota_bytes);
        else printf(", unlimited)\n");
        printf("Folders    : %zu\n", cfg->folder_count);
        sbx_node_close(node);
        return 0;
    }

    if (strcmp(cmd, "storage-node") == 0 || strcmp(cmd, "daemon") == 0 || strcmp(cmd, "sync") == 0) {
        const char *data_dir = arg_val(argc, argv, "--data-dir");
        const char *port_s   = arg_val(argc, argv, "--port");
        const char *peer_s   = arg_val(argc, argv, "--peer");
        const char *int_s    = arg_val(argc, argv, "--interval");
        if (!data_dir) {
            fprintf(stderr, "error: --data-dir is required\n");
            return 1;
        }

        if (strcmp(cmd, "storage-node") == 0) {
            char cfg_path[SBX_MAX_PATH];
            snprintf(cfg_path, sizeof(cfg_path), "%s/config.kv", data_dir);
            if (!sbx_file_exists(cfg_path)) {
                const char *quota_s = arg_val(argc, argv, "--quota");
                const char *coord   = arg_val(argc, argv, "--coordinator");
                const char *token   = arg_val(argc, argv, "--token");
                const char *vid     = arg_val(argc, argv, "--vault-id");
                const char *name    = arg_val(argc, argv, "--name");
                uint64_t quota = 0;
                if (quota_s) (void)sbx_parse_size(quota_s, &quota);
                sbx_err_t ierr = sbx_node_init(data_dir, name ? name : "storage-node",
                                               SBX_ROLE_STORAGE, NULL, vid, quota, coord, token);
                if (ierr != SBX_OK) {
                    fprintf(stderr, "storage-node init failed: %s\n", sbx_err_str(ierr));
                    return 1;
                }
            }
        }

        int port = port_s ? atoi(port_s) : (strcmp(cmd, "sync") == 0 ? 0 : -1);
        sbx_node_t *node = NULL;
        sbx_err_t err = sbx_node_open(data_dir, port, &node);
        if (err != SBX_OK) {
            fprintf(stderr, "failed to start node: %s\n", sbx_err_str(err));
            return 1;
        }

        if (peer_s) {
            sbx_peer_info_t pi;
            if (parse_peer_arg(peer_s, &pi)) {
                sbx_node_add_peer(node, &pi);
            }
        }

        const sbx_node_cfg_t *cfg = sbx_node_config(node);
        printf("Syncbox [%s] role=%s device=%s udp_port=%u\n",
               cfg->name, sbx_role_str(cfg->role), cfg->identity.device_id,
               (unsigned)sbx_udp_peer_port(sbx_node_udp(node)));
        fflush(stdout);

        if (strcmp(cmd, "sync") == 0) {
            (void)sbx_node_discover_and_punch(node);
            err = sbx_node_sync_once(node);
            sbx_node_close(node);
            if (err != SBX_OK) {
                fprintf(stderr, "sync failed: %s\n", sbx_err_str(err));
                return 1;
            }
            printf("Sync complete.\n");
            return 0;
        }

        signal(SIGINT, on_signal);
        signal(SIGTERM, on_signal);
        int interval = int_s ? atoi(int_s) : 5;
        if (interval < 1) interval = 1;

        while (!g_stop) {
            (void)sbx_node_discover_and_punch(node);
            (void)sbx_node_sync_once(node);
            for (int s = 0; s < interval && !g_stop; s++) {
                sbx_sleep_ms(1000);
            }
        }

        printf("\nShutting down Syncbox node...\n");
        sbx_node_close(node);
        return 0;
    }

    print_usage();
    return 1;
}
