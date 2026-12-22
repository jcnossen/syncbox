#include "syncbox/node.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct sbx_node {
    sbx_node_cfg_t   cfg;
    sbx_store_t     *store;
    sbx_udp_peer_t  *udp;
    sbx_endpoint_t   lan_ep;
    sbx_endpoint_t   public_ep;

    sbx_peer_info_t  peers[SBX_MAX_PEERS];
    size_t           peer_count;
};

static void trim_newline(char *s) {
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r')) {
        s[--n] = '\0';
    }
}

static sbx_err_t save_config(const sbx_node_cfg_t *cfg) {
    char path[SBX_MAX_PATH];
    snprintf(path, sizeof(path), "%s/config.kv", cfg->data_dir);
    FILE *f = fopen(path, "wb");
    if (!f) return SBX_ERR_IO;

    char seed_hex[SBX_HEX_HASH_LEN + 1];
    sbx_bytes_to_hex(cfg->identity.ed25519_sk, 32, seed_hex);

    fprintf(f, "name=%s\n", cfg->name);
    fprintf(f, "role=%s\n", sbx_role_str(cfg->role));
    fprintf(f, "quota_bytes=%llu\n", (unsigned long long)cfg->quota_bytes);
    fprintf(f, "udp_port=%u\n", (unsigned)cfg->udp_port);
    fprintf(f, "coordinator_url=%s\n", cfg->coordinator_url);
    fprintf(f, "auth_token=%s\n", cfg->auth_token);
    fprintf(f, "stun_host=%s\n", cfg->stun_host);
    fprintf(f, "stun_port=%u\n", (unsigned)cfg->stun_port);
    fprintf(f, "device_seed=%s\n", seed_hex);
    fprintf(f, "vault_id=%s\n", cfg->vault_id_hex);
    if (cfg->has_vault_key) {
        char phrase[SBX_PHRASE_MAX_LEN];
        if (sbx_encode_pairing_phrase(cfg->vault_keys.master_key, phrase, sizeof(phrase)) == SBX_OK) {
            fprintf(f, "vault_phrase=%s\n", phrase);
        }
    }
    fclose(f);
    return SBX_OK;
}

static sbx_err_t save_folders(const sbx_node_cfg_t *cfg) {
    char path[SBX_MAX_PATH];
    snprintf(path, sizeof(path), "%s/folders.list", cfg->data_dir);
    FILE *f = fopen(path, "wb");
    if (!f) return SBX_ERR_IO;
    for (size_t i = 0; i < cfg->folder_count; i++) {
        fprintf(f, "%s|%s|%s\n",
                cfg->folders[i].folder_id,
                cfg->folders[i].name,
                cfg->folders[i].local_path);
    }
    fclose(f);
    return SBX_OK;
}

static sbx_err_t load_config(const char *data_dir, sbx_node_cfg_t *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    snprintf(cfg->data_dir, sizeof(cfg->data_dir), "%s", data_dir);
    snprintf(cfg->stun_host, sizeof(cfg->stun_host), "stun.cloudflare.com");
    cfg->stun_port = 3478;
    cfg->udp_port = SBX_DEFAULT_UDP_PORT;

    char path[SBX_MAX_PATH];
    snprintf(path, sizeof(path), "%s/config.kv", data_dir);
    FILE *f = fopen(path, "rb");
    if (!f) return SBX_ERR_NOT_FOUND;

    char line[1024];
    bool has_seed = false;
    while (fgets(line, sizeof(line), f)) {
        trim_newline(line);
        char *eq = strchr(line, '=');
        if (!eq) continue;
        *eq = '\0';
        const char *k = line;
        const char *v = eq + 1;

        if (strcmp(k, "name") == 0) snprintf(cfg->name, sizeof(cfg->name), "%s", v);
        else if (strcmp(k, "role") == 0) cfg->role = sbx_role_parse(v);
        else if (strcmp(k, "quota_bytes") == 0) cfg->quota_bytes = strtoull(v, NULL, 10);
        else if (strcmp(k, "udp_port") == 0) cfg->udp_port = (uint16_t)atoi(v);
        else if (strcmp(k, "coordinator_url") == 0) snprintf(cfg->coordinator_url, sizeof(cfg->coordinator_url), "%s", v);
        else if (strcmp(k, "auth_token") == 0) snprintf(cfg->auth_token, sizeof(cfg->auth_token), "%s", v);
        else if (strcmp(k, "stun_host") == 0) snprintf(cfg->stun_host, sizeof(cfg->stun_host), "%s", v);
        else if (strcmp(k, "stun_port") == 0) cfg->stun_port = (uint16_t)atoi(v);
        else if (strcmp(k, "vault_id") == 0) snprintf(cfg->vault_id_hex, sizeof(cfg->vault_id_hex), "%s", v);
        else if (strcmp(k, "device_seed") == 0) {
            uint8_t seed[32];
            if (sbx_hex_to_bytes(v, seed, 32) == SBX_OK) {
                sbx_device_identity_from_seed(seed, &cfg->identity);
                has_seed = true;
            }
        } else if (strcmp(k, "vault_phrase") == 0 && v[0]) {
            uint8_t mk[SBX_KEY_LEN];
            if (sbx_decode_pairing_phrase(v, mk) == SBX_OK) {
                sbx_vault_derive(mk, &cfg->vault_keys);
                cfg->has_vault_key = true;
                snprintf(cfg->vault_id_hex, sizeof(cfg->vault_id_hex), "%s", cfg->vault_keys.vault_id_hex);
            }
        }
    }
    fclose(f);

    if (!has_seed) {
        sbx_device_identity_generate(&cfg->identity);
    }

    /* Load enabled folders list if present */
    snprintf(path, sizeof(path), "%s/folders.list", data_dir);
    f = fopen(path, "rb");
    if (f) {
        while (fgets(line, sizeof(line), f) && cfg->folder_count < SBX_MAX_FOLDERS) {
            trim_newline(line);
            if (!line[0]) continue;
            char *p1 = strchr(line, '|');
            char *p2 = p1 ? strchr(p1 + 1, '|') : NULL;
            if (!p1 || !p2) continue;
            *p1 = *p2 = '\0';
            sbx_folder_cfg_t *fc = &cfg->folders[cfg->folder_count++];
            snprintf(fc->folder_id, sizeof(fc->folder_id), "%s", line);
            snprintf(fc->name, sizeof(fc->name), "%s", p1 + 1);
            snprintf(fc->local_path, sizeof(fc->local_path), "%s", p2 + 1);
        }
        fclose(f);
    }

    return SBX_OK;
}

sbx_err_t sbx_node_init(
    const char *data_dir,
    const char *name,
    sbx_role_t role,
    const char *pairing_phrase,
    const char *vault_id_hex,
    uint64_t quota_bytes,
    const char *coordinator_url,
    const char *auth_token
) {
    if (!data_dir) return SBX_ERR_INVALID;
    /* Enforce zero-knowledge separation: pure storage nodes never store the vault master key */
    if (role == SBX_ROLE_STORAGE && pairing_phrase && pairing_phrase[0]) {
        return SBX_ERR_INVALID;
    }

    sbx_err_t err = sbx_mkdir_p(data_dir);
    if (err != SBX_OK) return err;

    sbx_node_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.data_dir, sizeof(cfg.data_dir), "%s", data_dir);
    snprintf(cfg.name, sizeof(cfg.name), "%s", name ? name : "syncbox-node");
    cfg.role = role;
    cfg.quota_bytes = quota_bytes;
    cfg.udp_port = SBX_DEFAULT_UDP_PORT;
    snprintf(cfg.stun_host, sizeof(cfg.stun_host), "stun.cloudflare.com");
    cfg.stun_port = 3478;
    if (coordinator_url) snprintf(cfg.coordinator_url, sizeof(cfg.coordinator_url), "%s", coordinator_url);
    if (auth_token) snprintf(cfg.auth_token, sizeof(cfg.auth_token), "%s", auth_token);

    err = sbx_device_identity_generate(&cfg.identity);
    if (err != SBX_OK) return err;

    if (pairing_phrase && pairing_phrase[0]) {
        uint8_t mk[SBX_KEY_LEN];
        err = sbx_decode_pairing_phrase(pairing_phrase, mk);
        if (err != SBX_OK) return err;
        sbx_vault_derive(mk, &cfg.vault_keys);
        cfg.has_vault_key = true;
        snprintf(cfg.vault_id_hex, sizeof(cfg.vault_id_hex), "%s", cfg.vault_keys.vault_id_hex);
    } else if (vault_id_hex && vault_id_hex[0]) {
        snprintf(cfg.vault_id_hex, sizeof(cfg.vault_id_hex), "%s", vault_id_hex);
    }

    err = save_config(&cfg);
    if (err != SBX_OK) return err;

    /* Create empty store DB immediately */
    sbx_store_t *st = NULL;
    err = sbx_store_open(data_dir, quota_bytes, &st);
    if (err == SBX_OK) sbx_store_close(st);
    return err;
}

sbx_err_t sbx_node_folder_add(const char *data_dir, const char *folder_id, const char *name, const char *local_path) {
    if (!data_dir || !folder_id || !local_path) return SBX_ERR_INVALID;
    sbx_node_cfg_t cfg;
    sbx_err_t err = load_config(data_dir, &cfg);
    if (err != SBX_OK) return err;

    for (size_t i = 0; i < cfg.folder_count; i++) {
        if (strcmp(cfg.folders[i].folder_id, folder_id) == 0) {
            snprintf(cfg.folders[i].name, sizeof(cfg.folders[i].name), "%s", name ? name : folder_id);
            snprintf(cfg.folders[i].local_path, sizeof(cfg.folders[i].local_path), "%s", local_path);
            return save_folders(&cfg);
        }
    }
    if (cfg.folder_count >= SBX_MAX_FOLDERS) return SBX_ERR_QUOTA;
    sbx_folder_cfg_t *fc = &cfg.folders[cfg.folder_count++];
    snprintf(fc->folder_id, sizeof(fc->folder_id), "%s", folder_id);
    snprintf(fc->name, sizeof(fc->name), "%s", name ? name : folder_id);
    snprintf(fc->local_path, sizeof(fc->local_path), "%s", local_path);
    return save_folders(&cfg);
}

sbx_err_t sbx_node_folder_remove(const char *data_dir, const char *folder_id) {
    if (!data_dir || !folder_id) return SBX_ERR_INVALID;
    sbx_node_cfg_t cfg;
    sbx_err_t err = load_config(data_dir, &cfg);
    if (err != SBX_OK) return err;

    for (size_t i = 0; i < cfg.folder_count; i++) {
        if (strcmp(cfg.folders[i].folder_id, folder_id) == 0) {
            for (size_t j = i + 1; j < cfg.folder_count; j++) {
                cfg.folders[j - 1] = cfg.folders[j];
            }
            cfg.folder_count--;
            return save_folders(&cfg);
        }
    }
    return SBX_ERR_NOT_FOUND;
}

sbx_err_t sbx_node_open(const char *data_dir, int override_port, sbx_node_t **out_node) {
    if (!data_dir || !out_node) return SBX_ERR_INVALID;

    sbx_node_t *node = (sbx_node_t *)calloc(1, sizeof(sbx_node_t));
    if (!node) return SBX_ERR_NOMEM;

    sbx_err_t err = load_config(data_dir, &node->cfg);
    if (err != SBX_OK) {
        free(node);
        return err;
    }

    err = sbx_store_open(data_dir, node->cfg.quota_bytes, &node->store);
    if (err != SBX_OK) {
        free(node);
        return err;
    }

    uint16_t port = (override_port >= 0) ? (uint16_t)override_port : node->cfg.udp_port;
    err = sbx_udp_peer_start(
        port,
        node->cfg.identity.device_id,
        node->cfg.vault_id_hex,
        node->cfg.role,
        node->store,
        &node->udp
    );
    if (err != SBX_OK) {
        sbx_store_close(node->store);
        free(node);
        return err;
    }

    sbx_get_local_ip(node->lan_ep.ip);
    node->lan_ep.port = sbx_udp_peer_port(node->udp);

    *out_node = node;
    return SBX_OK;
}

void sbx_node_close(sbx_node_t *node) {
    if (!node) return;
    sbx_udp_peer_stop(node->udp);
    sbx_store_close(node->store);
    sbx_vault_wipe(&node->cfg.vault_keys);
    free(node);
}

const sbx_node_cfg_t *sbx_node_config(const sbx_node_t *node) {
    return node ? &node->cfg : NULL;
}

sbx_store_t *sbx_node_store(sbx_node_t *node) {
    return node ? node->store : NULL;
}

sbx_udp_peer_t *sbx_node_udp(sbx_node_t *node) {
    return node ? node->udp : NULL;
}

sbx_err_t sbx_node_add_peer(sbx_node_t *node, const sbx_peer_info_t *peer) {
    if (!node || !peer) return SBX_ERR_INVALID;
    for (size_t i = 0; i < node->peer_count; i++) {
        if (strcmp(node->peers[i].device_id, peer->device_id) == 0) {
            node->peers[i] = *peer;
            return SBX_OK;
        }
    }
    if (node->peer_count >= SBX_MAX_PEERS) return SBX_ERR_QUOTA;
    node->peers[node->peer_count++] = *peer;
    return SBX_OK;
}

size_t sbx_node_get_peers(const sbx_node_t *node, sbx_peer_info_t *out_peers, size_t max_peers) {
    if (!node || !out_peers || max_peers == 0) return 0;
    size_t n = node->peer_count < max_peers ? node->peer_count : max_peers;
    memcpy(out_peers, node->peers, n * sizeof(sbx_peer_info_t));
    return n;
}

sbx_err_t sbx_node_discover_and_punch(sbx_node_t *node) {
    if (!node) return SBX_ERR_INVALID;

    /* Tier 1: Send LAN discovery beacon */
    (void)sbx_lan_send_beacon(node->udp, SBX_DEFAULT_LAN_PORT);

    /* Merge LAN-discovered peers */
    sbx_peer_info_t disc[SBX_MAX_PEERS];
    size_t dcnt = sbx_udp_peer_list_discovered(node->udp, disc, SBX_MAX_PEERS);
    for (size_t i = 0; i < dcnt; i++) {
        sbx_node_add_peer(node, &disc[i]);
    }

    /* Tier 2: STUN discovery (best-effort; ok if offline/sandboxed) */
    if (node->cfg.stun_host[0] && node->public_ep.port == 0) {
        (void)sbx_stun_discover(node->udp, node->cfg.stun_host, node->cfg.stun_port, 600, &node->public_ep);
    }

    /* Tier 3: Coordinator heartbeat & peer list exchange */
    if (node->cfg.coordinator_url[0]) {
        sbx_coord_t coord;
        memset(&coord, 0, sizeof(coord));
        snprintf(coord.base_url, sizeof(coord.base_url), "%s", node->cfg.coordinator_url);
        snprintf(coord.auth_token, sizeof(coord.auth_token), "%s", node->cfg.auth_token);

        sbx_store_stats_t stats;
        memset(&stats, 0, sizeof(stats));
        (void)sbx_store_stats(node->store, &stats);

        sbx_peer_info_t self;
        memset(&self, 0, sizeof(self));
        snprintf(self.device_id, sizeof(self.device_id), "%s", node->cfg.identity.device_id);
        snprintf(self.name, sizeof(self.name), "%s", node->cfg.name);
        self.role = node->cfg.role;
        self.lan_ep = node->lan_ep;
        self.public_ep = node->public_ep;
        self.quota_bytes = stats.quota_bytes;
        self.used_bytes = stats.used_bytes;

        sbx_peer_info_t cpeers[SBX_MAX_PEERS];
        size_t ccnt = 0;
        if (sbx_coord_heartbeat(&coord, &self, node->cfg.vault_id_hex, cpeers, SBX_MAX_PEERS, &ccnt) == SBX_OK) {
            for (size_t i = 0; i < ccnt; i++) {
                /* Try LAN endpoint first, then public endpoint via UDP hole punching */
                if (cpeers[i].lan_ep.ip[0] && cpeers[i].lan_ep.port > 0 &&
                    sbx_udp_ping(node->udp, &cpeers[i].lan_ep, 250) == SBX_OK) {
                    cpeers[i].active_ep = cpeers[i].lan_ep;
                    cpeers[i].tier = SBX_CONN_LAN_DIRECT;
                } else if (cpeers[i].public_ep.ip[0] && cpeers[i].public_ep.port > 0 &&
                           sbx_udp_punch(node->udp, &cpeers[i].public_ep, 800) == SBX_OK) {
                    cpeers[i].active_ep = cpeers[i].public_ep;
                    cpeers[i].tier = SBX_CONN_WAN_PUNCHED;
                } else {
                    cpeers[i].tier = SBX_CONN_RELAY;
                }
                sbx_node_add_peer(node, &cpeers[i]);
            }
        }
    }

    return SBX_OK;
}

typedef struct {
    sbx_node_t *node;
} fetch_ctx_t;

static sbx_err_t fetch_chunk_from_network(
    const char ct_hash[SBX_HEX_HASH_LEN + 1],
    uint8_t **out_blob,
    size_t *out_len,
    void *vctx
) {
    fetch_ctx_t *ctx = (fetch_ctx_t *)vctx;
    sbx_node_t *node = ctx->node;

    /* Try Tier 1 (LAN) & Tier 2 (Punched WAN UDP) peers first */
    for (size_t i = 0; i < node->peer_count; i++) {
        sbx_peer_info_t *p = &node->peers[i];
        if (p->active_ep.ip[0] && p->active_ep.port > 0) {
            if (sbx_udp_get_chunk(node->udp, &p->active_ep, ct_hash, out_blob, out_len, 2500) == SBX_OK) {
                return SBX_OK;
            }
        }
    }

    /* Tier 3: Fallback to Cloudflare Coordinator Encrypted Relay */
    if (node->cfg.coordinator_url[0]) {
        sbx_coord_t coord;
        memset(&coord, 0, sizeof(coord));
        snprintf(coord.base_url, sizeof(coord.base_url), "%s", node->cfg.coordinator_url);
        snprintf(coord.auth_token, sizeof(coord.auth_token), "%s", node->cfg.auth_token);
        return sbx_coord_relay_get_chunk(&coord, node->cfg.vault_id_hex, ct_hash, out_blob, out_len);
    }

    return SBX_ERR_NOT_FOUND;
}

static void push_chunk_to_network(sbx_node_t *node, const char ct_hash[SBX_HEX_HASH_LEN + 1]) {
    uint8_t *blob = NULL;
    size_t blob_len = 0;
    if (sbx_store_get(node->store, ct_hash, &blob, &blob_len) != SBX_OK) return;

    bool pushed_direct = false;
    for (size_t i = 0; i < node->peer_count; i++) {
        sbx_peer_info_t *p = &node->peers[i];
        if (p->active_ep.ip[0] && p->active_ep.port > 0) {
            bool has = false;
            if (sbx_udp_has_chunk(node->udp, &p->active_ep, ct_hash, &has, 600) == SBX_OK && has) {
                pushed_direct = true;
                continue;
            }
            if (sbx_udp_put_chunk(node->udp, &p->active_ep, ct_hash, blob, blob_len, 2500) == SBX_OK) {
                pushed_direct = true;
            }
        }
    }

    /* Also mirror ciphertext to coordinator relay if configured (enables Web Viewer & strict-NAT fallback) */
    if (node->cfg.coordinator_url[0]) {
        sbx_coord_t coord;
        memset(&coord, 0, sizeof(coord));
        snprintf(coord.base_url, sizeof(coord.base_url), "%s", node->cfg.coordinator_url);
        snprintf(coord.auth_token, sizeof(coord.auth_token), "%s", node->cfg.auth_token);
        (void)sbx_coord_relay_put_chunk(&coord, node->cfg.vault_id_hex, ct_hash, blob, blob_len);
    }
    (void)pushed_direct;
    free(blob);
}

static sbx_err_t load_decrypted_manifest(
    sbx_node_t *node,
    const char *folder_id,
    const sbx_folder_keys_t *fkeys,
    const char manifest_hash[SBX_HEX_HASH_LEN + 1],
    sbx_manifest_t *out_manifest
) {
    uint8_t *blob = NULL;
    size_t blob_len = 0;
    sbx_err_t err = sbx_store_get(node->store, manifest_hash, &blob, &blob_len);
    if (err == SBX_ERR_NOT_FOUND) {
        fetch_ctx_t fctx = { .node = node };
        err = fetch_chunk_from_network(manifest_hash, &blob, &blob_len, &fctx);
        if (err == SBX_OK) {
            (void)sbx_store_put(node->store, manifest_hash, blob, blob_len);
        }
    }
    if (err != SBX_OK) return err;

    uint8_t *plain = (uint8_t *)malloc(blob_len + 1);
    if (!plain) {
        free(blob);
        return SBX_ERR_NOMEM;
    }
    size_t plain_len = 0;
    err = sbx_decrypt_manifest(fkeys, folder_id, blob, blob_len, plain, &plain_len);
    free(blob);
    if (err != SBX_OK) {
        free(plain);
        return err;
    }
    plain[plain_len] = '\0';

    err = sbx_manifest_from_json((const char *)plain, plain_len, out_manifest);
    free(plain);
    return err;
}

sbx_err_t sbx_node_sync_once(sbx_node_t *node) {
    if (!node) return SBX_ERR_INVALID;

    /* Pure storage nodes only advertise presence & serve chunks — no folder decryption */
    if (node->cfg.role == SBX_ROLE_STORAGE || !node->cfg.has_vault_key) {
        return sbx_node_discover_and_punch(node);
    }

    sbx_coord_t coord;
    memset(&coord, 0, sizeof(coord));
    if (node->cfg.coordinator_url[0]) {
        snprintf(coord.base_url, sizeof(coord.base_url), "%s", node->cfg.coordinator_url);
        snprintf(coord.auth_token, sizeof(coord.auth_token), "%s", node->cfg.auth_token);
    }

    for (size_t fi = 0; fi < node->cfg.folder_count; fi++) {
        const sbx_folder_cfg_t *fc = &node->cfg.folders[fi];
        sbx_folder_keys_t fkeys;
        sbx_folder_derive_from_vault(&node->cfg.vault_keys, fc->folder_id, &fkeys);

        /* Step 1: Load previous local head & manifest if any */
        sbx_folder_head_t local_head;
        bool has_local_head = (sbx_store_get_head(node->store, fc->folder_id, &local_head) == SBX_OK);
        sbx_manifest_t prev_m;
        bool has_prev = false;
        memset(&prev_m, 0, sizeof(prev_m));
        if (has_local_head) {
            if (load_decrypted_manifest(node, fc->folder_id, &fkeys, local_head.manifest_hash, &prev_m) == SBX_OK) {
                has_prev = true;
            }
        }

        /* Step 2: Check peers & coordinator for any newer remote head */
        sbx_folder_head_t best_remote;
        memset(&best_remote, 0, sizeof(best_remote));
        bool found_newer_remote = false;
        uint64_t current_rev = has_local_head ? local_head.revision : 0;

        for (size_t pi = 0; pi < node->peer_count; pi++) {
            sbx_peer_info_t *p = &node->peers[pi];
            if (!p->active_ep.ip[0] || p->active_ep.port == 0) continue;
            sbx_folder_head_t rh;
            if (sbx_udp_get_head(node->udp, &p->active_ep, fc->folder_id, &rh, 1000) == SBX_OK) {
                if (rh.revision > current_rev ||
                    (rh.revision == current_rev && (!has_local_head || strcmp(rh.manifest_hash, local_head.manifest_hash) != 0) && rh.updated_at > local_head.updated_at)) {
                    if (!found_newer_remote || rh.revision > best_remote.revision) {
                        best_remote = rh;
                        found_newer_remote = true;
                    }
                }
            }
        }

        if (coord.base_url[0]) {
            sbx_folder_head_t ch;
            if (sbx_coord_get_head(&coord, node->cfg.vault_id_hex, fc->folder_id, &ch) == SBX_OK) {
                if (ch.revision > current_rev && (!found_newer_remote || ch.revision > best_remote.revision)) {
                    best_remote = ch;
                    found_newer_remote = true;
                }
            }
        }

        /* Step 3: If remote has a newer manifest, pull missing encrypted chunks & reconstruct locally */
        if (found_newer_remote) {
            sbx_manifest_t remote_m;
            if (load_decrypted_manifest(node, fc->folder_id, &fkeys, best_remote.manifest_hash, &remote_m) == SBX_OK) {
                fetch_ctx_t fctx = { .node = node };
                if (sbx_manifest_apply_to_folder(&remote_m, fc->local_path, &fkeys, node->store,
                                                 fetch_chunk_from_network, &fctx) == SBX_OK) {
                    (void)sbx_store_set_head(node->store, &best_remote);
                    if (has_prev) sbx_manifest_free(&prev_m);
                    prev_m = remote_m;
                    has_prev = true;
                    local_head = best_remote;
                    has_local_head = true;
                } else {
                    sbx_manifest_free(&remote_m);
                }
            }
        }

        /* Step 4: Scan local folder for local additions/modifications/deletions */
        sbx_manifest_t cur_m;
        char cur_mhash[SBX_HEX_HASH_LEN + 1];
        bool changed = false;
        sbx_err_t serr = sbx_manifest_scan_folder(
            fc->folder_id,
            fc->name,
            fc->local_path,
            node->cfg.identity.device_id,
            &fkeys,
            node->store,
            has_prev ? &prev_m : NULL,
            &cur_m,
            cur_mhash,
            &changed
        );

        if (serr == SBX_OK && (changed || !found_newer_remote)) {
            /* Push encrypted chunks & manifest to peers/storage nodes */
            for (size_t i = 0; i < cur_m.file_count; i++) {
                if (cur_m.files[i].deleted) continue;
                for (size_t c = 0; c < cur_m.files[i].chunk_count; c++) {
                    push_chunk_to_network(node, cur_m.files[i].chunks[c].ct_hash);
                }
            }
            push_chunk_to_network(node, cur_mhash);

            sbx_folder_head_t head;
            memset(&head, 0, sizeof(head));
            snprintf(head.folder_id, sizeof(head.folder_id), "%s", fc->folder_id);
            memcpy(head.manifest_hash, cur_mhash, sizeof(head.manifest_hash));
            head.revision = cur_m.revision;
            head.updated_at = cur_m.updated_at;
            snprintf(head.updated_by, sizeof(head.updated_by), "%s", cur_m.updated_by);

            for (size_t pi = 0; pi < node->peer_count; pi++) {
                sbx_peer_info_t *p = &node->peers[pi];
                if (p->active_ep.ip[0] && p->active_ep.port > 0) {
                    (void)sbx_udp_set_head(node->udp, &p->active_ep, &head, 1500);
                }
            }
            if (coord.base_url[0]) {
                (void)sbx_coord_set_head(&coord, node->cfg.vault_id_hex, &head);
            }
            sbx_manifest_free(&cur_m);
        } else if (serr == SBX_OK) {
            sbx_manifest_free(&cur_m);
        }

        if (has_prev) sbx_manifest_free(&prev_m);
        sbx_folder_keys_wipe(&fkeys);
    }

    return SBX_OK;
}

sbx_err_t sbx_node_folder_share_key(const sbx_node_t *node, const char *folder_id, char out_b64url[64]) {
    if (!node || !folder_id || !out_b64url) return SBX_ERR_INVALID;
    if (!node->cfg.has_vault_key) return SBX_ERR_NO_KEY;
    sbx_folder_keys_t fkeys;
    sbx_folder_derive_from_vault(&node->cfg.vault_keys, folder_id, &fkeys);
    sbx_base64url_encode(fkeys.folder_key, SBX_KEY_LEN, out_b64url);
    sbx_folder_keys_wipe(&fkeys);
    return SBX_OK;
}
