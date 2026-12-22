#ifndef SYNCBOX_NODE_H
#define SYNCBOX_NODE_H

#include "syncbox/crypto.h"
#include "syncbox/manifest.h"
#include "syncbox/net.h"
#include "syncbox/store.h"
#include "syncbox/types.h"

#ifdef __cplusplus
extern "C" {
#endif

#define SBX_MAX_FOLDERS 64

typedef struct {
    char folder_id[128];
    char name[256];
    char local_path[SBX_MAX_PATH];
} sbx_folder_cfg_t;

typedef struct {
    char             data_dir[SBX_MAX_PATH];
    char             name[128];
    sbx_role_t       role;
    uint64_t         quota_bytes;
    uint16_t         udp_port;
    char             coordinator_url[256];
    char             auth_token[256];
    char             stun_host[128];
    uint16_t         stun_port;

    bool             has_vault_key;
    sbx_vault_keys_t vault_keys;       /* Only populated on trusted client/both nodes */
    char             vault_id_hex[SBX_HEX_HASH_LEN + 1]; /* Optional namespace on storage nodes */

    sbx_device_identity_t identity;

    sbx_folder_cfg_t folders[SBX_MAX_FOLDERS];
    size_t           folder_count;
} sbx_node_cfg_t;

typedef struct sbx_node sbx_node_t;

/* Initialize a new node data_dir on disk.
 * For SBX_ROLE_STORAGE, pairing_phrase MUST be NULL (zero-knowledge storage node). */
sbx_err_t sbx_node_init(
    const char *data_dir,
    const char *name,
    sbx_role_t role,
    const char *pairing_phrase,
    const char *vault_id_hex,
    uint64_t quota_bytes,
    const char *coordinator_url,
    const char *auth_token
);

/* Open an existing initialized node and start its chunk store + UDP P2P transport.
 * override_port: < 0 uses configured port, 0 picks an ephemeral OS port, > 0 binds that port. */
sbx_err_t sbx_node_open(const char *data_dir, int override_port, sbx_node_t **out_node);
void      sbx_node_close(sbx_node_t *node);

const sbx_node_cfg_t *sbx_node_config(const sbx_node_t *node);
sbx_store_t          *sbx_node_store(sbx_node_t *node);
sbx_udp_peer_t       *sbx_node_udp(sbx_node_t *node);

/* Manage synced local folders on a trusted client/both node */
sbx_err_t sbx_node_folder_add(const char *data_dir, const char *folder_id, const char *name, const char *local_path);
sbx_err_t sbx_node_folder_remove(const char *data_dir, const char *folder_id);

/* Manually register a peer endpoint (useful for direct LAN/WAN testing without coordinator) */
sbx_err_t sbx_node_add_peer(sbx_node_t *node, const sbx_peer_info_t *peer);
size_t    sbx_node_get_peers(const sbx_node_t *node, sbx_peer_info_t *out_peers, size_t max_peers);

/* Discover peers (LAN multicast + STUN + Coordinator heartbeat) and attempt UDP hole punching */
sbx_err_t sbx_node_discover_and_punch(sbx_node_t *node);

/* Perform one full sync cycle across all enabled folders:
 * 1) Scan local folders, chunk & encrypt changes into local store.
 * 2) Push new chunks & encrypted manifests to reachable storage nodes / peers (LAN -> UDP Punch -> Relay).
 * 3) Check peers & coordinator for newer folder heads, pull missing chunks, decrypt & reconstruct locally. */
sbx_err_t sbx_node_sync_once(sbx_node_t *node);

/* Derive the URL-safe base64 folder key for zero-knowledge #k=... share links */
sbx_err_t sbx_node_folder_share_key(const sbx_node_t *node, const char *folder_id, char out_b64url[64]);

#ifdef __cplusplus
}
#endif

#endif /* SYNCBOX_NODE_H */
