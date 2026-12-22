#ifndef SYNCBOX_NET_H
#define SYNCBOX_NET_H

#include "syncbox/store.h"
#include "syncbox/types.h"

#ifdef __cplusplus
extern "C" {
#endif

#define SBX_DEFAULT_UDP_PORT     47778
#define SBX_DEFAULT_LAN_PORT     47777
#define SBX_LAN_MCAST_GROUP      "239.255.77.77"
#define SBX_UDP_FRAG_SIZE        1152
#define SBX_MAX_PEERS            64

typedef enum {
    SBX_CONN_UNKNOWN = 0,
    SBX_CONN_LAN_DIRECT = 1,
    SBX_CONN_WAN_PUNCHED = 2,
    SBX_CONN_RELAY = 3
} sbx_conn_tier_t;

typedef struct {
    char     ip[64];
    uint16_t port;
} sbx_endpoint_t;

typedef struct {
    char            device_id[SBX_DEVICE_ID_LEN + 1];
    char            name[128];
    sbx_role_t      role;
    sbx_endpoint_t  lan_ep;
    sbx_endpoint_t  public_ep;
    sbx_endpoint_t  active_ep;
    sbx_conn_tier_t tier;
    uint64_t        quota_bytes;
    uint64_t        used_bytes;
    uint64_t        last_seen_ms;
} sbx_peer_info_t;

typedef struct sbx_udp_peer sbx_udp_peer_t;

/* Start a unified UDP P2P transport on listen_port (0 = OS-assigned ephemeral port).
 * Uses a single UDP socket for STUN discovery, hole punching, LAN beacons,
 * serving chunks/heads from `store`, and making outbound chunk/head RPCs. */
sbx_err_t sbx_udp_peer_start(
    uint16_t listen_port,
    const char *device_id,
    const char *vault_id_hex,
    sbx_role_t role,
    sbx_store_t *store,
    sbx_udp_peer_t **out_peer
);

void     sbx_udp_peer_stop(sbx_udp_peer_t *peer);
uint16_t sbx_udp_peer_port(const sbx_udp_peer_t *peer);

/* Discover our local non-loopback LAN IPv4 address (falls back to 127.0.0.1). */
sbx_err_t sbx_get_local_ip(char out_ip[64]);

/* RFC 5389 STUN Binding Request sent from the peer's own UDP socket so the
 * returned public IP:port matches the NAT mapping for hole punching. */
sbx_err_t sbx_stun_discover(
    sbx_udp_peer_t *peer,
    const char *stun_host,
    uint16_t stun_port,
    int timeout_ms,
    sbx_endpoint_t *out_public
);

/* Send a UDP LAN multicast/broadcast discovery beacon. */
sbx_err_t sbx_lan_send_beacon(sbx_udp_peer_t *peer, uint16_t lan_port);

/* Retrieve list of peers discovered via LAN beacons or direct punches. */
size_t sbx_udp_peer_list_discovered(sbx_udp_peer_t *peer, sbx_peer_info_t *out_peers, size_t max_peers);

/* Coordinated UDP hole punching: sends a burst of PUNCH packets to remote endpoint
 * and waits for PUNCH_ACK (or incoming PUNCH from the remote peer). */
sbx_err_t sbx_udp_punch(sbx_udp_peer_t *peer, const sbx_endpoint_t *remote, int timeout_ms);

/* Lightweight ping/pong reachability check */
sbx_err_t sbx_udp_ping(sbx_udp_peer_t *peer, const sbx_endpoint_t *remote, int timeout_ms);

/* Reliable UDP chunk & head operations over the punched/LAN UDP socket */
sbx_err_t sbx_udp_has_chunk(
    sbx_udp_peer_t *peer,
    const sbx_endpoint_t *remote,
    const char ct_hash[SBX_HEX_HASH_LEN + 1],
    bool *out_has,
    int timeout_ms
);

sbx_err_t sbx_udp_put_chunk(
    sbx_udp_peer_t *peer,
    const sbx_endpoint_t *remote,
    const char ct_hash[SBX_HEX_HASH_LEN + 1],
    const uint8_t *blob,
    size_t blob_len,
    int timeout_ms
);

sbx_err_t sbx_udp_get_chunk(
    sbx_udp_peer_t *peer,
    const sbx_endpoint_t *remote,
    const char ct_hash[SBX_HEX_HASH_LEN + 1],
    uint8_t **out_blob,
    size_t *out_len,
    int timeout_ms
);

sbx_err_t sbx_udp_set_head(
    sbx_udp_peer_t *peer,
    const sbx_endpoint_t *remote,
    const sbx_folder_head_t *head,
    int timeout_ms
);

sbx_err_t sbx_udp_get_head(
    sbx_udp_peer_t *peer,
    const sbx_endpoint_t *remote,
    const char *folder_id,
    sbx_folder_head_t *out_head,
    int timeout_ms
);

/* ---------- Cloudflare Coordinator HTTP/HTTPS + Encrypted Relay Client ---------- */

typedef struct {
    char base_url[256];
    char auth_token[256];
} sbx_coord_t;

sbx_err_t sbx_coord_heartbeat(
    const sbx_coord_t *coord,
    const sbx_peer_info_t *self,
    const char *vault_id_hex,
    sbx_peer_info_t *out_peers,
    size_t max_peers,
    size_t *out_peer_count
);

sbx_err_t sbx_coord_set_head(
    const sbx_coord_t *coord,
    const char *vault_id_hex,
    const sbx_folder_head_t *head
);

sbx_err_t sbx_coord_get_head(
    const sbx_coord_t *coord,
    const char *vault_id_hex,
    const char *folder_id,
    sbx_folder_head_t *out_head
);

/* Encrypted relay fallback (ciphertext only — coordinator never sees plaintext/keys) */
sbx_err_t sbx_coord_relay_put_chunk(
    const sbx_coord_t *coord,
    const char *vault_id_hex,
    const char ct_hash[SBX_HEX_HASH_LEN + 1],
    const uint8_t *blob,
    size_t blob_len
);

sbx_err_t sbx_coord_relay_get_chunk(
    const sbx_coord_t *coord,
    const char *vault_id_hex,
    const char ct_hash[SBX_HEX_HASH_LEN + 1],
    uint8_t **out_blob,
    size_t *out_len
);

#ifdef __cplusplus
}
#endif

#endif /* SYNCBOX_NET_H */
