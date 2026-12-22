#include "syncbox/net.h"
#include "syncbox/crypto.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winhttp.h>

typedef SOCKET sbx_sock_t;
#define SBX_INVALID_SOCK INVALID_SOCKET
#define sbx_close_sock(s) closesocket(s)
typedef int sbx_socklen_t;

#ifndef ETIMEDOUT
#define ETIMEDOUT 138
#endif

typedef CRITICAL_SECTION pthread_mutex_t;
typedef CONDITION_VARIABLE pthread_cond_t;
typedef HANDLE pthread_t;

static void pthread_mutex_init(pthread_mutex_t *m, void *attr) { (void)attr; InitializeCriticalSection(m); }
static void pthread_mutex_lock(pthread_mutex_t *m) { EnterCriticalSection(m); }
static void pthread_mutex_unlock(pthread_mutex_t *m) { LeaveCriticalSection(m); }
static void pthread_mutex_destroy(pthread_mutex_t *m) { DeleteCriticalSection(m); }

static void pthread_cond_init(pthread_cond_t *c, void *attr) { (void)attr; InitializeConditionVariable(c); }
static void pthread_cond_broadcast(pthread_cond_t *c) { WakeAllConditionVariable(c); }
static void pthread_cond_destroy(pthread_cond_t *c) { (void)c; }

static int pthread_cond_timedwait(pthread_cond_t *c, pthread_mutex_t *m, const struct timespec *abstime) {
    uint64_t end_ms = (uint64_t)abstime->tv_sec * 1000ULL + (uint64_t)(abstime->tv_nsec / 1000000L);
    uint64_t now_ms = sbx_now_ms();
    DWORD rem = (end_ms > now_ms) ? (DWORD)(end_ms - now_ms) : 0;
    return SleepConditionVariableCS(c, m, rem) ? 0 : ETIMEDOUT;
}

typedef struct {
    void *(*fn)(void *);
    void *arg;
} win_thread_arg_t;

static DWORD WINAPI win_thread_trampoline(LPVOID p) {
    win_thread_arg_t *ta = (win_thread_arg_t *)p;
    void *(*fn)(void *) = ta->fn;
    void *arg = ta->arg;
    free(ta);
    fn(arg);
    return 0;
}

static int pthread_create(pthread_t *t, void *attr, void *(*fn)(void *), void *arg) {
    (void)attr;
    win_thread_arg_t *ta = (win_thread_arg_t *)malloc(sizeof(*ta));
    if (!ta) return -1;
    ta->fn = fn;
    ta->arg = arg;
    HANDLE h = CreateThread(NULL, 0, win_thread_trampoline, ta, 0, NULL);
    if (!h) { free(ta); return -1; }
    *t = h;
    return 0;
}

static void pthread_join(pthread_t t, void **ret) {
    (void)ret;
    WaitForSingleObject(t, INFINITE);
    CloseHandle(t);
}

static void ensure_wsa(void) {
    static LONG initialized = 0;
    if (InterlockedCompareExchange(&initialized, 1, 0) == 0) {
        WSADATA wsa;
        (void)WSAStartup(MAKEWORD(2, 2), &wsa);
    }
}
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

typedef int sbx_sock_t;
#define SBX_INVALID_SOCK (-1)
#define sbx_close_sock(s) close(s)
typedef socklen_t sbx_socklen_t;

static void ensure_wsa(void) {}

#ifdef SBX_HAVE_OPENSSL
#include <openssl/err.h>
#include <openssl/ssl.h>
#endif
#endif

/* =========================================================================
 * SBX1 Wire Protocol Header (24 bytes, network byte order)
 * ========================================================================= */
#define SBX_HDR_LEN 24

enum {
    SBX_PKT_PING        = 1,
    SBX_PKT_PONG        = 2,
    SBX_PKT_PUNCH       = 3,
    SBX_PKT_PUNCH_ACK   = 4,
    SBX_PKT_HAS_CHUNK   = 5,
    SBX_PKT_HAS_ACK     = 6,
    SBX_PKT_GET_CHUNK   = 7,
    SBX_PKT_GET_FRAG    = 8,
    SBX_PKT_PUT_INIT    = 9,
    SBX_PKT_CHUNK_FRAG  = 10,
    SBX_PKT_PUT_ACK     = 11,
    SBX_PKT_GET_HEAD    = 12,
    SBX_PKT_HEAD_RESP   = 13,
    SBX_PKT_SET_HEAD    = 14,
    SBX_PKT_HEAD_ACK    = 15,
    SBX_PKT_LAN_BEACON  = 16,
    SBX_PKT_ERR         = 255
};

typedef struct {
    uint8_t  type;
    uint8_t  flags;
    uint16_t payload_len;
    uint32_t transfer_id;
    uint32_t seq_no;
    uint32_t total_frags;
    uint32_t total_bytes;
} sbx_pkt_hdr_t;

static void write_u16_be(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xFF);
}
static uint16_t read_u16_be(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}
static void write_u32_be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v & 0xFF);
}
static uint32_t read_u32_be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

static void encode_hdr(uint8_t buf[SBX_HDR_LEN], const sbx_pkt_hdr_t *h) {
    buf[0] = 'S'; buf[1] = 'B'; buf[2] = 'X'; buf[3] = '1';
    buf[4] = h->type;
    buf[5] = h->flags;
    write_u16_be(buf + 6, h->payload_len);
    write_u32_be(buf + 8, h->transfer_id);
    write_u32_be(buf + 12, h->seq_no);
    write_u32_be(buf + 16, h->total_frags);
    write_u32_be(buf + 20, h->total_bytes);
}

static bool decode_hdr(const uint8_t *buf, size_t len, sbx_pkt_hdr_t *h) {
    if (len < SBX_HDR_LEN) return false;
    if (buf[0] != 'S' || buf[1] != 'B' || buf[2] != 'X' || buf[3] != '1') return false;
    h->type        = buf[4];
    h->flags       = buf[5];
    h->payload_len = read_u16_be(buf + 6);
    h->transfer_id = read_u32_be(buf + 8);
    h->seq_no      = read_u32_be(buf + 12);
    h->total_frags = read_u32_be(buf + 16);
    h->total_bytes = read_u32_be(buf + 20);
    if (SBX_HDR_LEN + (size_t)h->payload_len > len) return false;
    return true;
}

/* =========================================================================
 * Server-side inbound PUT chunk reassembly & client-side pending RPC slots
 * ========================================================================= */
#define MAX_INBOUND_PUTS  8
#define MAX_PENDING_RPCS  8
#define MAX_CHUNK_BYTES   (512 * 1024) /* supports up to 256KiB chunks + large manifests */

typedef struct {
    bool     active;
    uint32_t transfer_id;
    char     ct_hash[SBX_HEX_HASH_LEN + 1];
    uint32_t total_bytes;
    uint32_t total_frags;
    uint32_t received_frags;
    uint8_t *buf;
    uint8_t *bitmap;
    uint64_t last_activity_ms;
    struct sockaddr_in sender;
} inbound_put_t;

typedef struct {
    bool     active;
    uint32_t transfer_id;
    uint8_t  expected_type; /* 0 = chunk frags, otherwise single response packet */
    bool     done;
    int32_t  err_code;

    /* For single-packet replies */
    uint8_t  resp_buf[1400];
    size_t   resp_len;

    /* For multi-fragment GET_CHUNK replies */
    uint8_t *chunk_buf;
    uint8_t *bitmap;
    uint32_t total_bytes;
    uint32_t total_frags;
    uint32_t received_frags;

    /* For STUN replies */
    bool     is_stun;
    uint8_t  stun_txid[12];
    sbx_endpoint_t stun_result;
} pending_rpc_t;

struct sbx_udp_peer {
    sbx_sock_t     sock;
    sbx_sock_t     mcast_sock;
    uint16_t       port;
    char           device_id[SBX_DEVICE_ID_LEN + 1];
    char           vault_id_hex[SBX_HEX_HASH_LEN + 1];
    sbx_role_t     role;
    sbx_store_t   *store;

    volatile bool  running;
    pthread_t      thread;
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    uint32_t       next_txid;

    inbound_put_t  in_puts[MAX_INBOUND_PUTS];
    pending_rpc_t  rpcs[MAX_PENDING_RPCS];

    sbx_peer_info_t discovered[SBX_MAX_PEERS];
    size_t          discovered_count;
};

static sbx_err_t ep_to_sockaddr(const sbx_endpoint_t *ep, struct sockaddr_in *sa) {
    memset(sa, 0, sizeof(*sa));
    sa->sin_family = AF_INET;
    sa->sin_port = htons(ep->port);
    if (inet_pton(AF_INET, ep->ip, &sa->sin_addr) == 1) {
        return SBX_OK;
    }
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    if (getaddrinfo(ep->ip, NULL, &hints, &res) != 0 || !res) {
        return SBX_ERR_NET;
    }
    *sa = *(struct sockaddr_in *)res->ai_addr;
    sa->sin_port = htons(ep->port);
    freeaddrinfo(res);
    return SBX_OK;
}

static void send_pkt(sbx_sock_t sock, const struct sockaddr_in *dst, const sbx_pkt_hdr_t *h, const void *payload) {
    uint8_t buf[SBX_HDR_LEN + 1400];
    if (h->payload_len > 1400) return;
    encode_hdr(buf, h);
    if (h->payload_len > 0 && payload) {
        memcpy(buf + SBX_HDR_LEN, payload, h->payload_len);
    }
    (void)sendto(sock, (const char *)buf, (int)(SBX_HDR_LEN + h->payload_len), 0,
                 (const struct sockaddr *)dst, sizeof(*dst));
}

static void record_discovered_peer(
    sbx_udp_peer_t *peer,
    const char *device_id,
    sbx_role_t role,
    const char *ip,
    uint16_t port,
    sbx_conn_tier_t tier
) {
    if (!device_id || !device_id[0] || strcmp(device_id, peer->device_id) == 0) return;
    uint64_t now = sbx_now_ms();

    for (size_t i = 0; i < peer->discovered_count; i++) {
        if (strcmp(peer->discovered[i].device_id, device_id) == 0) {
            snprintf(peer->discovered[i].active_ep.ip, sizeof(peer->discovered[i].active_ep.ip), "%s", ip);
            peer->discovered[i].active_ep.port = port;
            if (tier == SBX_CONN_LAN_DIRECT) {
                peer->discovered[i].lan_ep = peer->discovered[i].active_ep;
            }
            peer->discovered[i].role = role;
            peer->discovered[i].tier = tier;
            peer->discovered[i].last_seen_ms = now;
            return;
        }
    }
    if (peer->discovered_count < SBX_MAX_PEERS) {
        sbx_peer_info_t *p = &peer->discovered[peer->discovered_count++];
        memset(p, 0, sizeof(*p));
        snprintf(p->device_id, sizeof(p->device_id), "%s", device_id);
        snprintf(p->name, sizeof(p->name), "peer-%.*s", 8, device_id);
        p->role = role;
        snprintf(p->active_ep.ip, sizeof(p->active_ep.ip), "%s", ip);
        p->active_ep.port = port;
        if (tier == SBX_CONN_LAN_DIRECT) {
            p->lan_ep = p->active_ep;
        }
        p->tier = tier;
        p->last_seen_ms = now;
    }
}

static void free_inbound_put(inbound_put_t *slot) {
    free(slot->buf);
    free(slot->bitmap);
    memset(slot, 0, sizeof(*slot));
}

/* Handle RFC 5389 STUN Binding Response (0x0101) */
static void handle_stun_packet(sbx_udp_peer_t *peer, const uint8_t *buf, size_t len) {
    if (len < 20) return;
    uint16_t msg_type = read_u16_be(buf);
    uint16_t msg_len  = read_u16_be(buf + 2);
    uint32_t magic    = read_u32_be(buf + 4);
    if (msg_type != 0x0101 || magic != 0x2112A442U || (size_t)20 + msg_len > len) return;

    const uint8_t *txid = buf + 8;
    sbx_endpoint_t mapped;
    memset(&mapped, 0, sizeof(mapped));
    bool found = false;

    size_t pos = 20;
    size_t end_pos = (size_t)20 + msg_len;
    while (pos + 4 <= end_pos) {
        uint16_t attr_type = read_u16_be(buf + pos);
        uint16_t attr_len  = read_u16_be(buf + pos + 2);
        pos += 4;
        if (pos + attr_len > end_pos) break;

        if ((attr_type == 0x0020 || attr_type == 0x0001) && attr_len >= 8) {
            uint8_t family = buf[pos + 1];
            if (family == 0x01) { /* IPv4 */
                uint16_t port = read_u16_be(buf + pos + 2);
                uint32_t ip_be = read_u32_be(buf + pos + 4);
                if (attr_type == 0x0020) {
                    port  ^= 0x2112U;
                    ip_be ^= 0x2112A442U;
                }
                struct in_addr addr;
                addr.s_addr = htonl(ip_be);
                inet_ntop(AF_INET, &addr, mapped.ip, sizeof(mapped.ip));
                mapped.port = port;
                found = true;
                if (attr_type == 0x0020) break; /* prefer XOR-MAPPED-ADDRESS */
            }
        }
        pos += (size_t)((attr_len + 3) & ~3);
    }

    if (!found) return;

    pthread_mutex_lock(&peer->mu);
    for (int i = 0; i < MAX_PENDING_RPCS; i++) {
        if (peer->rpcs[i].active && peer->rpcs[i].is_stun &&
            memcmp(peer->rpcs[i].stun_txid, txid, 12) == 0) {
            peer->rpcs[i].stun_result = mapped;
            peer->rpcs[i].done = true;
            peer->rpcs[i].err_code = SBX_OK;
            pthread_cond_broadcast(&peer->cv);
            break;
        }
    }
    pthread_mutex_unlock(&peer->mu);
}

static void handle_sbx_packet(sbx_udp_peer_t *peer, const uint8_t *buf, size_t len, const struct sockaddr_in *from) {
    sbx_pkt_hdr_t h;
    if (!decode_hdr(buf, len, &h)) return;
    const uint8_t *payload = buf + SBX_HDR_LEN;

    char from_ip[64];
    inet_ntop(AF_INET, &from->sin_addr, from_ip, sizeof(from_ip));
    uint16_t from_port = ntohs(from->sin_port);

    switch (h.type) {
        case SBX_PKT_PING: {
            sbx_pkt_hdr_t rep = {
                .type = SBX_PKT_PONG,
                .flags = (uint8_t)peer->role,
                .payload_len = (uint16_t)strlen(peer->device_id),
                .transfer_id = h.transfer_id,
                .seq_no = 0,
                .total_frags = 0,
                .total_bytes = 0
            };
            send_pkt(peer->sock, from, &rep, peer->device_id);
            break;
        }

        case SBX_PKT_PUNCH: {
            /* Reply immediately to open NAT pinhole both ways */
            sbx_pkt_hdr_t rep = {
                .type = SBX_PKT_PUNCH_ACK,
                .flags = (uint8_t)peer->role,
                .payload_len = (uint16_t)strlen(peer->device_id),
                .transfer_id = h.transfer_id,
                .seq_no = 0,
                .total_frags = 0,
                .total_bytes = 0
            };
            send_pkt(peer->sock, from, &rep, peer->device_id);
            if (h.payload_len >= SBX_DEVICE_ID_LEN) {
                char rdev[SBX_DEVICE_ID_LEN + 1];
                memcpy(rdev, payload, SBX_DEVICE_ID_LEN);
                rdev[SBX_DEVICE_ID_LEN] = '\0';
                pthread_mutex_lock(&peer->mu);
                record_discovered_peer(peer, rdev, (sbx_role_t)h.flags, from_ip, from_port, SBX_CONN_WAN_PUNCHED);
                /* Also wake any pending PUNCH waiter targeting this peer */
                for (int i = 0; i < MAX_PENDING_RPCS; i++) {
                    if (peer->rpcs[i].active && peer->rpcs[i].expected_type == SBX_PKT_PUNCH_ACK) {
                        peer->rpcs[i].done = true;
                        peer->rpcs[i].err_code = SBX_OK;
                        pthread_cond_broadcast(&peer->cv);
                    }
                }
                pthread_mutex_unlock(&peer->mu);
            }
            break;
        }

        case SBX_PKT_LAN_BEACON: {
            /* Payload: device_id[32] + role[1] + port_be[2] + vault_id_prefix[16] = 51 bytes */
            if (h.payload_len >= 51) {
                char rdev[SBX_DEVICE_ID_LEN + 1];
                memcpy(rdev, payload, 32);
                rdev[32] = '\0';
                sbx_role_t rrole = (sbx_role_t)payload[32];
                uint16_t rport = read_u16_be(payload + 33);
                /* Match vault_id prefix if both have vault_id, or allow pure storage nodes */
                bool vault_match = true;
                if (peer->vault_id_hex[0] && payload[35] != 0) {
                    vault_match = (memcmp(peer->vault_id_hex, payload + 35, 16) == 0);
                }
                if (vault_match) {
                    pthread_mutex_lock(&peer->mu);
                    record_discovered_peer(peer, rdev, rrole, from_ip, rport, SBX_CONN_LAN_DIRECT);
                    pthread_mutex_unlock(&peer->mu);
                }
            }
            break;
        }

        case SBX_PKT_HAS_CHUNK: {
            if (!peer->store || h.payload_len != SBX_HEX_HASH_LEN) break;
            char hash_hex[SBX_HEX_HASH_LEN + 1];
            memcpy(hash_hex, payload, SBX_HEX_HASH_LEN);
            hash_hex[SBX_HEX_HASH_LEN] = '\0';
            uint8_t has = sbx_store_has(peer->store, hash_hex) ? 1 : 0;
            sbx_pkt_hdr_t rep = {
                .type = SBX_PKT_HAS_ACK,
                .flags = has,
                .payload_len = 0,
                .transfer_id = h.transfer_id
            };
            send_pkt(peer->sock, from, &rep, NULL);
            break;
        }

        case SBX_PKT_GET_CHUNK: {
            if (!peer->store || h.payload_len != SBX_HEX_HASH_LEN) break;
            char hash_hex[SBX_HEX_HASH_LEN + 1];
            memcpy(hash_hex, payload, SBX_HEX_HASH_LEN);
            hash_hex[SBX_HEX_HASH_LEN] = '\0';

            uint8_t *blob = NULL;
            size_t blob_len = 0;
            sbx_err_t err = sbx_store_get(peer->store, hash_hex, &blob, &blob_len);
            if (err != SBX_OK) {
                sbx_pkt_hdr_t rep = {
                    .type = SBX_PKT_ERR,
                    .flags = (uint8_t)(-err),
                    .payload_len = 0,
                    .transfer_id = h.transfer_id
                };
                send_pkt(peer->sock, from, &rep, NULL);
                break;
            }

            uint32_t total_frags = (uint32_t)((blob_len + SBX_UDP_FRAG_SIZE - 1) / SBX_UDP_FRAG_SIZE);
            if (total_frags == 0) total_frags = 1;
            for (uint32_t seq = 0; seq < total_frags; seq++) {
                size_t off = (size_t)seq * SBX_UDP_FRAG_SIZE;
                size_t flen = (off < blob_len) ? (blob_len - off) : 0;
                if (flen > SBX_UDP_FRAG_SIZE) flen = SBX_UDP_FRAG_SIZE;
                sbx_pkt_hdr_t fh = {
                    .type = SBX_PKT_CHUNK_FRAG,
                    .flags = 0,
                    .payload_len = (uint16_t)flen,
                    .transfer_id = h.transfer_id,
                    .seq_no = seq,
                    .total_frags = total_frags,
                    .total_bytes = (uint32_t)blob_len
                };
                send_pkt(peer->sock, from, &fh, flen > 0 ? (blob + off) : NULL);
                /* Gentle pacing every 32 frags to avoid UDP receive buffer drops */
                if ((seq & 31) == 31) {
                    sbx_sleep_ms(1);
                }
            }
            free(blob);
            break;
        }

        case SBX_PKT_GET_FRAG: {
            /* Selective retransmission of a single fragment index (h.seq_no) */
            if (!peer->store || h.payload_len != SBX_HEX_HASH_LEN) break;
            char hash_hex[SBX_HEX_HASH_LEN + 1];
            memcpy(hash_hex, payload, SBX_HEX_HASH_LEN);
            hash_hex[SBX_HEX_HASH_LEN] = '\0';

            uint8_t *blob = NULL;
            size_t blob_len = 0;
            if (sbx_store_get(peer->store, hash_hex, &blob, &blob_len) != SBX_OK) break;

            uint32_t total_frags = (uint32_t)((blob_len + SBX_UDP_FRAG_SIZE - 1) / SBX_UDP_FRAG_SIZE);
            if (total_frags == 0) total_frags = 1;
            if (h.seq_no < total_frags) {
                size_t off = (size_t)h.seq_no * SBX_UDP_FRAG_SIZE;
                size_t flen = (off < blob_len) ? (blob_len - off) : 0;
                if (flen > SBX_UDP_FRAG_SIZE) flen = SBX_UDP_FRAG_SIZE;
                sbx_pkt_hdr_t fh = {
                    .type = SBX_PKT_CHUNK_FRAG,
                    .flags = 0,
                    .payload_len = (uint16_t)flen,
                    .transfer_id = h.transfer_id,
                    .seq_no = h.seq_no,
                    .total_frags = total_frags,
                    .total_bytes = (uint32_t)blob_len
                };
                send_pkt(peer->sock, from, &fh, flen > 0 ? (blob + off) : NULL);
            }
            free(blob);
            break;
        }

        case SBX_PKT_PUT_INIT: {
            if (!peer->store || h.payload_len != SBX_HEX_HASH_LEN) break;
            char hash_hex[SBX_HEX_HASH_LEN + 1];
            memcpy(hash_hex, payload, SBX_HEX_HASH_LEN);
            hash_hex[SBX_HEX_HASH_LEN] = '\0';

            if (h.total_bytes > MAX_CHUNK_BYTES || h.total_frags == 0 || h.total_frags > 1024) {
                sbx_pkt_hdr_t rep = { .type = SBX_PKT_PUT_ACK, .flags = (uint8_t)(-SBX_ERR_INVALID), .transfer_id = h.transfer_id };
                send_pkt(peer->sock, from, &rep, NULL);
                break;
            }

            /* Already stored? Immediately ACK ok! */
            if (sbx_store_has(peer->store, hash_hex)) {
                sbx_pkt_hdr_t rep = { .type = SBX_PKT_PUT_ACK, .flags = 0, .transfer_id = h.transfer_id };
                send_pkt(peer->sock, from, &rep, NULL);
                break;
            }

            pthread_mutex_lock(&peer->mu);
            inbound_put_t *slot = NULL;
            uint64_t now = sbx_now_ms();
            for (int i = 0; i < MAX_INBOUND_PUTS; i++) {
                if (peer->in_puts[i].active && peer->in_puts[i].transfer_id == h.transfer_id) {
                    slot = &peer->in_puts[i];
                    break;
                }
            }
            if (!slot) {
                for (int i = 0; i < MAX_INBOUND_PUTS; i++) {
                    if (!peer->in_puts[i].active || now - peer->in_puts[i].last_activity_ms > 10000) {
                        free_inbound_put(&peer->in_puts[i]);
                        slot = &peer->in_puts[i];
                        break;
                    }
                }
            }
            if (slot && !slot->active) {
                slot->active = true;
                slot->transfer_id = h.transfer_id;
                memcpy(slot->ct_hash, hash_hex, sizeof(slot->ct_hash));
                slot->total_bytes = h.total_bytes;
                slot->total_frags = h.total_frags;
                slot->received_frags = 0;
                slot->buf = (uint8_t *)calloc(1, h.total_bytes > 0 ? h.total_bytes : 1);
                slot->bitmap = (uint8_t *)calloc(1, h.total_frags);
                slot->sender = *from;
                slot->last_activity_ms = now;
                if (!slot->buf || !slot->bitmap) {
                    free_inbound_put(slot);
                    slot = NULL;
                }
            }
            pthread_mutex_unlock(&peer->mu);

            /* Acknowledge PUT_INIT readiness with seq_no = 0xFFFFFFFF */
            sbx_pkt_hdr_t rep = {
                .type = SBX_PKT_PUT_ACK,
                .flags = slot ? 0xFE : (uint8_t)(-SBX_ERR_NOMEM),
                .transfer_id = h.transfer_id,
                .seq_no = 0xFFFFFFFFU
            };
            send_pkt(peer->sock, from, &rep, NULL);
            break;
        }

        case SBX_PKT_CHUNK_FRAG: {
            /* Could belong to an outbound GET_CHUNK rpc OR an inbound PUT_INIT session */
            pthread_mutex_lock(&peer->mu);

            /* 1. Check pending GET_CHUNK RPCs */
            bool matched_rpc = false;
            for (int i = 0; i < MAX_PENDING_RPCS; i++) {
                pending_rpc_t *r = &peer->rpcs[i];
                if (r->active && r->expected_type == 0 && r->transfer_id == h.transfer_id) {
                    matched_rpc = true;
                    if (!r->chunk_buf && h.total_bytes <= MAX_CHUNK_BYTES && h.total_frags > 0 && h.total_frags <= 1024) {
                        r->total_bytes = h.total_bytes;
                        r->total_frags = h.total_frags;
                        r->chunk_buf = (uint8_t *)calloc(1, h.total_bytes > 0 ? h.total_bytes : 1);
                        r->bitmap = (uint8_t *)calloc(1, h.total_frags);
                    }
                    if (r->chunk_buf && h.seq_no < r->total_frags && !r->bitmap[h.seq_no]) {
                        size_t off = (size_t)h.seq_no * SBX_UDP_FRAG_SIZE;
                        if (off + h.payload_len <= r->total_bytes) {
                            if (h.payload_len > 0) {
                                memcpy(r->chunk_buf + off, payload, h.payload_len);
                            }
                            r->bitmap[h.seq_no] = 1;
                            r->received_frags++;
                            if (r->received_frags == r->total_frags) {
                                r->done = true;
                                r->err_code = SBX_OK;
                                pthread_cond_broadcast(&peer->cv);
                            }
                        }
                    }
                    break;
                }
            }

            if (matched_rpc) {
                pthread_mutex_unlock(&peer->mu);
                break;
            }

            /* 2. Check inbound PUT_INIT sessions */
            bool completed = false;
            char done_hash[SBX_HEX_HASH_LEN + 1];
            uint8_t *done_buf = NULL;
            size_t done_len = 0;

            for (int i = 0; i < MAX_INBOUND_PUTS; i++) {
                inbound_put_t *slot = &peer->in_puts[i];
                if (slot->active && slot->transfer_id == h.transfer_id) {
                    slot->last_activity_ms = sbx_now_ms();
                    if (h.seq_no < slot->total_frags && !slot->bitmap[h.seq_no]) {
                        size_t off = (size_t)h.seq_no * SBX_UDP_FRAG_SIZE;
                        if (off + h.payload_len <= slot->total_bytes) {
                            if (h.payload_len > 0) {
                                memcpy(slot->buf + off, payload, h.payload_len);
                            }
                            slot->bitmap[h.seq_no] = 1;
                            slot->received_frags++;
                        }
                    }
                    if (slot->received_frags == slot->total_frags) {
                        memcpy(done_hash, slot->ct_hash, sizeof(done_hash));
                        done_buf = slot->buf;
                        done_len = slot->total_bytes;
                        slot->buf = NULL;
                        free_inbound_put(slot);
                        completed = true;
                    }
                    break;
                }
            }
            pthread_mutex_unlock(&peer->mu);

            if (completed && peer->store) {
                sbx_err_t perr = sbx_store_put(peer->store, done_hash, done_buf, done_len);
                free(done_buf);
                sbx_pkt_hdr_t rep = {
                    .type = SBX_PKT_PUT_ACK,
                    .flags = (perr == SBX_OK) ? 0 : (uint8_t)(-perr),
                    .payload_len = 0,
                    .transfer_id = h.transfer_id,
                    .seq_no = 0
                };
                send_pkt(peer->sock, from, &rep, NULL);
            }
            break;
        }

        case SBX_PKT_GET_HEAD: {
            if (!peer->store || h.payload_len == 0 || h.payload_len >= 128) break;
            char fid[128];
            memcpy(fid, payload, h.payload_len);
            fid[h.payload_len] = '\0';

            sbx_folder_head_t head;
            sbx_err_t err = sbx_store_get_head(peer->store, fid, &head);
            if (err != SBX_OK) {
                sbx_pkt_hdr_t rep = {
                    .type = SBX_PKT_ERR,
                    .flags = (uint8_t)(-err),
                    .transfer_id = h.transfer_id
                };
                send_pkt(peer->sock, from, &rep, NULL);
                break;
            }
            char resp[256];
            int n = snprintf(resp, sizeof(resp), "%s|%llu|%llu|%s",
                             head.manifest_hash,
                             (unsigned long long)head.revision,
                             (unsigned long long)head.updated_at,
                             head.updated_by);
            sbx_pkt_hdr_t rep = {
                .type = SBX_PKT_HEAD_RESP,
                .flags = 0,
                .payload_len = (uint16_t)n,
                .transfer_id = h.transfer_id
            };
            send_pkt(peer->sock, from, &rep, resp);
            break;
        }

        case SBX_PKT_SET_HEAD: {
            if (!peer->store || h.payload_len == 0 || h.payload_len >= 400) break;
            char body[400];
            memcpy(body, payload, h.payload_len);
            body[h.payload_len] = '\0';

            /* Format: folder_id|manifest_hash|revision|updated_at|updated_by */
            sbx_folder_head_t head;
            memset(&head, 0, sizeof(head));
            char *p1 = strchr(body, '|');
            char *p2 = p1 ? strchr(p1 + 1, '|') : NULL;
            char *p3 = p2 ? strchr(p2 + 1, '|') : NULL;
            char *p4 = p3 ? strchr(p3 + 1, '|') : NULL;
            sbx_err_t err = SBX_ERR_INVALID;
            if (p1 && p2 && p3 && p4) {
                *p1 = *p2 = *p3 = *p4 = '\0';
                snprintf(head.folder_id, sizeof(head.folder_id), "%s", body);
                snprintf(head.manifest_hash, sizeof(head.manifest_hash), "%s", p1 + 1);
                head.revision = strtoull(p2 + 1, NULL, 10);
                head.updated_at = strtoull(p3 + 1, NULL, 10);
                snprintf(head.updated_by, sizeof(head.updated_by), "%s", p4 + 1);
                err = sbx_store_set_head(peer->store, &head);
            }
            sbx_pkt_hdr_t rep = {
                .type = SBX_PKT_HEAD_ACK,
                .flags = (err == SBX_OK) ? 0 : (uint8_t)(-err),
                .transfer_id = h.transfer_id
            };
            send_pkt(peer->sock, from, &rep, NULL);
            break;
        }

        /* Replies to our outbound client RPCs */
        case SBX_PKT_PONG:
        case SBX_PKT_PUNCH_ACK:
        case SBX_PKT_HAS_ACK:
        case SBX_PKT_PUT_ACK:
        case SBX_PKT_HEAD_RESP:
        case SBX_PKT_HEAD_ACK:
        case SBX_PKT_ERR: {
            pthread_mutex_lock(&peer->mu);
            for (int i = 0; i < MAX_PENDING_RPCS; i++) {
                pending_rpc_t *r = &peer->rpcs[i];
                if (!r->active || r->is_stun) continue;
                if (r->transfer_id != h.transfer_id) continue;
                /* Ignore intermediate PUT_INIT ready ack when waiting for final PUT_ACK */
                if (h.type == SBX_PKT_PUT_ACK && h.flags == 0xFE && r->expected_type == SBX_PKT_PUT_ACK) {
                    /* Store flag in resp_buf[0] and wake waiter */
                    r->resp_buf[0] = 0xFE;
                    r->resp_len = 1;
                    r->done = true;
                    r->err_code = SBX_OK;
                    pthread_cond_broadcast(&peer->cv);
                    break;
                }
                if (h.type == SBX_PKT_ERR) {
                    r->done = true;
                    r->err_code = -(int32_t)h.flags;
                    pthread_cond_broadcast(&peer->cv);
                    break;
                }
                if (r->expected_type == h.type) {
                    r->done = true;
                    r->err_code = (h.type == SBX_PKT_PUT_ACK || h.type == SBX_PKT_HEAD_ACK)
                                    ? (h.flags == 0 ? SBX_OK : -(int32_t)h.flags)
                                    : SBX_OK;
                    if (h.type == SBX_PKT_HAS_ACK) {
                        r->resp_buf[0] = h.flags;
                        r->resp_len = 1;
                    } else {
                        size_t clen = h.payload_len < sizeof(r->resp_buf) ? h.payload_len : sizeof(r->resp_buf) - 1;
                        if (clen > 0) memcpy(r->resp_buf, payload, clen);
                        r->resp_buf[clen] = '\0';
                        r->resp_len = clen;
                    }
                    pthread_cond_broadcast(&peer->cv);
                    break;
                }
            }
            pthread_mutex_unlock(&peer->mu);
            break;
        }
        default:
            break;
    }
}

static void *udp_worker_thread(void *arg) {
    sbx_udp_peer_t *peer = (sbx_udp_peer_t *)arg;
    uint8_t buf[2048];

    while (peer->running) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(peer->sock, &rfds);
#if defined(_WIN32)
        int maxfd = 0;
        if (peer->mcast_sock != SBX_INVALID_SOCK) {
            FD_SET(peer->mcast_sock, &rfds);
        }
#else
        int maxfd = peer->sock;
        if (peer->mcast_sock != SBX_INVALID_SOCK) {
            FD_SET(peer->mcast_sock, &rfds);
            if (peer->mcast_sock > maxfd) maxfd = peer->mcast_sock;
        }
#endif

        struct timeval tv = { 0, 50000 }; /* 50 ms */
        int n = select(maxfd + 1, &rfds, NULL, NULL, &tv);
        if (n <= 0) continue;

        if (FD_ISSET(peer->sock, &rfds)) {
            struct sockaddr_in from;
            sbx_socklen_t flen = sizeof(from);
            int r = (int)recvfrom(peer->sock, (char *)buf, (int)sizeof(buf), 0, (struct sockaddr *)&from, &flen);
            if (r >= 4) {
                if (buf[0] == 'S' && buf[1] == 'B' && buf[2] == 'X' && buf[3] == '1') {
                    handle_sbx_packet(peer, buf, (size_t)r, &from);
                } else if (r >= 20 && read_u32_be(buf + 4) == 0x2112A442U) {
                    handle_stun_packet(peer, buf, (size_t)r);
                }
            }
        }

        if (peer->mcast_sock != SBX_INVALID_SOCK && FD_ISSET(peer->mcast_sock, &rfds)) {
            struct sockaddr_in from;
            sbx_socklen_t flen = sizeof(from);
            int r = (int)recvfrom(peer->mcast_sock, (char *)buf, (int)sizeof(buf), 0, (struct sockaddr *)&from, &flen);
            if (r >= SBX_HDR_LEN && buf[0] == 'S' && buf[1] == 'B' && buf[2] == 'X' && buf[3] == '1') {
                handle_sbx_packet(peer, buf, (size_t)r, &from);
            }
        }
    }
    return NULL;
}

sbx_err_t sbx_udp_peer_start(
    uint16_t listen_port,
    const char *device_id,
    const char *vault_id_hex,
    sbx_role_t role,
    sbx_store_t *store,
    sbx_udp_peer_t **out_peer
) {
    if (!device_id || !out_peer) return SBX_ERR_INVALID;
    ensure_wsa();

    sbx_udp_peer_t *p = (sbx_udp_peer_t *)calloc(1, sizeof(sbx_udp_peer_t));
    if (!p) return SBX_ERR_NOMEM;

    p->sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (p->sock == SBX_INVALID_SOCK) {
        free(p);
        return SBX_ERR_NET;
    }
    p->mcast_sock = SBX_INVALID_SOCK;

    int reuse = 1;
    setsockopt(p->sock, SOL_SOCKET, SO_REUSEADDR, (const char *)&reuse, sizeof(reuse));
    int rcvbuf = 2 * 1024 * 1024;
    setsockopt(p->sock, SOL_SOCKET, SO_RCVBUF, (const char *)&rcvbuf, sizeof(rcvbuf));
    int sndbuf = 2 * 1024 * 1024;
    setsockopt(p->sock, SOL_SOCKET, SO_SNDBUF, (const char *)&sndbuf, sizeof(sndbuf));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(listen_port);

    if (bind(p->sock, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        sbx_close_sock(p->sock);
        free(p);
        return SBX_ERR_NET;
    }

    sbx_socklen_t alen = sizeof(addr);
    if (getsockname(p->sock, (struct sockaddr *)&addr, &alen) == 0) {
        p->port = ntohs(addr.sin_port);
    }

    /* Best-effort LAN multicast listener socket on SBX_DEFAULT_LAN_PORT */
    sbx_sock_t ms = socket(AF_INET, SOCK_DGRAM, 0);
    if (ms != SBX_INVALID_SOCK) {
        setsockopt(ms, SOL_SOCKET, SO_REUSEADDR, (const char *)&reuse, sizeof(reuse));
#ifdef SO_REUSEPORT
        setsockopt(ms, SOL_SOCKET, SO_REUSEPORT, (const char *)&reuse, sizeof(reuse));
#endif
        struct sockaddr_in maddr;
        memset(&maddr, 0, sizeof(maddr));
        maddr.sin_family = AF_INET;
        maddr.sin_addr.s_addr = INADDR_ANY;
        maddr.sin_port = htons(SBX_DEFAULT_LAN_PORT);
        if (bind(ms, (struct sockaddr *)&maddr, sizeof(maddr)) == 0) {
            struct ip_mreq mreq;
            memset(&mreq, 0, sizeof(mreq));
            inet_pton(AF_INET, SBX_LAN_MCAST_GROUP, &mreq.imr_multiaddr);
            mreq.imr_interface.s_addr = INADDR_ANY;
            (void)setsockopt(ms, IPPROTO_IP, IP_ADD_MEMBERSHIP, (const char *)&mreq, sizeof(mreq));
            p->mcast_sock = ms;
        } else {
            sbx_close_sock(ms);
        }
    }

    snprintf(p->device_id, sizeof(p->device_id), "%s", device_id);
    if (vault_id_hex) {
        snprintf(p->vault_id_hex, sizeof(p->vault_id_hex), "%s", vault_id_hex);
    }
    p->role = role;
    p->store = store;
    p->next_txid = (uint32_t)(sbx_now_ms() & 0x7FFFFFFFU) + 1;
    pthread_mutex_init(&p->mu, NULL);
    pthread_cond_init(&p->cv, NULL);
    p->running = true;

    if (pthread_create(&p->thread, NULL, udp_worker_thread, p) != 0) {
        p->running = false;
        sbx_close_sock(p->sock);
        if (p->mcast_sock != SBX_INVALID_SOCK) sbx_close_sock(p->mcast_sock);
        pthread_mutex_destroy(&p->mu);
        pthread_cond_destroy(&p->cv);
        free(p);
        return SBX_ERR_NET;
    }

    *out_peer = p;
    return SBX_OK;
}

void sbx_udp_peer_stop(sbx_udp_peer_t *peer) {
    if (!peer) return;
    peer->running = false;
    pthread_join(peer->thread, NULL);
    for (int i = 0; i < MAX_INBOUND_PUTS; i++) {
        free_inbound_put(&peer->in_puts[i]);
    }
    sbx_close_sock(peer->sock);
    if (peer->mcast_sock != SBX_INVALID_SOCK) sbx_close_sock(peer->mcast_sock);
    pthread_mutex_destroy(&peer->mu);
    pthread_cond_destroy(&peer->cv);
    free(peer);
}

uint16_t sbx_udp_peer_port(const sbx_udp_peer_t *peer) {
    return peer ? peer->port : 0;
}

sbx_err_t sbx_get_local_ip(char out_ip[64]) {
    ensure_wsa();
    snprintf(out_ip, 64, "127.0.0.1");
    sbx_sock_t s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s == SBX_INVALID_SOCK) return SBX_OK;
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(53);
    inet_pton(AF_INET, "1.1.1.1", &dst.sin_addr);
    if (connect(s, (struct sockaddr *)&dst, sizeof(dst)) == 0) {
        struct sockaddr_in local;
        sbx_socklen_t len = sizeof(local);
        if (getsockname(s, (struct sockaddr *)&local, &len) == 0) {
            inet_ntop(AF_INET, &local.sin_addr, out_ip, 64);
        }
    }
    sbx_close_sock(s);
    return SBX_OK;
}

static pending_rpc_t *alloc_rpc(sbx_udp_peer_t *peer, uint32_t *out_txid, uint8_t expected_type) {
    for (int i = 0; i < MAX_PENDING_RPCS; i++) {
        if (!peer->rpcs[i].active) {
            memset(&peer->rpcs[i], 0, sizeof(peer->rpcs[i]));
            peer->rpcs[i].active = true;
            peer->rpcs[i].transfer_id = ++peer->next_txid;
            peer->rpcs[i].expected_type = expected_type;
            if (out_txid) *out_txid = peer->rpcs[i].transfer_id;
            return &peer->rpcs[i];
        }
    }
    return NULL;
}

static void release_rpc(pending_rpc_t *r) {
    if (!r) return;
    free(r->chunk_buf);
    free(r->bitmap);
    memset(r, 0, sizeof(*r));
}

static void compute_abs_timeout(struct timespec *ts, int add_ms) {
#if defined(_WIN32)
    uint64_t end_ms = sbx_now_ms() + (uint64_t)add_ms;
    ts->tv_sec = (time_t)(end_ms / 1000ULL);
    ts->tv_nsec = (long)((end_ms % 1000ULL) * 1000000ULL);
#else
    clock_gettime(CLOCK_REALTIME, ts);
    ts->tv_sec  += add_ms / 1000;
    ts->tv_nsec += (long)(add_ms % 1000) * 1000000L;
    if (ts->tv_nsec >= 1000000000L) {
        ts->tv_sec += 1;
        ts->tv_nsec -= 1000000000L;
    }
#endif
}

sbx_err_t sbx_stun_discover(
    sbx_udp_peer_t *peer,
    const char *stun_host,
    uint16_t stun_port,
    int timeout_ms,
    sbx_endpoint_t *out_public
) {
    if (!peer || !stun_host || !out_public) return SBX_ERR_INVALID;

    sbx_endpoint_t ep;
    snprintf(ep.ip, sizeof(ep.ip), "%s", stun_host);
    ep.port = stun_port;
    struct sockaddr_in dst;
    if (ep_to_sockaddr(&ep, &dst) != SBX_OK) return SBX_ERR_NET;

    uint8_t req[20];
    write_u16_be(req, 0x0001); /* Binding Request */
    write_u16_be(req + 2, 0);
    write_u32_be(req + 4, 0x2112A442U);
    if (sbx_random_bytes(req + 8, 12) != SBX_OK) return SBX_ERR_CRYPTO;

    pthread_mutex_lock(&peer->mu);
    pending_rpc_t *r = alloc_rpc(peer, NULL, 0);
    if (!r) {
        pthread_mutex_unlock(&peer->mu);
        return SBX_ERR_NOMEM;
    }
    r->is_stun = true;
    memcpy(r->stun_txid, req + 8, 12);
    pthread_mutex_unlock(&peer->mu);

    (void)sendto(peer->sock, (const char *)req, (int)sizeof(req), 0, (struct sockaddr *)&dst, sizeof(dst));

    struct timespec ts;
    compute_abs_timeout(&ts, timeout_ms > 0 ? timeout_ms : 1500);

    pthread_mutex_lock(&peer->mu);
    while (!r->done) {
        if (pthread_cond_timedwait(&peer->cv, &peer->mu, &ts) == ETIMEDOUT) break;
    }
    sbx_err_t err = r->done ? (sbx_err_t)r->err_code : SBX_ERR_TIMEOUT;
    if (err == SBX_OK) {
        *out_public = r->stun_result;
    }
    release_rpc(r);
    pthread_mutex_unlock(&peer->mu);
    return err;
}

sbx_err_t sbx_lan_send_beacon(sbx_udp_peer_t *peer, uint16_t lan_port) {
    if (!peer) return SBX_ERR_INVALID;
    uint16_t port = lan_port ? lan_port : SBX_DEFAULT_LAN_PORT;

    uint8_t payload[51];
    memset(payload, 0, sizeof(payload));
    memcpy(payload, peer->device_id, strlen(peer->device_id) < 32 ? strlen(peer->device_id) : 32);
    payload[32] = (uint8_t)peer->role;
    write_u16_be(payload + 33, peer->port);
    if (peer->vault_id_hex[0]) {
        memcpy(payload + 35, peer->vault_id_hex, 16);
    }

    sbx_pkt_hdr_t h = {
        .type = SBX_PKT_LAN_BEACON,
        .flags = 0,
        .payload_len = sizeof(payload),
        .transfer_id = 0
    };

    struct sockaddr_in mcast;
    memset(&mcast, 0, sizeof(mcast));
    mcast.sin_family = AF_INET;
    mcast.sin_port = htons(port);
    inet_pton(AF_INET, SBX_LAN_MCAST_GROUP, &mcast.sin_addr);

    unsigned char loop = 1;
    setsockopt(peer->sock, IPPROTO_IP, IP_MULTICAST_LOOP, (const char *)&loop, sizeof(loop));
    send_pkt(peer->sock, &mcast, &h, payload);
    return SBX_OK;
}

size_t sbx_udp_peer_list_discovered(sbx_udp_peer_t *peer, sbx_peer_info_t *out_peers, size_t max_peers) {
    if (!peer || !out_peers || max_peers == 0) return 0;
    pthread_mutex_lock(&peer->mu);
    size_t n = peer->discovered_count < max_peers ? peer->discovered_count : max_peers;
    memcpy(out_peers, peer->discovered, n * sizeof(sbx_peer_info_t));
    pthread_mutex_unlock(&peer->mu);
    return n;
}

sbx_err_t sbx_udp_punch(sbx_udp_peer_t *peer, const sbx_endpoint_t *remote, int timeout_ms) {
    if (!peer || !remote) return SBX_ERR_INVALID;
    struct sockaddr_in dst;
    if (ep_to_sockaddr(remote, &dst) != SBX_OK) return SBX_ERR_NET;

    pthread_mutex_lock(&peer->mu);
    uint32_t txid = 0;
    pending_rpc_t *r = alloc_rpc(peer, &txid, SBX_PKT_PUNCH_ACK);
    pthread_mutex_unlock(&peer->mu);
    if (!r) return SBX_ERR_NOMEM;

    sbx_pkt_hdr_t h = {
        .type = SBX_PKT_PUNCH,
        .flags = (uint8_t)peer->role,
        .payload_len = (uint16_t)strlen(peer->device_id),
        .transfer_id = txid
    };

    int total_wait = timeout_ms > 0 ? timeout_ms : 2000;
    int elapsed = 0;
    sbx_err_t err = SBX_ERR_TIMEOUT;

    while (elapsed < total_wait) {
        send_pkt(peer->sock, &dst, &h, peer->device_id);
        struct timespec ts;
        compute_abs_timeout(&ts, 120);
        pthread_mutex_lock(&peer->mu);
        if (!r->done) {
            pthread_cond_timedwait(&peer->cv, &peer->mu, &ts);
        }
        if (r->done) {
            err = (sbx_err_t)r->err_code;
            release_rpc(r);
            pthread_mutex_unlock(&peer->mu);
            return err;
        }
        pthread_mutex_unlock(&peer->mu);
        elapsed += 120;
    }

    pthread_mutex_lock(&peer->mu);
    release_rpc(r);
    pthread_mutex_unlock(&peer->mu);
    return SBX_ERR_TIMEOUT;
}

sbx_err_t sbx_udp_ping(sbx_udp_peer_t *peer, const sbx_endpoint_t *remote, int timeout_ms) {
    if (!peer || !remote) return SBX_ERR_INVALID;
    struct sockaddr_in dst;
    if (ep_to_sockaddr(remote, &dst) != SBX_OK) return SBX_ERR_NET;

    pthread_mutex_lock(&peer->mu);
    uint32_t txid = 0;
    pending_rpc_t *r = alloc_rpc(peer, &txid, SBX_PKT_PONG);
    pthread_mutex_unlock(&peer->mu);
    if (!r) return SBX_ERR_NOMEM;

    sbx_pkt_hdr_t h = { .type = SBX_PKT_PING, .transfer_id = txid };
    send_pkt(peer->sock, &dst, &h, NULL);

    struct timespec ts;
    compute_abs_timeout(&ts, timeout_ms > 0 ? timeout_ms : 1000);
    pthread_mutex_lock(&peer->mu);
    while (!r->done) {
        if (pthread_cond_timedwait(&peer->cv, &peer->mu, &ts) == ETIMEDOUT) break;
    }
    sbx_err_t err = r->done ? (sbx_err_t)r->err_code : SBX_ERR_TIMEOUT;
    release_rpc(r);
    pthread_mutex_unlock(&peer->mu);
    return err;
}

sbx_err_t sbx_udp_has_chunk(
    sbx_udp_peer_t *peer,
    const sbx_endpoint_t *remote,
    const char ct_hash[SBX_HEX_HASH_LEN + 1],
    bool *out_has,
    int timeout_ms
) {
    if (!peer || !remote || !ct_hash || !out_has) return SBX_ERR_INVALID;
    struct sockaddr_in dst;
    if (ep_to_sockaddr(remote, &dst) != SBX_OK) return SBX_ERR_NET;

    pthread_mutex_lock(&peer->mu);
    uint32_t txid = 0;
    pending_rpc_t *r = alloc_rpc(peer, &txid, SBX_PKT_HAS_ACK);
    pthread_mutex_unlock(&peer->mu);
    if (!r) return SBX_ERR_NOMEM;

    sbx_pkt_hdr_t h = {
        .type = SBX_PKT_HAS_CHUNK,
        .payload_len = SBX_HEX_HASH_LEN,
        .transfer_id = txid
    };
    send_pkt(peer->sock, &dst, &h, ct_hash);

    struct timespec ts;
    compute_abs_timeout(&ts, timeout_ms > 0 ? timeout_ms : 1500);
    pthread_mutex_lock(&peer->mu);
    while (!r->done) {
        if (pthread_cond_timedwait(&peer->cv, &peer->mu, &ts) == ETIMEDOUT) break;
    }
    sbx_err_t err = r->done ? (sbx_err_t)r->err_code : SBX_ERR_TIMEOUT;
    if (err == SBX_OK) *out_has = (r->resp_buf[0] != 0);
    release_rpc(r);
    pthread_mutex_unlock(&peer->mu);
    return err;
}

sbx_err_t sbx_udp_put_chunk(
    sbx_udp_peer_t *peer,
    const sbx_endpoint_t *remote,
    const char ct_hash[SBX_HEX_HASH_LEN + 1],
    const uint8_t *blob,
    size_t blob_len,
    int timeout_ms
) {
    if (!peer || !remote || !ct_hash || (!blob && blob_len > 0)) return SBX_ERR_INVALID;
    struct sockaddr_in dst;
    if (ep_to_sockaddr(remote, &dst) != SBX_OK) return SBX_ERR_NET;

    uint32_t total_frags = (uint32_t)((blob_len + SBX_UDP_FRAG_SIZE - 1) / SBX_UDP_FRAG_SIZE);
    if (total_frags == 0) total_frags = 1;

    pthread_mutex_lock(&peer->mu);
    uint32_t txid = 0;
    pending_rpc_t *r = alloc_rpc(peer, &txid, SBX_PKT_PUT_ACK);
    pthread_mutex_unlock(&peer->mu);
    if (!r) return SBX_ERR_NOMEM;

    /* Phase 1: PUT_INIT handshake */
    sbx_pkt_hdr_t init_h = {
        .type = SBX_PKT_PUT_INIT,
        .payload_len = SBX_HEX_HASH_LEN,
        .transfer_id = txid,
        .seq_no = 0,
        .total_frags = total_frags,
        .total_bytes = (uint32_t)blob_len
    };
    send_pkt(peer->sock, &dst, &init_h, ct_hash);

    struct timespec ts;
    compute_abs_timeout(&ts, timeout_ms > 0 ? timeout_ms : 2000);
    pthread_mutex_lock(&peer->mu);
    while (!r->done) {
        if (pthread_cond_timedwait(&peer->cv, &peer->mu, &ts) == ETIMEDOUT) break;
    }
    if (!r->done) {
        release_rpc(r);
        pthread_mutex_unlock(&peer->mu);
        return SBX_ERR_TIMEOUT;
    }
    /* If server already has the chunk, resp_buf[0] != 0xFE and err_code == SBX_OK */
    if (r->err_code != SBX_OK || r->resp_len == 0 || r->resp_buf[0] != 0xFE) {
        sbx_err_t done_err = (sbx_err_t)r->err_code;
        release_rpc(r);
        pthread_mutex_unlock(&peer->mu);
        return done_err;
    }
    /* Reset waiter for final PUT_ACK after streaming fragments */
    r->done = false;
    r->resp_len = 0;
    pthread_mutex_unlock(&peer->mu);

    /* Phase 2: Stream fragments (up to 3 rounds if final ACK not yet received) */
    for (int attempt = 0; attempt < 3; attempt++) {
        for (uint32_t seq = 0; seq < total_frags; seq++) {
            size_t off = (size_t)seq * SBX_UDP_FRAG_SIZE;
            size_t flen = (off < blob_len) ? (blob_len - off) : 0;
            if (flen > SBX_UDP_FRAG_SIZE) flen = SBX_UDP_FRAG_SIZE;
            sbx_pkt_hdr_t fh = {
                .type = SBX_PKT_CHUNK_FRAG,
                .payload_len = (uint16_t)flen,
                .transfer_id = txid,
                .seq_no = seq,
                .total_frags = total_frags,
                .total_bytes = (uint32_t)blob_len
            };
            send_pkt(peer->sock, &dst, &fh, flen > 0 ? (blob + off) : NULL);
            if ((seq & 31) == 31) {
                sbx_sleep_ms(1);
            }
        }

        compute_abs_timeout(&ts, (timeout_ms > 0 ? timeout_ms : 2500) / 2);
        pthread_mutex_lock(&peer->mu);
        while (!r->done) {
            if (pthread_cond_timedwait(&peer->cv, &peer->mu, &ts) == ETIMEDOUT) break;
        }
        if (r->done) {
            sbx_err_t err = (sbx_err_t)r->err_code;
            release_rpc(r);
            pthread_mutex_unlock(&peer->mu);
            return err;
        }
        pthread_mutex_unlock(&peer->mu);
    }

    pthread_mutex_lock(&peer->mu);
    release_rpc(r);
    pthread_mutex_unlock(&peer->mu);
    return SBX_ERR_TIMEOUT;
}

sbx_err_t sbx_udp_get_chunk(
    sbx_udp_peer_t *peer,
    const sbx_endpoint_t *remote,
    const char ct_hash[SBX_HEX_HASH_LEN + 1],
    uint8_t **out_blob,
    size_t *out_len,
    int timeout_ms
) {
    if (!peer || !remote || !ct_hash || !out_blob || !out_len) return SBX_ERR_INVALID;
    struct sockaddr_in dst;
    if (ep_to_sockaddr(remote, &dst) != SBX_OK) return SBX_ERR_NET;

    pthread_mutex_lock(&peer->mu);
    uint32_t txid = 0;
    pending_rpc_t *r = alloc_rpc(peer, &txid, 0); /* 0 = multi-frag chunk transfer */
    pthread_mutex_unlock(&peer->mu);
    if (!r) return SBX_ERR_NOMEM;

    sbx_pkt_hdr_t h = {
        .type = SBX_PKT_GET_CHUNK,
        .payload_len = SBX_HEX_HASH_LEN,
        .transfer_id = txid
    };
    send_pkt(peer->sock, &dst, &h, ct_hash);

    int total_wait = timeout_ms > 0 ? timeout_ms : 3000;
    int step_ms = 350;
    int waited = 0;

    while (waited < total_wait) {
        struct timespec ts;
        compute_abs_timeout(&ts, step_ms);
        pthread_mutex_lock(&peer->mu);
        if (!r->done) {
            pthread_cond_timedwait(&peer->cv, &peer->mu, &ts);
        }
        if (r->done) {
            sbx_err_t err = (sbx_err_t)r->err_code;
            if (err == SBX_OK) {
                uint8_t *buf = r->chunk_buf;
                size_t len = r->total_bytes;
                r->chunk_buf = NULL;
                release_rpc(r);
                pthread_mutex_unlock(&peer->mu);

                /* Verify integrity of reassembled ciphertext blob */
                uint8_t actual[SBX_HASH_LEN];
                char actual_hex[SBX_HEX_HASH_LEN + 1];
                sbx_blake3(buf, len, actual);
                sbx_bytes_to_hex(actual, SBX_HASH_LEN, actual_hex);
                if (strcmp(actual_hex, ct_hash) != 0) {
                    free(buf);
                    return SBX_ERR_CORRUPT;
                }
                *out_blob = buf;
                *out_len = len;
                return SBX_OK;
            }
            release_rpc(r);
            pthread_mutex_unlock(&peer->mu);
            return err;
        }

        /* Request any missing fragments selectively, or retry GET_CHUNK */
        if (r->total_frags > 0 && r->bitmap) {
            uint32_t missing_sent = 0;
            for (uint32_t seq = 0; seq < r->total_frags && missing_sent < 32; seq++) {
                if (!r->bitmap[seq]) {
                    sbx_pkt_hdr_t fh = {
                        .type = SBX_PKT_GET_FRAG,
                        .payload_len = SBX_HEX_HASH_LEN,
                        .transfer_id = txid,
                        .seq_no = seq
                    };
                    send_pkt(peer->sock, &dst, &fh, ct_hash);
                    missing_sent++;
                }
            }
        } else {
            send_pkt(peer->sock, &dst, &h, ct_hash);
        }
        pthread_mutex_unlock(&peer->mu);
        waited += step_ms;
    }

    pthread_mutex_lock(&peer->mu);
    release_rpc(r);
    pthread_mutex_unlock(&peer->mu);
    return SBX_ERR_TIMEOUT;
}

sbx_err_t sbx_udp_set_head(
    sbx_udp_peer_t *peer,
    const sbx_endpoint_t *remote,
    const sbx_folder_head_t *head,
    int timeout_ms
) {
    if (!peer || !remote || !head) return SBX_ERR_INVALID;
    struct sockaddr_in dst;
    if (ep_to_sockaddr(remote, &dst) != SBX_OK) return SBX_ERR_NET;

    char body[384];
    int n = snprintf(body, sizeof(body), "%s|%s|%llu|%llu|%s",
                     head->folder_id, head->manifest_hash,
                     (unsigned long long)head->revision,
                     (unsigned long long)head->updated_at,
                     head->updated_by);

    pthread_mutex_lock(&peer->mu);
    uint32_t txid = 0;
    pending_rpc_t *r = alloc_rpc(peer, &txid, SBX_PKT_HEAD_ACK);
    pthread_mutex_unlock(&peer->mu);
    if (!r) return SBX_ERR_NOMEM;

    sbx_pkt_hdr_t h = {
        .type = SBX_PKT_SET_HEAD,
        .payload_len = (uint16_t)n,
        .transfer_id = txid
    };
    send_pkt(peer->sock, &dst, &h, body);

    struct timespec ts;
    compute_abs_timeout(&ts, timeout_ms > 0 ? timeout_ms : 1500);
    pthread_mutex_lock(&peer->mu);
    while (!r->done) {
        if (pthread_cond_timedwait(&peer->cv, &peer->mu, &ts) == ETIMEDOUT) break;
    }
    sbx_err_t err = r->done ? (sbx_err_t)r->err_code : SBX_ERR_TIMEOUT;
    release_rpc(r);
    pthread_mutex_unlock(&peer->mu);
    return err;
}

sbx_err_t sbx_udp_get_head(
    sbx_udp_peer_t *peer,
    const sbx_endpoint_t *remote,
    const char *folder_id,
    sbx_folder_head_t *out_head,
    int timeout_ms
) {
    if (!peer || !remote || !folder_id || !out_head) return SBX_ERR_INVALID;
    struct sockaddr_in dst;
    if (ep_to_sockaddr(remote, &dst) != SBX_OK) return SBX_ERR_NET;

    pthread_mutex_lock(&peer->mu);
    uint32_t txid = 0;
    pending_rpc_t *r = alloc_rpc(peer, &txid, SBX_PKT_HEAD_RESP);
    pthread_mutex_unlock(&peer->mu);
    if (!r) return SBX_ERR_NOMEM;

    sbx_pkt_hdr_t h = {
        .type = SBX_PKT_GET_HEAD,
        .payload_len = (uint16_t)strlen(folder_id),
        .transfer_id = txid
    };
    send_pkt(peer->sock, &dst, &h, folder_id);

    struct timespec ts;
    compute_abs_timeout(&ts, timeout_ms > 0 ? timeout_ms : 1500);
    pthread_mutex_lock(&peer->mu);
    while (!r->done) {
        if (pthread_cond_timedwait(&peer->cv, &peer->mu, &ts) == ETIMEDOUT) break;
    }
    sbx_err_t err = r->done ? (sbx_err_t)r->err_code : SBX_ERR_TIMEOUT;
    char copy[384];
    size_t clen = 0;
    if (err == SBX_OK) {
        clen = r->resp_len < sizeof(copy) - 1 ? r->resp_len : sizeof(copy) - 1;
        memcpy(copy, r->resp_buf, clen);
        copy[clen] = '\0';
    }
    release_rpc(r);
    pthread_mutex_unlock(&peer->mu);

    if (err != SBX_OK) return err;

    memset(out_head, 0, sizeof(*out_head));
    snprintf(out_head->folder_id, sizeof(out_head->folder_id), "%s", folder_id);
    char *p1 = strchr(copy, '|');
    char *p2 = p1 ? strchr(p1 + 1, '|') : NULL;
    char *p3 = p2 ? strchr(p2 + 1, '|') : NULL;
    if (!p1 || !p2 || !p3) return SBX_ERR_CORRUPT;
    *p1 = *p2 = *p3 = '\0';
    snprintf(out_head->manifest_hash, sizeof(out_head->manifest_hash), "%s", copy);
    out_head->revision = strtoull(p1 + 1, NULL, 10);
    out_head->updated_at = strtoull(p2 + 1, NULL, 10);
    snprintf(out_head->updated_by, sizeof(out_head->updated_by), "%s", p3 + 1);
    return SBX_OK;
}

/* =========================================================================
 * Lightweight HTTP/HTTPS Client for Cloudflare Coordinator & Relay
 * ========================================================================= */

typedef struct {
    bool     use_tls;
    char     host[128];
    uint16_t port;
    char     base_path[128];
} parsed_url_t;

static bool parse_url(const char *url, parsed_url_t *out) {
    memset(out, 0, sizeof(*out));
    const char *p = url;
    if (strncmp(p, "https://", 8) == 0) {
        out->use_tls = true;
        out->port = 443;
        p += 8;
    } else if (strncmp(p, "http://", 7) == 0) {
        out->use_tls = false;
        out->port = 80;
        p += 7;
    } else {
        return false;
    }

    const char *slash = strchr(p, '/');
    const char *host_end = slash ? slash : p + strlen(p);
    const char *colon = memchr(p, ':', (size_t)(host_end - p));
    if (colon) {
        size_t hlen = (size_t)(colon - p);
        if (hlen >= sizeof(out->host)) return false;
        memcpy(out->host, p, hlen);
        out->port = (uint16_t)atoi(colon + 1);
    } else {
        size_t hlen = (size_t)(host_end - p);
        if (hlen >= sizeof(out->host)) return false;
        memcpy(out->host, p, hlen);
    }
    if (slash) {
        snprintf(out->base_path, sizeof(out->base_path), "%s", slash);
        size_t blen = strlen(out->base_path);
        while (blen > 0 && out->base_path[blen - 1] == '/') {
            out->base_path[--blen] = '\0';
        }
    }
    return out->host[0] != '\0';
}

static sbx_err_t http_request(
    const sbx_coord_t *coord,
    const char *method,
    const char *path,
    const char *content_type,
    const uint8_t *req_body,
    size_t req_len,
    int *out_status,
    uint8_t **out_body,
    size_t *out_len
) {
    if (!coord || !coord->base_url[0]) return SBX_ERR_INVALID;
    parsed_url_t u;
    if (!parse_url(coord->base_url, &u)) return SBX_ERR_INVALID;

#if defined(_WIN32)
    wchar_t w_host[128], w_method[16], w_path[512];
    char full_path[512];
    snprintf(full_path, sizeof(full_path), "%s%s", u.base_path, path);
    MultiByteToWideChar(CP_UTF8, 0, u.host, -1, w_host, 128);
    MultiByteToWideChar(CP_UTF8, 0, method, -1, w_method, 16);
    MultiByteToWideChar(CP_UTF8, 0, full_path, -1, w_path, 512);

    HINTERNET hSession = WinHttpOpen(L"Syncbox/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                     WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) return SBX_ERR_NET;
    WinHttpSetTimeouts(hSession, 5000, 5000, 10000, 10000);

    HINTERNET hConnect = WinHttpConnect(hSession, w_host, (INTERNET_PORT)u.port, 0);
    if (!hConnect) { WinHttpCloseHandle(hSession); return SBX_ERR_NET; }

    DWORD flags = u.use_tls ? WINHTTP_FLAG_SECURE : 0;
    HINTERNET hReq = WinHttpOpenRequest(hConnect, w_method, w_path, NULL,
                                        WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
    if (!hReq) {
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        return SBX_ERR_NET;
    }

    char hdrs[512];
    snprintf(hdrs, sizeof(hdrs), "%s%s%s%s%s%s",
             content_type ? "Content-Type: " : "", content_type ? content_type : "", content_type ? "\r\n" : "",
             coord->auth_token[0] ? "Authorization: Bearer " : "",
             coord->auth_token[0] ? coord->auth_token : "",
             coord->auth_token[0] ? "\r\n" : "");
    wchar_t w_hdrs[512];
    MultiByteToWideChar(CP_UTF8, 0, hdrs, -1, w_hdrs, 512);

    BOOL ok = WinHttpSendRequest(
        hReq,
        w_hdrs[0] ? w_hdrs : WINHTTP_NO_ADDITIONAL_HEADERS,
        w_hdrs[0] ? (DWORD)-1 : 0,
        (LPVOID)(req_len > 0 ? req_body : NULL),
        (DWORD)req_len,
        (DWORD)req_len,
        0
    );
    if (ok) ok = WinHttpReceiveResponse(hReq, NULL);
    if (!ok) {
        WinHttpCloseHandle(hReq);
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        return SBX_ERR_NET;
    }

    DWORD status = 0, slen = sizeof(status);
    WinHttpQueryHeaders(hReq, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                        WINHTTP_HEADER_NAME_BY_INDEX, &status, &slen, WINHTTP_NO_HEADER_INDEX);
    if (out_status) *out_status = (int)status;

    size_t cap = 4096, total = 0;
    uint8_t *buf = (uint8_t *)malloc(cap);
    if (!buf) {
        WinHttpCloseHandle(hReq);
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        return SBX_ERR_NOMEM;
    }
    DWORD avail = 0;
    while (WinHttpQueryDataAvailable(hReq, &avail) && avail > 0) {
        if (total + avail + 1 > cap) {
            while (total + avail + 1 > cap) cap *= 2;
            uint8_t *n = (uint8_t *)realloc(buf, cap);
            if (!n) { free(buf); buf = NULL; break; }
            buf = n;
        }
        DWORD read_n = 0;
        if (!WinHttpReadData(hReq, buf + total, avail, &read_n) || read_n == 0) break;
        total += read_n;
    }
    WinHttpCloseHandle(hReq);
    WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);

    if (!buf) return SBX_ERR_NOMEM;
    buf[total] = '\0';
    if (out_body && out_len) {
        *out_body = buf;
        *out_len = total;
    } else {
        free(buf);
    }
    return SBX_OK;
#else
    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)u.port);

    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(u.host, port_str, &hints, &res) != 0 || !res) {
        return SBX_ERR_NET;
    }

    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0) {
        freeaddrinfo(res);
        return SBX_ERR_NET;
    }
    struct timeval tv = { 5, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    if (connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
        close(fd);
        freeaddrinfo(res);
        return SBX_ERR_NET;
    }
    freeaddrinfo(res);

#ifdef SBX_HAVE_OPENSSL
    SSL_CTX *ssl_ctx = NULL;
    SSL *ssl = NULL;
    if (u.use_tls) {
        ssl_ctx = SSL_CTX_new(TLS_client_method());
        if (!ssl_ctx) { close(fd); return SBX_ERR_CRYPTO; }
        SSL_CTX_set_default_verify_paths(ssl_ctx);
        ssl = SSL_new(ssl_ctx);
        SSL_set_fd(ssl, fd);
        SSL_set_tlsext_host_name(ssl, u.host);
        if (SSL_connect(ssl) != 1) {
            SSL_free(ssl);
            SSL_CTX_free(ssl_ctx);
            close(fd);
            return SBX_ERR_NET;
        }
    }
#else
    if (u.use_tls) {
        close(fd);
        return SBX_ERR_NET;
    }
#endif

    char hdr[1024];
    int hlen = snprintf(
        hdr, sizeof(hdr),
        "%s %s%s HTTP/1.1\r\n"
        "Host: %s:%u\r\n"
        "Connection: close\r\n"
        "%s%s%s"
        "%s%s%s"
        "Content-Length: %zu\r\n\r\n",
        method, u.base_path, path,
        u.host, (unsigned)u.port,
        content_type ? "Content-Type: " : "", content_type ? content_type : "", content_type ? "\r\n" : "",
        coord->auth_token[0] ? "Authorization: Bearer " : "",
        coord->auth_token[0] ? coord->auth_token : "",
        coord->auth_token[0] ? "\r\n" : "",
        req_len
    );

    bool ok = true;
    size_t sent = 0;
    while (sent < (size_t)hlen) {
#ifdef SBX_HAVE_OPENSSL
        ssize_t w = u.use_tls ? SSL_write(ssl, hdr + sent, (int)((size_t)hlen - sent))
                              : send(fd, hdr + sent, (size_t)hlen - sent, 0);
#else
        ssize_t w = send(fd, hdr + sent, (size_t)hlen - sent, 0);
#endif
        if (w <= 0) { ok = false; break; }
        sent += (size_t)w;
    }
    sent = 0;
    while (ok && sent < req_len) {
#ifdef SBX_HAVE_OPENSSL
        ssize_t w = u.use_tls ? SSL_write(ssl, req_body + sent, (int)(req_len - sent))
                              : send(fd, req_body + sent, req_len - sent, 0);
#else
        ssize_t w = send(fd, req_body + sent, req_len - sent, 0);
#endif
        if (w <= 0) { ok = false; break; }
        sent += (size_t)w;
    }

    size_t cap = 4096, total = 0;
    uint8_t *resp = (uint8_t *)malloc(cap);
    if (!resp) ok = false;

    while (ok) {
        if (total + 2048 > cap) {
            cap *= 2;
            uint8_t *n = (uint8_t *)realloc(resp, cap);
            if (!n) { ok = false; break; }
            resp = n;
        }
#ifdef SBX_HAVE_OPENSSL
        ssize_t r = u.use_tls ? SSL_read(ssl, resp + total, (int)(cap - total - 1))
                              : recv(fd, resp + total, cap - total - 1, 0);
#else
        ssize_t r = recv(fd, resp + total, cap - total - 1, 0);
#endif
        if (r <= 0) break;
        total += (size_t)r;
    }

#ifdef SBX_HAVE_OPENSSL
    if (ssl) SSL_free(ssl);
    if (ssl_ctx) SSL_CTX_free(ssl_ctx);
#endif
    close(fd);

    if (!ok || total < 12) {
        free(resp);
        return SBX_ERR_NET;
    }
    resp[total] = '\0';

    /* Parse status code */
    int status = 0;
    const char *sp = strchr((const char *)resp, ' ');
    if (sp) status = atoi(sp + 1);
    if (out_status) *out_status = status;

    /* Find body after \r\n\r\n */
    const char *sep = strstr((const char *)resp, "\r\n\r\n");
    if (!sep) {
        free(resp);
        return SBX_ERR_NET;
    }
    size_t body_off = (size_t)(sep - (const char *)resp) + 4;
    size_t body_len = total - body_off;

    if (out_body && out_len) {
        uint8_t *b = (uint8_t *)malloc(body_len + 1);
        if (!b) {
            free(resp);
            return SBX_ERR_NOMEM;
        }
        if (body_len > 0) memcpy(b, resp + body_off, body_len);
        b[body_len] = '\0';
        *out_body = b;
        *out_len = body_len;
    }
    free(resp);
    return SBX_OK;
#endif
}

/* Tiny JSON string/number extraction helper for simple coordinator responses */
static bool extract_json_str(const char *obj, const char *key, char *out, size_t cap) {
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(obj, pat);
    if (!p) return false;
    p += strlen(pat);
    while (*p && (*p == ':' || isspace((unsigned char)*p))) p++;
    if (*p != '"') return false;
    p++;
    size_t w = 0;
    while (*p && *p != '"') {
        if (*p == '\\' && p[1]) p++;
        if (w + 1 < cap) out[w++] = *p;
        p++;
    }
    out[w] = '\0';
    return true;
}

static bool extract_json_u64(const char *obj, const char *key, uint64_t *out) {
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(obj, pat);
    if (!p) return false;
    p += strlen(pat);
    while (*p && (*p == ':' || isspace((unsigned char)*p))) p++;
    if (!isdigit((unsigned char)*p)) return false;
    *out = strtoull(p, NULL, 10);
    return true;
}

sbx_err_t sbx_coord_heartbeat(
    const sbx_coord_t *coord,
    const sbx_peer_info_t *self,
    const char *vault_id_hex,
    sbx_peer_info_t *out_peers,
    size_t max_peers,
    size_t *out_peer_count
) {
    if (!coord || !self) return SBX_ERR_INVALID;
    if (out_peer_count) *out_peer_count = 0;

    char body[1024];
    int n = snprintf(
        body, sizeof(body),
        "{\"device_id\":\"%s\",\"name\":\"%s\",\"role\":\"%s\",\"vault_id\":\"%s\","
        "\"lan_ip\":\"%s\",\"lan_port\":%u,\"public_ip\":\"%s\",\"public_port\":%u,"
        "\"quota_bytes\":%llu,\"used_bytes\":%llu}",
        self->device_id,
        self->name[0] ? self->name : self->device_id,
        sbx_role_str(self->role),
        vault_id_hex ? vault_id_hex : "",
        self->lan_ep.ip, (unsigned)self->lan_ep.port,
        self->public_ep.ip, (unsigned)self->public_ep.port,
        (unsigned long long)self->quota_bytes,
        (unsigned long long)self->used_bytes
    );

    int status = 0;
    uint8_t *resp = NULL;
    size_t rlen = 0;
    sbx_err_t err = http_request(coord, "POST", "/api/devices/heartbeat",
                                 "application/json", (const uint8_t *)body, (size_t)n,
                                 &status, &resp, &rlen);
    if (err != SBX_OK) return err;
    if (status < 200 || status >= 300) {
        free(resp);
        return SBX_ERR_NET;
    }

    if (out_peers && max_peers > 0 && out_peer_count && resp) {
        const char *p = strstr((const char *)resp, "\"peers\"");
        if (p) {
            p = strchr(p, '[');
            size_t cnt = 0;
            while (p && cnt < max_peers) {
                const char *obj = strchr(p, '{');
                if (!obj) break;
                const char *end = strchr(obj, '}');
                if (!end) break;
                size_t olen = (size_t)(end - obj + 1);
                char tmp[1024];
                if (olen >= sizeof(tmp)) olen = sizeof(tmp) - 1;
                memcpy(tmp, obj, olen);
                tmp[olen] = '\0';

                sbx_peer_info_t pi;
                memset(&pi, 0, sizeof(pi));
                char role_s[32] = {0};
                uint64_t lport = 0, pport = 0;
                if (extract_json_str(tmp, "device_id", pi.device_id, sizeof(pi.device_id))) {
                    extract_json_str(tmp, "name", pi.name, sizeof(pi.name));
                    extract_json_str(tmp, "role", role_s, sizeof(role_s));
                    pi.role = sbx_role_parse(role_s);
                    extract_json_str(tmp, "lan_ip", pi.lan_ep.ip, sizeof(pi.lan_ep.ip));
                    if (extract_json_u64(tmp, "lan_port", &lport)) pi.lan_ep.port = (uint16_t)lport;
                    extract_json_str(tmp, "public_ip", pi.public_ep.ip, sizeof(pi.public_ep.ip));
                    if (extract_json_u64(tmp, "public_port", &pport)) pi.public_ep.port = (uint16_t)pport;
                    extract_json_u64(tmp, "quota_bytes", &pi.quota_bytes);
                    extract_json_u64(tmp, "used_bytes", &pi.used_bytes);
                    if (strcmp(pi.device_id, self->device_id) != 0) {
                        out_peers[cnt++] = pi;
                    }
                }
                p = end + 1;
            }
            *out_peer_count = cnt;
        }
    }

    free(resp);
    return SBX_OK;
}

sbx_err_t sbx_coord_set_head(
    const sbx_coord_t *coord,
    const char *vault_id_hex,
    const sbx_folder_head_t *head
) {
    if (!coord || !head) return SBX_ERR_INVALID;
    char path[256];
    snprintf(path, sizeof(path), "/api/folders/%s/head", head->folder_id);
    char body[512];
    int n = snprintf(
        body, sizeof(body),
        "{\"vault_id\":\"%s\",\"manifest_hash\":\"%s\",\"revision\":%llu,\"updated_at\":%llu,\"updated_by\":\"%s\"}",
        vault_id_hex ? vault_id_hex : "",
        head->manifest_hash,
        (unsigned long long)head->revision,
        (unsigned long long)head->updated_at,
        head->updated_by
    );
    int status = 0;
    uint8_t *resp = NULL;
    size_t rlen = 0;
    sbx_err_t err = http_request(coord, "PUT", path, "application/json",
                                 (const uint8_t *)body, (size_t)n, &status, &resp, &rlen);
    free(resp);
    if (err != SBX_OK) return err;
    return (status >= 200 && status < 300) ? SBX_OK : SBX_ERR_NET;
}

sbx_err_t sbx_coord_get_head(
    const sbx_coord_t *coord,
    const char *vault_id_hex,
    const char *folder_id,
    sbx_folder_head_t *out_head
) {
    if (!coord || !folder_id || !out_head) return SBX_ERR_INVALID;
    char path[384];
    snprintf(path, sizeof(path), "/api/folders/%s/head?vault_id=%s",
             folder_id, vault_id_hex ? vault_id_hex : "");
    int status = 0;
    uint8_t *resp = NULL;
    size_t rlen = 0;
    sbx_err_t err = http_request(coord, "GET", path, NULL, NULL, 0, &status, &resp, &rlen);
    if (err != SBX_OK) return err;
    if (status == 404) {
        free(resp);
        return SBX_ERR_NOT_FOUND;
    }
    if (status < 200 || status >= 300 || !resp) {
        free(resp);
        return SBX_ERR_NET;
    }

    memset(out_head, 0, sizeof(*out_head));
    snprintf(out_head->folder_id, sizeof(out_head->folder_id), "%s", folder_id);
    bool ok = extract_json_str((const char *)resp, "manifest_hash", out_head->manifest_hash, sizeof(out_head->manifest_hash));
    extract_json_u64((const char *)resp, "revision", &out_head->revision);
    extract_json_u64((const char *)resp, "updated_at", &out_head->updated_at);
    extract_json_str((const char *)resp, "updated_by", out_head->updated_by, sizeof(out_head->updated_by));
    free(resp);
    return ok ? SBX_OK : SBX_ERR_NOT_FOUND;
}

sbx_err_t sbx_coord_relay_put_chunk(
    const sbx_coord_t *coord,
    const char *vault_id_hex,
    const char ct_hash[SBX_HEX_HASH_LEN + 1],
    const uint8_t *blob,
    size_t blob_len
) {
    if (!coord || !ct_hash) return SBX_ERR_INVALID;
    char path[320];
    snprintf(path, sizeof(path), "/api/relay/chunks/%s?vault_id=%s",
             ct_hash, vault_id_hex ? vault_id_hex : "");
    int status = 0;
    uint8_t *resp = NULL;
    size_t rlen = 0;
    sbx_err_t err = http_request(coord, "PUT", path, "application/octet-stream",
                                 blob, blob_len, &status, &resp, &rlen);
    free(resp);
    if (err != SBX_OK) return err;
    return (status >= 200 && status < 300) ? SBX_OK : SBX_ERR_NET;
}

sbx_err_t sbx_coord_relay_get_chunk(
    const sbx_coord_t *coord,
    const char *vault_id_hex,
    const char ct_hash[SBX_HEX_HASH_LEN + 1],
    uint8_t **out_blob,
    size_t *out_len
) {
    if (!coord || !ct_hash || !out_blob || !out_len) return SBX_ERR_INVALID;
    char path[320];
    snprintf(path, sizeof(path), "/api/relay/chunks/%s?vault_id=%s",
             ct_hash, vault_id_hex ? vault_id_hex : "");
    int status = 0;
    uint8_t *resp = NULL;
    size_t rlen = 0;
    sbx_err_t err = http_request(coord, "GET", path, NULL, NULL, 0, &status, &resp, &rlen);
    if (err != SBX_OK) return err;
    if (status == 404) {
        free(resp);
        return SBX_ERR_NOT_FOUND;
    }
    if (status < 200 || status >= 300) {
        free(resp);
        return SBX_ERR_NET;
    }

    /* Verify ciphertext hash even from coordinator relay (zero trust!) */
    uint8_t actual[SBX_HASH_LEN];
    char actual_hex[SBX_HEX_HASH_LEN + 1];
    sbx_blake3(resp, rlen, actual);
    sbx_bytes_to_hex(actual, SBX_HASH_LEN, actual_hex);
    if (strcmp(actual_hex, ct_hash) != 0) {
        free(resp);
        return SBX_ERR_CORRUPT;
    }

    *out_blob = resp;
    *out_len = rlen;
    return SBX_OK;
}
