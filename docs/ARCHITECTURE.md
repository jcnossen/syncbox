# Syncbox Architecture & Protocol Specification

This document specifies the cryptographic model, storage format, peer-to-peer NAT traversal protocol, Cloudflare coordination layer, and multi-platform client architecture for **Syncbox**.

---

## 1. System Topology

Syncbox separates **control/signaling**, **untrusted encrypted storage**, and **trusted file access**:

```text
                       ┌──────────────────────────────────────────┐
                       │    Cloudflare Coordinator & Web Viewer   │
                       │  • Workers API (GitHub OAuth + D1 DB)    │
                       │  • Durable Object SyncHub (WS Presence,  │
                       │    UDP Hole-Punch Signaling, E2E Relay)  │
                       │  • Static Zero-Knowledge Web Viewer SPA  │
                       └───────────┬──────────────────┬───────────┘
                        WS / HTTPS │ (metadata only,  │ WS / HTTPS
                        + E2E Relay│  no vault keys)  │ + E2E Relay
                                   │                  │
         ┌─────────────────────────▼─┐              ┌─▼──────────────────────────┐
         │   Trusted Sync Client     │◄── LAN / ───►│   Untrusted Storage Node   │
         │   (Laptop / Windows /     │   UDP Hole   │   (Orange Pi / RPi SSD)    │
         │    Linux / Android)       │   Punching   │                            │
         │  • Holds Vault Master Key │              │  • NO Vault Master Key     │
         │  • Watches local folders  │              │  • Enforces disk quota     │
         │  • Chunks & AEAD encrypts │              │  • Stores ciphertext_hash  │
         │  • Reconstructs plaintext │              │    -> opaque encrypted blob│
         └───────────────────────────┘              └────────────────────────────┘
```

### Node Roles

Every `syncbox` daemon runs in one of three roles:
- **`client` (Sync Client):** Holds the Vault Master Key (`VMK`). Watches user-selected folders, chunks & encrypts files, pushes chunks to storage nodes/peers, and pulls & reconstructs updates from peers.
- **`storage` (Storage Vault):** Holds **no `VMK`**. Enforces a configurable disk quota (e.g., `500G`), validates `BLAKE3(blob) == ciphertext_hash`, stores encrypted chunks, and serves chunks by hash to authenticated peers of the same user/vault.
- **`both` (Combined):** Runs both folder sync and encrypted chunk storage (useful on a desktop or NAS that also keeps plaintext synced folders).

---

## 2. Cryptographic & Zero-Knowledge Model

All cryptography in the C core uses **Monocypher** (`XChaCha20-Poly1305`, `X25519`, `Ed25519`) and **BLAKE3**. The Web Viewer implements the exact same byte-level primitives in JavaScript so browsers decrypt data directly without sending keys to Cloudflare.

### 2.1 Keys & Derivation

1. **Vault Master Key (`VMK`, 32 bytes):**
   - Generated locally via OS CSPRNG (`/dev/urandom` on Linux, `BCryptGenRandom` on Windows).
   - Encoded as a 24-group Base32 pairing phrase (with checksum) or QR code for transferring between trusted devices.
   - **Never transmitted** to Cloudflare Workers, D1, Durable Objects, or pure Storage Nodes.

2. **Subkeys (derived via `BLAKE3_derive_key`):**
   - `K_vault_id  = BLAKE3_KDF("syncbox v1 vault-id", VMK)` — 32-byte public vault identifier (safe to share with coordinator and storage nodes to namespace a vault).
   - **Per-Folder Key (`FK`, 32 bytes):** Every folder gets its own independent 32-byte key:
     - Default derivation: `FK = BLAKE3_KDF("syncbox v1 folder-key:" || folder_id, VMK)` (or a randomly generated 32-byte key stored encrypted under `VMK` when rotated).
     - From `FK`, derive all keys for that folder:
       - `K_chunk_mac = BLAKE3_KDF("syncbox v1 folder-chunk-key", FK)`
       - `K_chunk_iv  = BLAKE3_KDF("syncbox v1 folder-chunk-nonce", FK)`
       - `K_manifest  = BLAKE3_KDF("syncbox v1 folder-manifest-key", FK)`
       - `K_folder_id = BLAKE3_KDF("syncbox v1 folder-key-id", FK)`
   - **Why per-folder keys?** Sharing a single folder with another person only reveals that folder's `FK` — never `VMK` and never any other folder in the vault.

3. **Device Identity Keys (per device):**
   - Each device generates a persistent Ed25519 signing keypair and X25519 key-exchange keypair (`device_id = hex(BLAKE3(ed25519_pk)[0..16])`).

### 2.2 Content-Defined Chunking & Convergent Per-Folder Encryption

Files are split using **FastCDC** (gear-hash content-defined chunking):
- Min chunk size: **16 KiB**
- Average chunk size: **64 KiB**
- Max chunk size: **256 KiB**

For each plaintext chunk `P` inside folder `F` (with Folder Key `FK` and derived `K_folder_id`):
1. `plaintext_hash = BLAKE3(P)` (32 bytes)
2. `chunk_key      = BLAKE3_keyed(K_chunk_mac, plaintext_hash)` (32 bytes)
3. `chunk_nonce    = BLAKE3_keyed(K_chunk_iv, plaintext_hash)[0..24]` (24 bytes)
4. `(ciphertext, mac) = XChaCha20_Poly1305_encrypt(key=chunk_key, nonce=chunk_nonce, ad=K_folder_id, plaintext=P)`
5. `blob = chunk_nonce (24 B) || mac (16 B) || ciphertext (len(P) B)`
6. `ciphertext_hash = BLAKE3(blob)` (32 bytes)

**Security properties:**
- **Within a folder:** Identical file blocks produce identical `blob` and `ciphertext_hash`, enabling zero-knowledge deduplication across devices and revisions.
- **Across folders / vaults / attackers:** Without `FK`, an attacker cannot guess whether a known plaintext exists on a storage node (eliminating classic convergent-encryption confirmation attacks).
- **Tamper resistance:** Any bit flip on a compromised storage node breaks both `BLAKE3(blob) == ciphertext_hash` and the Poly1305 MAC check.
- **Zero-knowledge storage nodes:** Storage nodes only ever see `(ciphertext_hash, blob)` and verify `BLAKE3(blob) == ciphertext_hash` on ingest.

### 2.3 Encrypted Folder Manifests

Each synced folder produces a manifest describing all tracked files:
- Folder name, folder ID, logical clock (`revision`), writer `device_id`, timestamp.
- File entries: `relative_path`, `size`, `mtime_ns`, `mode`, `deleted` flag, `file_hash`, and ordered list of chunks `[{ciphertext_hash, plaintext_hash, size}]`.

The manifest payload is serialized as compact UTF-8 JSON and encrypted with `K_manifest` using a **fresh random 24-byte nonce** and `XChaCha20-Poly1305` (associated data = `K_folder_id || folder_id`):
```text
manifest_blob = nonce (24 B) || mac (16 B) || ciphertext
manifest_hash = BLAKE3(manifest_blob)
```

The encrypted `manifest_blob` is stored as a normal chunk in storage nodes and synced across peers. The coordinator only stores the folder's latest `manifest_hash` head pointer — **never plaintext filenames or folder paths**.

### 2.4 Zero-Knowledge Folder Sharing (URL `#fragment` Keys)

Folders can be shared **without ever giving Cloudflare the decryption key** using the **URL fragment (`#k=...`)** mechanism defined by RFC 3986:

```text
https://<host>/#share=<share_id>&k=<base64url(FK)>
```
(or `https://<host>/s/<share_id>#k=<base64url(FK)>`)

- **Why the server never sees the key:** Per HTTP / browser specifications, the fragment portion after `#` is **never sent** to the server in HTTP requests, never appears in Cloudflare edge logs, and is only accessible to client-side JavaScript (`window.location.hash`).
- **Server-enforced access control (zero-knowledge):** The Cloudflare Worker & D1 database store only the `share_id`, target `folder_id`, permission mode, optional audience restriction, and expiration/revocation state:
  - **`view` (Read-Only):** Server allows fetching the encrypted manifest and encrypted chunks; rejects uploads and manifest updates.
  - **`drop` (File Drop-Box):** Server withholds the folder's existing manifest (so droppers cannot see other files) and only accepts encrypted chunk uploads + encrypted drop submissions, which the folder owner decrypts and merges.
  - **`edit` (Read / Write / Modify):** Server allows reading the encrypted manifest/chunks AND uploading new encrypted chunks and updating the folder's encrypted manifest head.
- **Audience targeting:**
  - **Anyone with link (`link`):** Anyone holding the URL + `#k=...` fragment can access according to the permission mode.
  - **Specific GitHub user (`github`):** Server requires the visitor to sign in via GitHub OAuth matching the allowed GitHub username before serving ciphertext or accepting uploads.
  - **Specific email (`email`):** Server requires an authenticated user whose verified email matches the invited email address (with the same client-side `#k=...` key).
- **Revocation:** Deleting/revoking a share immediately blocks the server from serving or accepting ciphertext for `share_id`. Because each folder has an isolated `FK`, no other folders or the owner's `VMK` are ever exposed.

---

## 3. Networking & 3-Tier NAT Traversal

### 3.1 Connectivity Tiers

| Tier | Path | When Used | Latency / Throughput |
|---|---|---|---|
| **1. LAN Direct** | UDP over local subnet | Peers on same Wi-Fi / LAN | Full LAN speed, zero cloud dependency |
| **2. WAN Direct (UDP Hole Punch)** | Direct UDP between public NAT endpoints | Peers behind standard cone/endpoint-independent NATs | Direct peer-to-peer speed |
| **3. Encrypted Relay** | WebSocket binary frames via Cloudflare Durable Object | Symmetric/corporate NATs or Web Viewer browser clients | Relayed, 100% end-to-end encrypted |

### 3.2 LAN Discovery (Tier 1)

Every daemon listens on a UDP socket (default port `47778` or user-configured) and optionally sends periodic UDP multicast/broadcast beacons (`239.255.77.77:47777`) containing:
- Protocol magic (`SBX1`), `vault_id_prefix` (or storage capability tag), `device_id`, listening UDP port, and role.
- When two devices on the same LAN receive each other's beacons (or see matching LAN IPs via the coordinator), they immediately connect directly over LAN UDP.

### 3.3 STUN & UDP Hole Punching (Tier 2)

1. **Public Endpoint Discovery:** Using the **same UDP socket** bound for peer traffic, each daemon sends an RFC 5389 STUN Binding Request to a STUN server (e.g., `stun.cloudflare.com:3478` or `stun.l.google.com:19302`) and parses the `XOR-MAPPED-ADDRESS` attribute to learn its external `public_ip:public_port`.
2. **Registration:** Each daemon reports its `lan_endpoints` and `public_endpoint` to the Cloudflare Coordinator over HTTPS/WebSocket.
3. **Coordinated Punch:**
   - Peer A wants to reach Peer B directly and sends `{type: "punch_request", target_device_id: B}` to the Coordinator Durable Object (`SyncHub`).
   - `SyncHub` immediately dispatches `{type: "punch_start", peer_id, endpoints: [public, lan...]}` simultaneously to **both A and B**.
   - Both A and B send a burst of `SBX_PKT_PUNCH` UDP datagrams (every 100 ms for 2 seconds) to each other's endpoints, opening outbound NAT state on both routers.
   - Upon receiving a `PUNCH`, each side replies with `PUNCH_ACK`. Once acknowledged, the direct UDP path is promoted to active and kept alive with lightweight `PING`/`PONG` packets every 20 seconds.

### 3.4 Reliable UDP Chunk Transfer Protocol (`SBX1`)

Because chunks are up to 256 KiB and UDP datagrams should stay under MTU (~1200 B payload), `libsyncbox` implements a compact framing layer on top of UDP:

```text
Header (24 bytes, big-endian):
  [0..3]   magic       = "SBX1"
  [4]      pkt_type    (PING, PONG, PUNCH, PUNCH_ACK, HAS_CHUNK, HAS_ACK,
                        GET_CHUNK, PUT_CHUNK, CHUNK_FRAG, FRAG_ACK,
                        GET_HEAD, HEAD_RESP, ERR)
  [5]      flags
  [6..7]   payload_len (uint16)
  [8..11]  transfer_id (uint32)
  [12..15] seq_no      (uint32, fragment index)
  [16..19] total_frags (uint32, total fragments or total bytes in control pkt)
  [20..23] reserved / checksum
```

- Every chunk transfer splits the encrypted blob into 1152-byte fragments (`CHUNK_FRAG`) with selective ACK/retransmission (`FRAG_ACK`), verifying `BLAKE3(reassembled_blob) == expected_ciphertext_hash` upon completion.
- All chunk payloads are already AEAD-encrypted; transport-level control messages authenticate peer membership via `vault_id` / device tokens.

### 3.5 Encrypted Relay Fallback (Tier 3)

If UDP hole punching times out (or the client is the Web Viewer in a browser), peers use the Coordinator's `SyncHub` Durable Object WebSocket (`/ws`):
- `chunk_get` / `chunk_put` / `chunk_data` / `head_get` / `head_update` messages are routed between the requester and an online Storage Node or Sync Client.
- Only ciphertext blobs and encrypted manifests traverse the relay.

---

## 4. Authentication & Device Enrollment

1. **User Identity (GitHub OAuth):**
   - Web users authenticate via GitHub OAuth (`/auth/github` -> `/auth/github/callback`). GitHub's own 2FA secures the account.
   - Headless/CLI devices (Orange Pi, desktop) authenticate via an enrollment token issued in the Web UI (or GitHub Device Flow) and receive a scoped device bearer token stored locally.
   - Local development supports a `DEV_AUTH=true` mode for offline/local testing without configuring GitHub OAuth credentials.

2. **Vault Key Pairing:**
   - The first trusted device generates `VMK` locally via `syncbox keygen`.
   - Additional trusted devices (and the Web Viewer) import the pairing phrase locally.
   - Storage-only nodes (Orange Pi) only need the device auth token + `vault_id` (derived non-reversibly from `VMK`) — **never `VMK` itself**.

---

## 5. Multi-Platform Architecture

### Phase 1: C11 Core + Linux Daemon + Cloudflare Coordinator + Web Viewer
- **`core/` (`libsyncbox` + `syncbox`):** C11 + CMake, vendored `Monocypher` & `BLAKE3`, `SQLite3`. Compiles in ~1–2 seconds on Linux x86_64 and ARM64 (Orange Pi / Raspberry Pi).
- **`cloud/` (Cloudflare Workers + Durable Objects + D1 + SPA):** TypeScript Worker, Durable Object `SyncHub`, D1 schema, and zero-knowledge browser viewer with matching pure-JS `BLAKE3` + `XChaCha20-Poly1305` decryption.

### Phase 2: Windows Desktop Tray App & Explorer Integration
- Reuses `libsyncbox` directly (compiled with MinGW-w64 or MSVC via CMake).
- Native Win32 system tray app (`Shell_NotifyIcon`) allowing users to add/toggle any local folder, inspect peer/storage health, and pause/resume sync.
- **Folder Badge Icon in Windows Explorer:**
  - Immediate lightweight mechanism: custom folder icon via `desktop.ini` + `SHChangeNotify` (`IconResource`) when a folder is enabled in Syncbox.
  - Optional Shell Icon Overlay Handler COM DLL (`IShellIconOverlayIdentifier`) for live synced/syncing/conflict overlay badges.

### Phase 3: Android App (Last Priority)
- Kotlin UI + Android foreground sync service + JNI wrapper around `libsyncbox`.
- QR code scanner to import the Vault Master Key pairing phrase from desktop/CLI.
