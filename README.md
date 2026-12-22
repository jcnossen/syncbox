# Syncbox

**Zero-knowledge, peer-to-peer Dropbox alternative across your own devices.**

Syncbox lets you synchronize folders across your laptop, Orange Pi / Raspberry Pi, desktop, and (optionally) cloud storage — without trusting any storage node or coordination server with your plaintext data.

## Core Design Principles

1. **Separation of Storage and Access (Zero-Knowledge):**
   - **Sync Clients** chunk and encrypt files locally before anything leaves the device (`FastCDC` + `BLAKE3` + `XChaCha20-Poly1305`).
   - **Storage Nodes** (e.g., an Orange Pi with an SSD) allocate a configurable storage quota and only store opaque, content-addressed encrypted blobs (`ciphertext_hash -> ciphertext`). They never hold vault decryption keys and cannot read filenames, contents, or forge valid data.
   - **Combined Nodes** can run both roles simultaneously.
2. **Direct Peer-to-Peer First, Cloud Relay Fallback:**
   - **Tier 1 (LAN):** Automatic UDP multicast peer discovery & direct LAN transfers.
   - **Tier 2 (WAN Direct):** RFC 5389 STUN + coordinated **UDP hole punching** across NAT firewalls.
   - **Tier 3 (Relay Fallback):** End-to-end encrypted WebSocket relay via Cloudflare Durable Objects when symmetric NATs or browser clients cannot open direct UDP paths.
3. **Centralized Coordination on Cloudflare + GitHub Auth:**
   - Cloudflare Workers + Durable Objects + D1 coordinate device presence, UDP hole-punch signaling, GitHub OAuth sign-in, and encrypted relay fallback.
   - Vault encryption keys are **generated on-device** and shared via a pairing phrase / QR code — never sent to Cloudflare.
4. **Zero-Knowledge Folder Sharing (`#k=...` URL Fragment):**
   - Each folder has an isolated per-folder key (`FK`) derived from your Vault Master Key.
   - Share links embed `FK` in the URL fragment (`/#share=<id>&k=<base64url(FK)>`), which browsers **never send** to the server or edge logs.
   - Supports **View Only**, **Blind File Drop-Box** (existing files stay hidden), and **Can Edit** modes — restricted to anyone with the link, a specific **GitHub username**, or a specific **email address**, with instant revocation.
5. **Fast-Compiling C11 Core:**
   - Core engine (`libsyncbox` + `syncbox`) written in portable C11 with vendored `Monocypher` and `BLAKE3` for sub-second incremental rebuilds on x86_64, ARM (Orange Pi / Raspberry Pi), and Windows.

## Repository Layout

```text
syncbox/
├── docs/
│   └── ARCHITECTURE.md   # Full protocol, crypto, NAT traversal & platform spec
├── core/                 # C11 core library, sync daemon, storage node & CLI
│   ├── include/          # Public C headers
│   ├── src/              # Crypto, FastCDC chunker, quota store, manifest, P2P net, daemon
│   ├── vendor/           # Vendored Monocypher + BLAKE3 portable C sources
│   └── tests/            # Unit & multi-node P2P integration tests
└── cloud/                # Cloudflare Workers coordinator + Zero-Knowledge Web Viewer
    ├── migrations/       # D1 SQLite schema
    ├── src/              # Worker API (GitHub OAuth, devices, folders) & SyncHub Durable Object
    └── public/           # Browser SPA with client-side XChaCha20-Poly1305 + BLAKE3 decryption
```

## Quick Start

### 1. Build the C11 Core & Run Tests

```bash
cmake -S core -B build
cmake --build build -j
ctest --test-dir build --output-on-failure
```

### 2. Generate a Vault Master Key

```bash
./build/syncbox keygen
```

Save the generated pairing phrase — you will enter it on your trusted Sync Clients and in the Web Viewer. **Never put this key on pure Storage Nodes.**

### 3. Run a Zero-Knowledge Storage Node (e.g., Orange Pi)

Notice that no `--vault-key` is passed! This node cannot decrypt anything it stores:

```bash
./build/syncbox storage-node \
  --data-dir /mnt/ssd/syncbox-storage \
  --quota 500G \
  --port 47778 \
  --coordinator http://127.0.0.1:8787
```

### 4. Initialize & Sync Folders on a Trusted Device

```bash
./build/syncbox init \
  --data-dir ~/.syncbox \
  --vault-key "<your-pairing-phrase>" \
  --role client \
  --name "laptop"

./build/syncbox folder add --data-dir ~/.syncbox --name "Documents" --path ~/Documents
./build/syncbox daemon --data-dir ~/.syncbox --port 47779 --coordinator http://127.0.0.1:8787
```

### 5. Run the Cloudflare Coordinator & Zero-Knowledge Web Viewer

```bash
cd cloud
npm install
npm run dev
```

Open `http://127.0.0.1:8787` in your browser, sign in (GitHub OAuth in production or local dev sign-in), enter your pairing phrase locally in the browser, and browse/download/upload decrypted files.

## Roadmap

- **Phase 1 (Implemented):** Architecture spec, C11 core (`libsyncbox`), Linux daemon & CLI (storage node + sync client), FastCDC + XChaCha20-Poly1305 + BLAKE3 zero-knowledge engine, LAN discovery + STUN + UDP hole punching + reliable UDP chunk transport, Cloudflare Workers + Durable Objects + D1 coordinator, and Zero-Knowledge Web Viewer.
- **Phase 2 (Next):** Windows native tray application (`Win32`) + Explorer folder sync badge (`desktop.ini` / Shell Icon Overlay COM extension) + Orange Pi `systemd` deployment packaging.
- **Phase 3 (Planned):** Android client (Kotlin + JNI bindings to `libsyncbox`).
