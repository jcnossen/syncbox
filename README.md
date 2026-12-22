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
├── CMakeLists.txt        # Root CMake (builds core/ everywhere + win/ on Windows)
├── cmake/                # MinGW-w64 cross-compile toolchain
├── docs/
│   └── ARCHITECTURE.md   # Full protocol, crypto, NAT traversal & platform spec
├── core/                 # C11 core library, sync daemon, storage node & CLI
│   ├── include/          # Public C headers
│   ├── src/              # Crypto, FastCDC chunker, quota store, manifest, P2P net, daemon
│   ├── vendor/           # Vendored Monocypher + BLAKE3 + SQLite3 (zero external deps!)
│   └── tests/            # Unit & multi-node P2P integration tests
├── win/                  # Native Win32 Desktop Tray App & Explorer folder icon badges
│   ├── res/              # Multi-resolution syncbox.ico, syncbox_folder.ico & manifest
│   └── src/              # System tray UI, folder manager, setup dialog, desktop.ini badges
└── cloud/                # Cloudflare Workers coordinator (syncbox.jcnossen.nl) + Web Viewer
    ├── migrations/       # D1 SQLite schema
    ├── src/              # Worker API (GitHub OAuth, devices, folders, #k= shares) & SyncHub DO
    └── public/           # Browser SPA with client-side XChaCha20-Poly1305 + BLAKE3 decryption
```

## Quick Start

### 1. Build on Linux / Orange Pi (Zero External Dependencies Required)

```bash
cmake -S . -B build
cmake --build build -j
ctest --test-dir build --output-on-failure
```

### 2. Build the Windows Desktop Tray App (`syncbox-tray.exe` + `syncbox.exe`)

**Native on Windows (MSVC or MinGW-w64 + CMake):**
```powershell
cmake -S . -B build-win
cmake --build build-win --config Release -j
# Run: build-win\win\syncbox-tray.exe (or build-win\win\Release\syncbox-tray.exe)
```

**Cross-compile Windows x64 binaries from Linux:**
```bash
cmake -DCMAKE_TOOLCHAIN_FILE=cmake/toolchain-mingw64.cmake -S . -B build-win
cmake --build build-win -j
# Outputs standalone build-win/win/syncbox-tray.exe & build-win/core/syncbox.exe
```

Features of `syncbox-tray.exe`:
- Lives in the Windows system tray (closing the window keeps background sync running).
- Enable/disable **any local folder** via native Windows folder picker.
- Automatically applies a **Syncbox folder icon badge** in Windows Explorer (`desktop.ini` + `SHChangeNotify`) when a folder is enabled, and cleanly removes it when disabled.
- Live list of connected devices & zero-knowledge storage nodes (LAN Direct / UDP Punched / Cloudflare Relay).
- One-click **Generate Vault Key**, **Copy `#k=` Share Key**, **Start with Windows**, and **Open Web Viewer (`https://syncbox.jcnossen.nl`)**.

### 3. Run a Zero-Knowledge Storage Node (Orange Pi / Raspberry Pi)

Notice that no `--vault-key` is passed — this node cannot decrypt anything it stores:

```bash
./build/core/syncbox storage-node \
  --data-dir /mnt/ssd/syncbox-storage \
  --quota 500G \
  --port 47778 \
  --vault-id "<your-public-vault-id>" \
  --coordinator https://syncbox.jcnossen.nl \
  --token "<device-token-from-web-ui>"
```

### 4. Deploy Coordinator & Web Viewer to Cloudflare (`syncbox.jcnossen.nl`)

Run from a machine logged into Cloudflare (`npx wrangler login`):

```bash
cd cloud
npm install
npx wrangler d1 create syncbox-db
# Paste the returned database_id into cloud/wrangler.toml
npx wrangler d1 migrations apply syncbox-db --remote
# Configure GitHub OAuth app (callback: https://syncbox.jcnossen.nl/auth/github/callback):
npx wrangler secret put GITHUB_CLIENT_ID
npx wrangler secret put GITHUB_CLIENT_SECRET
# Set DEV_AUTH = "false" in cloud/wrangler.toml for production, then deploy:
npm run deploy
```

## Roadmap

- **Phase 1 (Implemented):** Architecture spec, portable C11 core (`libsyncbox`, vendored Monocypher + BLAKE3 + SQLite3), Linux/Orange Pi CLI & daemon, FastCDC + XChaCha20-Poly1305 + BLAKE3 zero-knowledge engine, LAN discovery + STUN + UDP hole punching + reliable UDP chunk transport, Cloudflare Workers + Durable Objects + D1 coordinator (`syncbox.jcnossen.nl`), Zero-Knowledge Web Viewer, and `#k=` URL-fragment folder sharing (`view` / `drop` / `edit` × link / GitHub user / email).
- **Phase 2 (Implemented):** Native Win32 Desktop Tray App (`syncbox-tray.exe`) with folder picker, automatic Windows Explorer folder icon badges, live peer/storage dashboard, setup wizard, and WinHTTP HTTPS support.
- **Phase 3 (Planned):** Android client (Kotlin + JNI bindings to `libsyncbox`) and optional Windows Explorer Shell Icon Overlay COM DLL.
