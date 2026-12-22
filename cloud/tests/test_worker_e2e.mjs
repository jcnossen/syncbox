import assert from "node:assert/strict";
import { execFile, execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);

import {
  base64urlDecode,
  chunkBytes,
  computeFileHash,
  decryptChunk,
  decryptManifest,
  deriveFolderKeysFromKey,
  deriveFolderKeysFromVault,
  deriveVaultKeys,
  encodePairingPhrase,
  encryptChunk,
  encryptManifest,
} from "../public/crypto.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const cloudDir = path.resolve(__dirname, "..");
const syncboxBin = path.resolve(cloudDir, "../build/core/syncbox");
const PORT = 18788;
const BASE = `http://127.0.0.1:${PORT}`;

async function waitForServer(timeoutMs = 20000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const r = await fetch(`${BASE}/auth/me`);
      if (r.ok) return;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 300));
  }
  throw new Error("Wrangler local server did not start in time");
}

async function login(loginName, email) {
  const r = await fetch(`${BASE}/auth/dev-login`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ login: loginName, email }),
  });
  assert.equal(r.status, 200);
  const data = await r.json();
  return data.session_token;
}

async function run() {
  // Apply D1 migrations locally
  execFileSync("npx", ["wrangler", "d1", "migrations", "apply", "syncbox-db", "--local"], {
    cwd: cloudDir,
    stdio: "inherit",
  });

  // Start local wrangler dev server in its own process group
  const wranglerBin = path.join(cloudDir, "node_modules/.bin/wrangler");
  const proc = spawn(wranglerBin, ["dev", "--local", "--port", String(PORT)], {
    cwd: cloudDir,
    detached: true,
    stdio: ["ignore", "pipe", "pipe"],
  });
  let wranglerLogs = "";
  proc.stdout.on("data", (d) => { wranglerLogs += d.toString(); });
  proc.stderr.on("data", (d) => { wranglerLogs += d.toString(); });

  try {
    await waitForServer();
    console.log("[PASS] Cloudflare Worker local dev server online");

    // 1. Alice signs in & generates a device token for her C11 laptop daemon
    const aliceSess = await login("alice", "alice@example.com");
    const tokRes = await fetch(`${BASE}/api/tokens`, {
      method: "POST",
      headers: { Authorization: `Bearer ${aliceSess}`, "content-type": "application/json" },
      body: JSON.stringify({ label: "alice-laptop" }),
    });
    assert.equal(tokRes.status, 201);
    const { token: deviceToken } = await tokRes.json();

    // 2. Generate Vault Master Key & initialize Alice's C11 Syncbox client
    const mk = new Uint8Array(32);
    crypto.getRandomValues(mk);
    const phrase = encodePairingPhrase(mk);
    const vk = deriveVaultKeys(mk);

    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "sbx-cloud-e2e-"));
    const aliceData = path.join(tmpRoot, "alice-data");
    const aliceFolder = path.join(tmpRoot, "alice-docs");
    fs.mkdirSync(aliceFolder, { recursive: true });
    fs.writeFileSync(path.join(aliceFolder, "plan.txt"), "Alice secret project plan v1");

    await execFileAsync(syncboxBin, [
      "init",
      "--data-dir", aliceData,
      "--role", "client",
      "--name", "alice-laptop",
      "--vault-key", phrase,
      "--coordinator", BASE,
      "--token", deviceToken,
    ]);
    await execFileAsync(syncboxBin, [
      "folder", "add",
      "--data-dir", aliceData,
      "--id", "project-x",
      "--name", "Project X",
      "--path", aliceFolder,
    ]);
    await execFileAsync(syncboxBin, ["sync", "--data-dir", aliceData]);
    console.log("[PASS] C11 syncbox synced encrypted folder to Cloudflare Coordinator");

    // 3. Verify Web Viewer JS decrypts Alice's folder uploaded by the C11 binary
    const headRes = await fetch(`${BASE}/api/folders/project-x/head?vault_id=${vk.vaultIdHex}`, {
      headers: { Authorization: `Bearer ${aliceSess}` },
    });
    assert.equal(headRes.status, 200);
    const head = await headRes.json();

    const mBlob = new Uint8Array(
      await (
        await fetch(`${BASE}/api/relay/chunks/${head.manifest_hash}?vault_id=${vk.vaultIdHex}`, {
          headers: { Authorization: `Bearer ${aliceSess}` },
        })
      ).arrayBuffer()
    );
    const fk = deriveFolderKeysFromVault(vk, "project-x");
    const manifest = decryptManifest(fk, "project-x", mBlob);
    assert.equal(manifest.files.length, 1);
    assert.equal(manifest.files[0].path, "plan.txt");

    const cBlob = new Uint8Array(
      await (
        await fetch(`${BASE}/api/relay/chunks/${manifest.files[0].chunks[0].ct}?vault_id=${vk.vaultIdHex}`, {
          headers: { Authorization: `Bearer ${aliceSess}` },
        })
      ).arrayBuffer()
    );
    const plain = new TextDecoder().decode(decryptChunk(fk, cBlob, manifest.files[0].chunks[0].pt));
    assert.equal(plain, "Alice secret project plan v1");
    console.log("[PASS] Browser JS decrypted C11-uploaded manifest & chunk from Worker");

    // 4. Test Zero-Knowledge Share Link: VIEW-ONLY (anyone with link + #k=)
    const viewShareRes = await fetch(`${BASE}/api/shares`, {
      method: "POST",
      headers: { Authorization: `Bearer ${aliceSess}`, "content-type": "application/json" },
      body: JSON.stringify({
        vault_id: vk.vaultIdHex,
        folder_id: "project-x",
        permission: "view",
        audience_type: "link",
      }),
    });
    assert.equal(viewShareRes.status, 201);
    const { share_id: viewShareId } = await viewShareRes.json();
    // Simulate visitor extracting #k= from URL fragment (never sent to server!)
    const visitorFk = deriveFolderKeysFromKey(base64urlDecode(fk.folderKeyB64Url));

    const vInfo = await (await fetch(`${BASE}/api/s/${viewShareId}`)).json();
    assert.equal(vInfo.permission, "view");
    const vMBlob = new Uint8Array(
      await (await fetch(`${BASE}/api/s/${viewShareId}/chunks/${vInfo.head.manifest_hash}`)).arrayBuffer()
    );
    const vMan = decryptManifest(visitorFk, vInfo.folder_id, vMBlob);
    assert.equal(vMan.files[0].path, "plan.txt");
    // Visitor cannot upload to view-only link -> 403
    const forbidPut = await fetch(`${BASE}/api/s/${viewShareId}/chunks/${"a".repeat(64)}`, {
      method: "PUT",
      body: new Uint8Array([1, 2, 3]),
    });
    assert.equal(forbidPut.status, 403);
    console.log("[PASS] Zero-knowledge VIEW-ONLY #k= share verified (read OK, write 403)");

    // 5. Test Zero-Knowledge Share Link: BLIND DROP-BOX (existing files hidden!)
    const dropShareRes = await fetch(`${BASE}/api/shares`, {
      method: "POST",
      headers: { Authorization: `Bearer ${aliceSess}`, "content-type": "application/json" },
      body: JSON.stringify({
        vault_id: vk.vaultIdHex,
        folder_id: "project-x",
        permission: "drop",
        audience_type: "link",
      }),
    });
    const { share_id: dropShareId } = await dropShareRes.json();
    const dInfo = await (await fetch(`${BASE}/api/s/${dropShareId}`)).json();
    assert.equal(dInfo.head, null, "Drop-box link MUST withhold existing folder manifest!");
    const forbidRead = await fetch(`${BASE}/api/s/${dropShareId}/chunks/${head.manifest_hash}`);
    assert.equal(forbidRead.status, 403);

    // Dropper encrypts a file with #k= and drops it
    const dropData = new TextEncoder().encode("Dropped invoice from vendor");
    const dEnc = encryptChunk(visitorFk, dropData);
    assert.equal(
      (await fetch(`${BASE}/api/s/${dropShareId}/chunks/${dEnc.ctHashHex}`, { method: "PUT", body: dEnc.blob })).status,
      200
    );
    const dropMan = {
      v: 1,
      folder_id: "project-x",
      folder_name: "Project X",
      revision: 1,
      updated_at: Math.floor(Date.now() / 1000),
      updated_by: "vendor",
      files: [{
        path: "invoice.txt",
        size: dropData.length,
        mtime_ms: Date.now(),
        mode: 420,
        deleted: false,
        file_hash: computeFileHash([{ ct: dEnc.ctHashHex, pt: dEnc.ptHashHex, sz: dEnc.plainSize }]),
        chunks: [{ ct: dEnc.ctHashHex, pt: dEnc.ptHashHex, sz: dEnc.plainSize }],
      }],
    };
    const dManEnc = encryptManifest(visitorFk, "project-x", dropMan);
    await fetch(`${BASE}/api/s/${dropShareId}/chunks/${dManEnc.manifestHashHex}`, { method: "PUT", body: dManEnc.blob });
    const dropPost = await fetch(`${BASE}/api/s/${dropShareId}/drops`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ manifest_hash: dManEnc.manifestHashHex }),
    });
    assert.equal(dropPost.status, 201);
    const dropsList = await (
      await fetch(`${BASE}/api/folders/project-x/drops`, { headers: { Authorization: `Bearer ${aliceSess}` } })
    ).json();
    assert.equal(dropsList.drops.length, 1);
    console.log("[PASS] Zero-knowledge DROP-BOX #k= share verified (existing files hidden, encrypted drop received)");

    // 6. Test Zero-Knowledge EDIT share restricted to GitHub user @bob -> roundtrip back to Alice's C11 disk!
    const editShareRes = await fetch(`${BASE}/api/shares`, {
      method: "POST",
      headers: { Authorization: `Bearer ${aliceSess}`, "content-type": "application/json" },
      body: JSON.stringify({
        vault_id: vk.vaultIdHex,
        folder_id: "project-x",
        permission: "edit",
        audience_type: "github",
        audience_value: "bob",
      }),
    });
    const { share_id: editShareId } = await editShareRes.json();

    // Anonymous -> 401; Charlie -> 403; Bob -> 200
    assert.equal((await fetch(`${BASE}/api/s/${editShareId}`)).status, 401);
    const charlieSess = await login("charlie", "charlie@example.com");
    assert.equal(
      (await fetch(`${BASE}/api/s/${editShareId}`, { headers: { Authorization: `Bearer ${charlieSess}` } })).status,
      403
    );
    const bobSess = await login("bob", "bob@example.com");
    const bobInfoRes = await fetch(`${BASE}/api/s/${editShareId}`, {
      headers: { Authorization: `Bearer ${bobSess}` },
    });
    assert.equal(bobInfoRes.status, 200);

    // Bob encrypts a new file using #k= and updates the folder head
    const bobBytes = new TextEncoder().encode("Collaborated edit by @bob via browser!");
    const bobEnc = encryptChunk(visitorFk, bobBytes);
    assert.equal(
      (
        await fetch(`${BASE}/api/s/${editShareId}/chunks/${bobEnc.ctHashHex}`, {
          method: "PUT",
          headers: { Authorization: `Bearer ${bobSess}` },
          body: bobEnc.blob,
        })
      ).status,
      200
    );
    const newManifest = {
      ...manifest,
      revision: manifest.revision + 1,
      updated_at: Math.floor(Date.now() / 1000),
      updated_by: "bob",
      files: [
        ...manifest.files,
        {
          path: "from-bob.txt",
          size: bobBytes.length,
          mtime_ms: Date.now(),
          mode: 420,
          deleted: false,
          file_hash: computeFileHash([{ ct: bobEnc.ctHashHex, pt: bobEnc.ptHashHex, sz: bobEnc.plainSize }]),
          chunks: [{ ct: bobEnc.ctHashHex, pt: bobEnc.ptHashHex, sz: bobEnc.plainSize }],
        },
      ],
    };
    const newManEnc = encryptManifest(visitorFk, "project-x", newManifest);
    await fetch(`${BASE}/api/s/${editShareId}/chunks/${newManEnc.manifestHashHex}`, {
      method: "PUT",
      headers: { Authorization: `Bearer ${bobSess}` },
      body: newManEnc.blob,
    });
    const headPut = await fetch(`${BASE}/api/s/${editShareId}/head`, {
      method: "PUT",
      headers: { Authorization: `Bearer ${bobSess}`, "content-type": "application/json" },
      body: JSON.stringify({ manifest_hash: newManEnc.manifestHashHex, revision: newManifest.revision }),
    });
    assert.equal(headPut.status, 200);

    // Alice runs C11 `syncbox sync` -> pulls @bob's browser edit directly to her local filesystem!
    await execFileAsync(syncboxBin, ["sync", "--data-dir", aliceData]);
    const syncedFromBob = fs.readFileSync(path.join(aliceFolder, "from-bob.txt"), "utf8");
    assert.equal(syncedFromBob, "Collaborated edit by @bob via browser!");
    console.log("[PASS] GitHub-restricted EDIT share (@bob -> Cloudflare -> Alice's C11 disk) verified!");

    // 7. Instant revocation check
    const delRes = await fetch(`${BASE}/api/shares/${editShareId}`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${aliceSess}` },
    });
    assert.equal(delRes.status, 200);
    assert.equal(
      (await fetch(`${BASE}/api/s/${editShareId}`, { headers: { Authorization: `Bearer ${bobSess}` } })).status,
      404
    );
    console.log("[PASS] Instant share revocation verified");

    console.log("\nALL CLOUDFLARE + C11 + ZERO-KNOWLEDGE SHARE E2E TESTS PASSED!");
  } catch (err) {
    console.error("--- WRANGLER LOGS ---\n" + wranglerLogs + "\n---------------------");
    throw err;
  } finally {
    try { process.kill(-proc.pid, "SIGTERM"); } catch { /* already exited */ }
  }
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
