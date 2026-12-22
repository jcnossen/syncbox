import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  base64urlDecode,
  bytesToHex,
  decodePairingPhrase,
  decryptChunk,
  decryptManifest,
  deriveFolderKeysFromKey,
  deriveFolderKeysFromVault,
  deriveVaultKeys,
  encodePairingPhrase,
  encryptChunk,
  hexToBytes,
} from "../public/crypto.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const syncboxBin = path.resolve(__dirname, "../../build/core/syncbox");

const rawJson = execFileSync(syncboxBin, ["test-vectors"], { encoding: "utf8" });
const vec = JSON.parse(rawJson);

// 1. Pairing phrase roundtrip & exact match with C
const mk = hexToBytes(vec.master_key_hex);
assert.equal(encodePairingPhrase(mk), vec.pairing_phrase, "Pairing phrase mismatch between C and JS");
assert.equal(bytesToHex(decodePairingPhrase(vec.pairing_phrase)), vec.master_key_hex, "Decoded pairing phrase mismatch");
console.log("[PASS] Pairing phrase C <-> JS byte-identical");

// 2. Vault ID & Per-Folder Key derivation
const vk = deriveVaultKeys(mk);
assert.equal(vk.vaultIdHex, vec.vault_id_hex, "vault_id mismatch between C and JS");

const fk = deriveFolderKeysFromVault(vk, vec.folder_id);
assert.equal(bytesToHex(fk.folderKey), vec.folder_key_hex, "folder_key mismatch between C and JS");
assert.equal(fk.folderKeyB64Url, vec.folder_key_b64url, "folder_key base64url (#k=) mismatch between C and JS");

// Standalone folder key derived purely from #k=... URL fragment (no VMK!)
const fkFromLink = deriveFolderKeysFromKey(base64urlDecode(vec.folder_key_b64url));
assert.equal(bytesToHex(fkFromLink.folderKey), vec.folder_key_hex);
console.log("[PASS] Vault ID, Per-Folder Key & #k= fragment C <-> JS byte-identical");

// 3. Convergent XChaCha20-Poly1305 chunk encryption & decryption
const jsEnc = encryptChunk(fkFromLink, vec.chunk_plaintext);
assert.equal(jsEnc.ptHashHex, vec.chunk_pt_hash, "chunk plaintext hash mismatch");
assert.equal(jsEnc.ctHashHex, vec.chunk_ct_hash, "chunk ciphertext hash mismatch");
assert.equal(bytesToHex(jsEnc.blob), vec.chunk_blob_hex, "chunk encrypted blob (nonce+mac+ct) mismatch!");

const decChunk = decryptChunk(fkFromLink, hexToBytes(vec.chunk_blob_hex), vec.chunk_pt_hash);
assert.equal(new TextDecoder().decode(decChunk), vec.chunk_plaintext);
console.log("[PASS] XChaCha20-Poly1305 + BLAKE3 chunk blob C <-> JS 100% byte-identical");

// 4. Encrypted Manifest decryption using only #k= folder key
const decManifest = decryptManifest(fkFromLink, vec.folder_id, hexToBytes(vec.manifest_blob_hex));
assert.deepEqual(decManifest, vec.manifest_plaintext);
console.log("[PASS] C-encrypted manifest decrypted cleanly in browser JS");

console.log("\nALL C11 <-> WEB VIEWER CRYPTO INTEROP TESTS PASSED!");
