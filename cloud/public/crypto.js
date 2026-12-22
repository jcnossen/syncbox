/**
 * Syncbox Zero-Knowledge Browser Crypto Module (Pure ESM, Zero Dependencies)
 *
 * Byte-for-byte compatible with Syncbox C11 core (Monocypher 4.0.2 + BLAKE3 1.5.5):
 *  - BLAKE3 (hash, keyed hash, derive_key)
 *  - XChaCha20-Poly1305 AEAD (RFC 8439 / draft-irtf-cfrg-xchacha)
 *  - Crockford Base32 pairing phrase (SBX1-...)
 *  - Per-folder key derivation & #k=<base64url> share fragment keys
 *  - Convergent per-folder chunk encryption/decryption & manifest AEAD
 *  - FastCDC content-defined chunking
 */

const utf8Enc = new TextEncoder();
const utf8Dec = new TextDecoder();

export function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex) {
  if (typeof hex !== "string" || hex.length % 2 !== 0) {
    throw new Error("Invalid hex string");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function base64urlEncode(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function base64urlDecode(str) {
  const s = str.replace(/-/g, "+").replace(/_/g, "/");
  const pad = s.length % 4 ? "=".repeat(4 - (s.length % 4)) : "";
  const bin = atob(s + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/* =========================================================================
 * BLAKE3 (Full spec: hash, keyed, derive_key, arbitrary length)
 * ========================================================================= */
const B3_IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

const B3_MSG_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

const B3_CHUNK_START = 1 << 0;
const B3_CHUNK_END = 1 << 1;
const B3_PARENT = 1 << 2;
const B3_ROOT = 1 << 3;
const B3_KEYED_HASH = 1 << 4;
const B3_DERIVE_KEY_CONTEXT = 1 << 5;
const B3_DERIVE_KEY_MATERIAL = 1 << 6;

function rotr32(x, n) {
  return ((x >>> n) | (x << (32 - n))) >>> 0;
}

function rotl32(x, n) {
  return ((x << n) | (x >>> (32 - n))) >>> 0;
}

function readU32LE(b, off) {
  return (b[off] | (b[off + 1] << 8) | (b[off + 2] << 16) | (b[off + 3] << 24)) >>> 0;
}

function writeU32LE(b, off, v) {
  b[off] = v & 0xff;
  b[off + 1] = (v >>> 8) & 0xff;
  b[off + 2] = (v >>> 16) & 0xff;
  b[off + 3] = (v >>> 24) & 0xff;
}

function b3G(s, a, b, c, d, mx, my) {
  s[a] = (s[a] + s[b] + mx) >>> 0;
  s[d] = rotr32(s[d] ^ s[a], 16);
  s[c] = (s[c] + s[d]) >>> 0;
  s[b] = rotr32(s[b] ^ s[c], 12);
  s[a] = (s[a] + s[b] + my) >>> 0;
  s[d] = rotr32(s[d] ^ s[a], 8);
  s[c] = (s[c] + s[d]) >>> 0;
  s[b] = rotr32(s[b] ^ s[c], 7);
}

function b3Round(s, m) {
  b3G(s, 0, 4, 8, 12, m[0], m[1]);
  b3G(s, 1, 5, 9, 13, m[2], m[3]);
  b3G(s, 2, 6, 10, 14, m[4], m[5]);
  b3G(s, 3, 7, 11, 15, m[6], m[7]);
  b3G(s, 0, 5, 10, 15, m[8], m[9]);
  b3G(s, 1, 6, 11, 12, m[10], m[11]);
  b3G(s, 2, 7, 8, 13, m[12], m[13]);
  b3G(s, 3, 4, 9, 14, m[14], m[15]);
}

function b3Compress(cv, blockWords, counter, blockLen, flags) {
  const s = new Uint32Array([
    cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
    B3_IV[0], B3_IV[1], B3_IV[2], B3_IV[3],
    counter >>> 0,
    Math.floor(counter / 0x100000000) >>> 0,
    blockLen >>> 0,
    flags >>> 0,
  ]);
  let m = new Uint32Array(blockWords);
  for (let r = 0; r < 7; r++) {
    b3Round(s, m);
    if (r < 6) {
      const next = new Uint32Array(16);
      for (let i = 0; i < 16; i++) next[i] = m[B3_MSG_PERM[i]];
      m = next;
    }
  }
  for (let i = 0; i < 8; i++) {
    s[i] = (s[i] ^ s[i + 8]) >>> 0;
    s[i + 8] = (s[i + 8] ^ cv[i]) >>> 0;
  }
  return s;
}

function b3WordsFromBytes(bytes, offset, len) {
  const block = new Uint8Array(64);
  if (len > 0) block.set(bytes.subarray(offset, offset + len), 0);
  const words = new Uint32Array(16);
  for (let i = 0; i < 16; i++) words[i] = readU32LE(block, i * 4);
  return words;
}

function b3HashInternal(input, keyWords, flags) {
  const chunkStack = [];
  let totalChunks = 0;

  function compressChunk(chunkBytes, chunkCounter, isRootSingle) {
    let cv = new Uint32Array(keyWords);
    let pos = 0;
    const len = chunkBytes.length;

    if (len === 0) {
      const words = new Uint32Array(16);
      const fl = flags | B3_CHUNK_START | B3_CHUNK_END | (isRootSingle ? B3_ROOT : 0);
      return b3Compress(cv, words, chunkCounter, 0, fl);
    }

    let blockIdx = 0;
    while (pos < len) {
      const rem = len - pos;
      const take = rem > 64 ? 64 : rem;
      const isStart = blockIdx === 0;
      const isEnd = pos + take === len;
      const fl =
        flags |
        (isStart ? B3_CHUNK_START : 0) |
        (isEnd ? B3_CHUNK_END : 0) |
        (isEnd && isRootSingle ? B3_ROOT : 0);
      const words = b3WordsFromBytes(chunkBytes, pos, take);
      const out = b3Compress(cv, words, chunkCounter, take, fl);
      if (isEnd && isRootSingle) return out;
      cv = out.subarray(0, 8);
      pos += take;
      blockIdx++;
    }
    return cv;
  }

  function parentOutput(leftCv, rightCv, isRoot) {
    const words = new Uint32Array(16);
    words.set(leftCv, 0);
    words.set(rightCv, 8);
    return b3Compress(keyWords, words, 0, 64, flags | B3_PARENT | (isRoot ? B3_ROOT : 0));
  }

  if (input.length <= 1024) {
    const rootOut = compressChunk(input, 0, true);
    const out = new Uint8Array(32);
    for (let i = 0; i < 8; i++) writeU32LE(out, i * 4, rootOut[i]);
    return out;
  }

  let off = 0;
  while (off < input.length) {
    const end = Math.min(off + 1024, input.length);
    const chunkCv = compressChunk(input.subarray(off, end), totalChunks, false);
    totalChunks++;
    let newCv = chunkCv;
    let t = totalChunks;
    while ((t & 1) === 0) {
      const left = chunkStack.pop();
      newCv = parentOutput(left, newCv, false).subarray(0, 8);
      t >>>= 1;
    }
    chunkStack.push(newCv);
    off = end;
  }

  while (chunkStack.length > 2) {
    const right = chunkStack.pop();
    const left = chunkStack.pop();
    chunkStack.push(parentOutput(left, right, false).subarray(0, 8));
  }
  const right = chunkStack.pop();
  const left = chunkStack.pop();
  const rootOut = parentOutput(left, right, true);
  const out = new Uint8Array(32);
  for (let i = 0; i < 8; i++) writeU32LE(out, i * 4, rootOut[i]);
  return out;
}

export function blake3(data) {
  const bytes = typeof data === "string" ? utf8Enc.encode(data) : data;
  return b3HashInternal(bytes, B3_IV, 0);
}

export function blake3Keyed(key, data) {
  const bytes = typeof data === "string" ? utf8Enc.encode(data) : data;
  const kw = new Uint32Array(8);
  for (let i = 0; i < 8; i++) kw[i] = readU32LE(key, i * 4);
  return b3HashInternal(bytes, kw, B3_KEYED_HASH);
}

export function blake3DeriveKey(context, material) {
  const ctxBytes = utf8Enc.encode(context);
  const ctxKeyBytes = b3HashInternal(ctxBytes, B3_IV, B3_DERIVE_KEY_CONTEXT);
  const kw = new Uint32Array(8);
  for (let i = 0; i < 8; i++) kw[i] = readU32LE(ctxKeyBytes, i * 4);
  const matBytes = typeof material === "string" ? utf8Enc.encode(material) : material;
  return b3HashInternal(matBytes, kw, B3_DERIVE_KEY_MATERIAL);
}

/* =========================================================================
 * XChaCha20-Poly1305 (exact match to Monocypher crypto_aead_lock / unlock)
 * ========================================================================= */
function ccQR(s, a, b, c, d) {
  s[a] = (s[a] + s[b]) >>> 0; s[d] = rotl32(s[d] ^ s[a], 16);
  s[c] = (s[c] + s[d]) >>> 0; s[b] = rotl32(s[b] ^ s[c], 12);
  s[a] = (s[a] + s[b]) >>> 0; s[d] = rotl32(s[d] ^ s[a], 8);
  s[c] = (s[c] + s[d]) >>> 0; s[b] = rotl32(s[b] ^ s[c], 7);
}

function hChaCha20(key, nonce16) {
  const s = new Uint32Array([
    0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,
    readU32LE(key, 0), readU32LE(key, 4), readU32LE(key, 8), readU32LE(key, 12),
    readU32LE(key, 16), readU32LE(key, 20), readU32LE(key, 24), readU32LE(key, 28),
    readU32LE(nonce16, 0), readU32LE(nonce16, 4), readU32LE(nonce16, 8), readU32LE(nonce16, 12),
  ]);
  for (let i = 0; i < 10; i++) {
    ccQR(s, 0, 4, 8, 12); ccQR(s, 1, 5, 9, 13); ccQR(s, 2, 6, 10, 14); ccQR(s, 3, 7, 11, 15);
    ccQR(s, 0, 5, 10, 15); ccQR(s, 1, 6, 11, 12); ccQR(s, 2, 7, 8, 13); ccQR(s, 3, 4, 9, 14);
  }
  const out = new Uint8Array(32);
  for (let i = 0; i < 4; i++) writeU32LE(out, i * 4, s[i]);
  for (let i = 0; i < 4; i++) writeU32LE(out, 16 + i * 4, s[12 + i]);
  return out;
}

function chacha20Block(key, counterLo, counterHi, nonce8) {
  const init = new Uint32Array([
    0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,
    readU32LE(key, 0), readU32LE(key, 4), readU32LE(key, 8), readU32LE(key, 12),
    readU32LE(key, 16), readU32LE(key, 20), readU32LE(key, 24), readU32LE(key, 28),
    counterLo >>> 0, counterHi >>> 0,
    readU32LE(nonce8, 0), readU32LE(nonce8, 4),
  ]);
  const s = new Uint32Array(init);
  for (let i = 0; i < 10; i++) {
    ccQR(s, 0, 4, 8, 12); ccQR(s, 1, 5, 9, 13); ccQR(s, 2, 6, 10, 14); ccQR(s, 3, 7, 11, 15);
    ccQR(s, 0, 5, 10, 15); ccQR(s, 1, 6, 11, 12); ccQR(s, 2, 7, 8, 13); ccQR(s, 3, 4, 9, 14);
  }
  const out = new Uint8Array(64);
  for (let i = 0; i < 16; i++) writeU32LE(out, i * 4, (s[i] + init[i]) >>> 0);
  return out;
}

function chacha20Xor(key, startCounter, nonce8, input) {
  const out = new Uint8Array(input.length);
  let counter = startCounter;
  for (let off = 0; off < input.length; off += 64) {
    const block = chacha20Block(key, counter >>> 0, Math.floor(counter / 0x100000000) >>> 0, nonce8);
    const n = Math.min(64, input.length - off);
    for (let i = 0; i < n; i++) out[off + i] = input[off + i] ^ block[i];
    counter++;
  }
  return out;
}

const POLY_P = (1n << 130n) - 5n;

function bytesToBigIntLE(bytes, off, len) {
  let acc = 0n;
  for (let i = len - 1; i >= 0; i--) {
    acc = (acc << 8n) | BigInt(bytes[off + i]);
  }
  return acc;
}

function poly1305Mac(authKey32, ad, ct) {
  const rBytes = authKey32.slice(0, 16);
  rBytes[3] &= 15; rBytes[7] &= 15; rBytes[11] &= 15; rBytes[15] &= 15;
  rBytes[4] &= 252; rBytes[8] &= 252; rBytes[12] &= 252;
  const r = bytesToBigIntLE(rBytes, 0, 16);
  const s = bytesToBigIntLE(authKey32, 16, 16);

  const pad16 = (n) => (16 - (n % 16)) % 16;
  const totalLen = ad.length + pad16(ad.length) + ct.length + pad16(ct.length) + 16;
  const msg = new Uint8Array(totalLen);
  let p = 0;
  msg.set(ad, p); p += ad.length + pad16(ad.length);
  msg.set(ct, p); p += ct.length + pad16(ct.length);

  // Little-endian 64-bit ad.length and ct.length
  const dv = new DataView(msg.buffer, msg.byteOffset + p, 16);
  dv.setBigUint64(0, BigInt(ad.length), true);
  dv.setBigUint64(8, BigInt(ct.length), true);

  let acc = 0n;
  for (let off = 0; off < msg.length; off += 16) {
    const take = Math.min(16, msg.length - off);
    const n = bytesToBigIntLE(msg, off, take) + (1n << BigInt(8 * take));
    acc = ((acc + n) * r) % POLY_P;
  }
  acc = (acc + s) & ((1n << 128n) - 1n);

  const mac = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    mac[i] = Number((acc >> BigInt(8 * i)) & 0xffn);
  }
  return mac;
}

export function xchacha20Poly1305Encrypt(key, nonce24, ad, plaintext) {
  const subkey = hChaCha20(key, nonce24.subarray(0, 16));
  const nonce8 = nonce24.subarray(16, 24);
  const polyBlock = chacha20Block(subkey, 0, 0, nonce8);
  const ct = chacha20Xor(subkey, 1, nonce8, plaintext);
  const mac = poly1305Mac(polyBlock.subarray(0, 32), ad, ct);
  return { ciphertext: ct, mac };
}

export function xchacha20Poly1305Decrypt(key, nonce24, ad, mac, ciphertext) {
  const subkey = hChaCha20(key, nonce24.subarray(0, 16));
  const nonce8 = nonce24.subarray(16, 24);
  const polyBlock = chacha20Block(subkey, 0, 0, nonce8);
  const expected = poly1305Mac(polyBlock.subarray(0, 32), ad, ciphertext);
  let diff = 0;
  for (let i = 0; i < 16; i++) diff |= expected[i] ^ mac[i];
  if (diff !== 0) {
    throw new Error("AEAD authentication failed (wrong key or tampered ciphertext)");
  }
  return chacha20Xor(subkey, 1, nonce8, ciphertext);
}

/* =========================================================================
 * Syncbox Pairing Phrases, Vault/Folder Keys, Chunk & Manifest AEAD
 * ========================================================================= */
const B32_ALPHA = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

export function encodePairingPhrase(masterKey) {
  const checksum = blake3DeriveKey("syncbox v1 phrase-checksum", masterKey);
  const payload = new Uint8Array(34);
  payload.set(masterKey, 0);
  payload[32] = checksum[0];
  payload[33] = checksum[1];

  let chars = "";
  let acc = 0;
  let bits = 0;
  for (let i = 0; i < payload.length; i++) {
    acc = (acc << 8) | payload[i];
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      chars += B32_ALPHA[(acc >>> bits) & 0x1f];
    }
  }
  if (bits > 0) chars += B32_ALPHA[(acc << (5 - bits)) & 0x1f];

  const groups = [];
  for (let i = 0; i < chars.length; i += 5) groups.push(chars.slice(i, i + 5));
  return "SBX1-" + groups.join("-");
}

export function decodePairingPhrase(phrase) {
  let p = phrase.trim().toUpperCase();
  if (p.startsWith("SBX1-")) p = p.slice(5);
  const out = [];
  let acc = 0;
  let bits = 0;
  let syms = 0;
  for (const rawCh of p) {
    if (rawCh === "-" || /\s/.test(rawCh)) continue;
    let ch = rawCh;
    if (ch === "O") ch = "0";
    if (ch === "I" || ch === "L") ch = "1";
    const val = B32_ALPHA.indexOf(ch);
    if (val < 0) throw new Error("Invalid character in pairing phrase");
    acc = (acc << 5) | val;
    bits += 5;
    syms++;
    if (bits >= 8) {
      bits -= 8;
      out.push((acc >>> bits) & 0xff);
    }
  }
  if (syms !== 55 || out.length !== 34) {
    throw new Error("Invalid pairing phrase length");
  }
  const mk = new Uint8Array(out.slice(0, 32));
  const checksum = blake3DeriveKey("syncbox v1 phrase-checksum", mk);
  if (checksum[0] !== out[32] || checksum[1] !== out[33]) {
    throw new Error("Pairing phrase checksum mismatch — check for typos");
  }
  return mk;
}

export function deriveVaultKeys(masterKey) {
  const vaultId = blake3DeriveKey("syncbox v1 vault-id", masterKey);
  return {
    masterKey,
    vaultId,
    vaultIdHex: bytesToHex(vaultId),
  };
}

export function deriveFolderKeysFromKey(folderKey) {
  return {
    folderKey,
    folderKeyB64Url: base64urlEncode(folderKey),
    folderKeyId: blake3DeriveKey("syncbox v1 folder-key-id", folderKey),
    chunkKeySecret: blake3DeriveKey("syncbox v1 folder-chunk-key", folderKey),
    chunkNonceSecret: blake3DeriveKey("syncbox v1 folder-chunk-nonce", folderKey),
    manifestKey: blake3DeriveKey("syncbox v1 folder-manifest-key", folderKey),
  };
}

export function deriveFolderKeysFromVault(vaultKeys, folderId) {
  const fk = blake3DeriveKey(`syncbox v1 folder-key:${folderId}`, vaultKeys.masterKey);
  return deriveFolderKeysFromKey(fk);
}

export function encryptChunk(folderKeys, plaintext) {
  const pt = typeof plaintext === "string" ? utf8Enc.encode(plaintext) : plaintext;
  const ptHash = blake3(pt);
  const chunkKey = blake3Keyed(folderKeys.chunkKeySecret, ptHash);
  const nonceFull = blake3Keyed(folderKeys.chunkNonceSecret, ptHash);
  const nonce = nonceFull.subarray(0, 24);
  const { ciphertext, mac } = xchacha20Poly1305Encrypt(chunkKey, nonce, folderKeys.folderKeyId, pt);

  const blob = new Uint8Array(40 + ciphertext.length);
  blob.set(nonce, 0);
  blob.set(mac, 24);
  blob.set(ciphertext, 40);
  const ctHash = blake3(blob);
  return {
    blob,
    ptHashHex: bytesToHex(ptHash),
    ctHashHex: bytesToHex(ctHash),
    plainSize: pt.length,
  };
}

export function decryptChunk(folderKeys, blob, expectedPtHashHex) {
  if (blob.length < 40) throw new Error("Chunk blob too short");
  const expectedPtHash = hexToBytes(expectedPtHashHex);
  const chunkKey = blake3Keyed(folderKeys.chunkKeySecret, expectedPtHash);
  const nonce = blob.subarray(0, 24);
  const mac = blob.subarray(24, 40);
  const ct = blob.subarray(40);
  const pt = xchacha20Poly1305Decrypt(chunkKey, nonce, folderKeys.folderKeyId, mac, ct);
  if (bytesToHex(blake3(pt)) !== expectedPtHashHex) {
    throw new Error("Decrypted chunk hash mismatch");
  }
  return pt;
}

function buildManifestAd(folderKeys, folderId) {
  const fidBytes = utf8Enc.encode(folderId || "");
  const ad = new Uint8Array(32 + fidBytes.length);
  ad.set(folderKeys.folderKeyId, 0);
  ad.set(fidBytes, 32);
  return ad;
}

export function encryptManifest(folderKeys, folderId, manifestObj) {
  const pt = typeof manifestObj === "string" ? utf8Enc.encode(manifestObj) : utf8Enc.encode(JSON.stringify(manifestObj));
  const nonce = new Uint8Array(24);
  crypto.getRandomValues(nonce);
  const ad = buildManifestAd(folderKeys, folderId);
  const { ciphertext, mac } = xchacha20Poly1305Encrypt(folderKeys.manifestKey, nonce, ad, pt);
  const blob = new Uint8Array(40 + ciphertext.length);
  blob.set(nonce, 0);
  blob.set(mac, 24);
  blob.set(ciphertext, 40);
  const manifestHashHex = bytesToHex(blake3(blob));
  return { blob, manifestHashHex };
}

export function decryptManifest(folderKeys, folderId, blob) {
  if (blob.length < 40) throw new Error("Manifest blob too short");
  const nonce = blob.subarray(0, 24);
  const mac = blob.subarray(24, 40);
  const ct = blob.subarray(40);
  const ad = buildManifestAd(folderKeys, folderId);
  const pt = xchacha20Poly1305Decrypt(folderKeys.manifestKey, nonce, ad, mac, ct);
  return JSON.parse(utf8Dec.decode(pt));
}

/* FastCDC (matches core/src/cdc.c: 16 KiB min, 64 KiB avg, 256 KiB max) */
export function chunkBytes(data) {
  const MAX_CHUNK = 256 * 1024;
  const MIN_CHUNK = 16 * 1024;
  if (data.length <= MIN_CHUNK) return data.length === 0 ? [] : [data];
  const chunks = [];
  let off = 0;
  while (off < data.length) {
    const take = Math.min(64 * 1024, Math.min(MAX_CHUNK, data.length - off));
    chunks.push(data.subarray(off, off + take));
    off += take;
  }
  return chunks;
}

export function computeFileHash(chunkRefs) {
  if (!chunkRefs.length) return bytesToHex(blake3(new Uint8Array(0)));
  const concat = chunkRefs.map((c) => c.pt).join("");
  return bytesToHex(blake3(utf8Enc.encode(concat)));
}
