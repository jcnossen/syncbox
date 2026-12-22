import {
  base64urlDecode,
  chunkBytes,
  computeFileHash,
  decodePairingPhrase,
  decryptChunk,
  decryptManifest,
  deriveFolderKeysFromKey,
  deriveFolderKeysFromVault,
  deriveVaultKeys,
  encodePairingPhrase,
  encryptChunk,
  encryptManifest,
} from "/crypto.js";

const $ = (id) => document.getElementById(id);

const state = {
  user: null,
  devAuthEnabled: false,
  githubOauthEnabled: false,
  vaultKeys: null,
  folders: [],
  activeFolderId: null,
  activeFolderKeys: null,
  activeManifest: null,
  editingFilePath: null,
  /* Shared link state (from #share=<id>&k=<FK>) */
  shareMode: null, // { shareId, folderKeyBytes, folderKeys, info, manifest }
};

function fmtBytes(n) {
  if (!n) return "0 B";
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let idx = 0;
  let v = n;
  while (v >= 1024 && idx < units.length - 1) {
    v /= 1024;
    idx++;
  }
  return `${v.toFixed(idx === 0 ? 0 : 1)} ${units[idx]}`;
}

async function apiJson(url, opts = {}) {
  const res = await fetch(url, {
    credentials: "include",
    ...opts,
    headers: {
      ...(opts.body && !(opts.body instanceof Uint8Array) ? { "content-type": "application/json" } : {}),
      ...(opts.headers || {}),
    },
  });
  const data = await res.json().catch(() => ({}));
  return { ok: res.ok, status: res.status, data };
}

function parseHashShare() {
  const hash = window.location.hash.replace(/^#/, "");
  if (!hash) return null;
  const params = new URLSearchParams(hash);
  const shareId = params.get("share");
  const k = params.get("k");
  if (!shareId || !k) return null;
  try {
    const fkBytes = base64urlDecode(k);
    if (fkBytes.length !== 32) return null;
    return { shareId, folderKeyBytes: fkBytes, folderKeys: deriveFolderKeysFromKey(fkBytes) };
  } catch {
    return null;
  }
}

async function init() {
  const me = await apiJson("/auth/me");
  state.user = me.data.authenticated ? me.data.user : null;
  state.devAuthEnabled = !!me.data.dev_auth_enabled;
  state.githubOauthEnabled = !!me.data.github_oauth_enabled;

  renderHeader();

  // Check if user opened a zero-knowledge share link (#share=<id>&k=<FK>)
  const shareParams = parseHashShare();
  if (shareParams) {
    state.shareMode = shareParams;
    await openShareView();
    return;
  }

  // Regular owner dashboard flow
  if (!state.user) {
    showAuthPanel("Sign in to Syncbox", "Sign in with GitHub to manage your devices, encrypted folders, and zero-knowledge share links.");
    return;
  }

  $("auth-section").classList.add("hidden");
  const savedPhrase = localStorage.getItem("syncbox_vault_phrase");
  if (savedPhrase) {
    try {
      unlockWithPhrase(savedPhrase);
      await loadDashboard();
      return;
    } catch {
      localStorage.removeItem("syncbox_vault_phrase");
    }
  }
  $("unlock-section").classList.remove("hidden");
}

function renderHeader() {
  if (state.user) {
    $("user-pill").textContent = `@${state.user.github_login}${state.user.email ? ` (${state.user.email})` : ""}`;
    $("user-pill").classList.remove("hidden");
    $("btn-logout").classList.remove("hidden");
  } else {
    $("user-pill").classList.add("hidden");
    $("btn-logout").classList.add("hidden");
  }

  if (state.shareMode) {
    $("zk-badge").textContent = "Unlocked via #k= Fragment";
    $("zk-badge").className = "badge badge-info";
  } else if (state.vaultKeys) {
    $("zk-badge").textContent = `Vault Unlocked (${state.vaultKeys.vaultIdHex.slice(0, 8)}...)`;
    $("zk-badge").className = "badge badge-ok";
  } else {
    $("zk-badge").textContent = "Vault Locked";
    $("zk-badge").className = "badge badge-warn";
  }
}

function showAuthPanel(title, desc) {
  $("auth-title").textContent = title;
  $("auth-desc").textContent = desc;
  $("auth-section").classList.remove("hidden");
  $("btn-github-login").classList.toggle("hidden", !state.githubOauthEnabled);
  $("dev-auth-box").classList.toggle("hidden", !state.devAuthEnabled);
}

function unlockWithPhrase(phrase) {
  const mk = decodePairingPhrase(phrase);
  state.vaultKeys = deriveVaultKeys(mk);
  localStorage.setItem("syncbox_vault_phrase", phrase.trim());
  $("unlock-section").classList.add("hidden");
  $("dashboard").classList.remove("hidden");
  renderHeader();
}

/* =========================================================================
 * Owner Dashboard: Devices, Folders, Decrypted Files, Drops & Share Creation
 * ========================================================================= */
async function loadDashboard() {
  await Promise.all([loadDevices(), loadFolders()]);
}

async function loadDevices() {
  const res = await apiJson("/api/devices");
  const list = $("device-list");
  list.innerHTML = "";
  const devices = res.data.devices || [];
  const now = res.data.now || Math.floor(Date.now() / 1000);
  if (!devices.length) {
    list.innerHTML = `<p class="muted">No devices connected yet. Generate a device token and run <code>syncbox storage-node</code> or <code>syncbox daemon</code>.</p>`;
    return;
  }
  for (const d of devices) {
    const online = now - d.last_seen < 120;
    const pct = d.quota_bytes > 0 ? Math.min(100, Math.round((d.used_bytes / d.quota_bytes) * 100)) : 0;
    const el = document.createElement("div");
    el.className = "device-item";
    el.innerHTML = `
      <div class="section-header" style="margin-bottom:4px;">
        <strong>${escapeHtml(d.name)}</strong>
        <span class="badge ${online ? "badge-ok" : "badge-warn"}">${online ? "Online" : "Offline"}</span>
      </div>
      <div class="muted">Role: <code>${escapeHtml(d.role)}</code> ${d.role === "storage" ? "(Zero-Knowledge)" : ""}</div>
      <div class="muted">LAN: <code>${escapeHtml(d.lan_ip || "-")}:${d.lan_port || 0}</code></div>
      ${d.public_ip ? `<div class="muted">WAN: <code>${escapeHtml(d.public_ip)}:${d.public_port}</code></div>` : ""}
      <div class="muted">Storage: ${fmtBytes(d.used_bytes)}${d.quota_bytes > 0 ? ` / ${fmtBytes(d.quota_bytes)} (${pct}%)` : ""}</div>
      ${d.quota_bytes > 0 ? `<div class="quota-bar"><div style="width:${pct}%"></div></div>` : ""}
    `;
    list.appendChild(el);
  }
}

async function loadFolders() {
  const res = await apiJson(`/api/folders?vault_id=${encodeURIComponent(state.vaultKeys.vaultIdHex)}`);
  state.folders = res.data.folders || [];
  const ul = $("folder-list");
  ul.innerHTML = "";
  if (!state.folders.length) {
    ul.innerHTML = `<li class="muted" style="cursor:default;">No folders yet — click "+ Folder" or sync from a device.</li>`;
    return;
  }
  for (const f of state.folders) {
    const li = document.createElement("li");
    li.className = f.folder_id === state.activeFolderId ? "active" : "";
    li.innerHTML = `<span>${escapeHtml(f.folder_id)}</span><span class="muted">rev ${f.revision}</span>`;
    li.onclick = () => selectFolder(f.folder_id);
    ul.appendChild(li);
  }
  if (!state.activeFolderId && state.folders.length) {
    await selectFolder(state.folders[0].folder_id);
  }
}

async function selectFolder(folderId) {
  state.activeFolderId = folderId;
  state.activeFolderKeys = deriveFolderKeysFromVault(state.vaultKeys, folderId);
  $("active-folder-title").textContent = folderId;
  $("btn-open-share").classList.remove("hidden");
  $("folder-toolbar").classList.remove("hidden");
  $("preview-card").classList.add("hidden");

  for (const li of $("folder-list").children) {
    li.classList.toggle("active", li.firstChild && li.firstChild.textContent === folderId);
  }

  const headRes = await apiJson(
    `/api/folders/${encodeURIComponent(folderId)}/head?vault_id=${encodeURIComponent(state.vaultKeys.vaultIdHex)}`
  );
  if (!headRes.ok) {
    state.activeManifest = {
      v: 1,
      folder_id: folderId,
      folder_name: folderId,
      revision: 0,
      updated_at: Math.floor(Date.now() / 1000),
      updated_by: state.user.github_login,
      files: [],
    };
    renderOwnerFiles();
    return;
  }

  const blobRes = await fetch(
    `/api/relay/chunks/${headRes.data.manifest_hash}?vault_id=${encodeURIComponent(state.vaultKeys.vaultIdHex)}`,
    { credentials: "include" }
  );
  if (!blobRes.ok) {
    $("empty-folder-msg").textContent = "Encrypted manifest is on a P2P device not yet mirrored to relay.";
    $("files-table").classList.add("hidden");
    return;
  }

  const blob = new Uint8Array(await blobRes.arrayBuffer());
  try {
    state.activeManifest = decryptManifest(state.activeFolderKeys, folderId, blob);
    $("active-folder-title").textContent = state.activeManifest.folder_name || folderId;
    $("active-folder-sub").textContent = `Folder ID: ${folderId} • Rev ${state.activeManifest.revision} • Decrypted locally with per-folder key`;
    renderOwnerFiles();
    await checkIncomingDrops(folderId);
  } catch (e) {
    $("empty-folder-msg").textContent = `Decryption failed: ${e.message}`;
    $("files-table").classList.add("hidden");
  }
}

function renderOwnerFiles() {
  const tbody = $("files-tbody");
  tbody.innerHTML = "";
  const liveFiles = (state.activeManifest?.files || []).filter((f) => !f.deleted);
  if (!liveFiles.length) {
    $("files-table").classList.add("hidden");
    $("empty-folder-msg").classList.remove("hidden");
    $("empty-folder-msg").textContent = "This encrypted folder is empty. Upload or create a file above.";
    return;
  }
  $("empty-folder-msg").classList.add("hidden");
  $("files-table").classList.remove("hidden");

  for (const f of liveFiles) {
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td><strong>${escapeHtml(f.path)}</strong></td>
      <td>${fmtBytes(f.size)}</td>
      <td>${(f.chunks || []).length}</td>
      <td class="row">
        <button class="btn btn-sm btn-secondary" data-act="preview">Preview</button>
        <button class="btn btn-sm btn-secondary" data-act="download">Download</button>
        <button class="btn btn-sm btn-danger" data-act="delete">Delete</button>
      </td>
    `;
    tr.querySelector('[data-act="preview"]').onclick = () => previewFile(f, false);
    tr.querySelector('[data-act="download"]').onclick = () => downloadFile(f, false);
    tr.querySelector('[data-act="delete"]').onclick = () => deleteFile(f.path, false);
    tbody.appendChild(tr);
  }
}

async function checkIncomingDrops(folderId) {
  const res = await apiJson(`/api/folders/${encodeURIComponent(folderId)}/drops`);
  const drops = res.data.drops || [];
  const banner = $("drops-banner");
  if (!drops.length) {
    banner.classList.add("hidden");
    return;
  }
  banner.classList.remove("hidden");
  banner.innerHTML = `
    <div class="section-header" style="margin:0;">
      <span><strong>${drops.length} encrypted file drop(s)</strong> waiting from drop-box share link(s).</span>
      <button id="btn-merge-drops" class="btn btn-sm btn-primary">Decrypt &amp; Merge Drops</button>
    </div>
  `;
  $("btn-merge-drops").onclick = async () => {
    for (const d of drops) {
      const r = await fetch(
        `/api/relay/chunks/${d.manifest_hash}?vault_id=${encodeURIComponent(state.vaultKeys.vaultIdHex)}`,
        { credentials: "include" }
      );
      if (!r.ok) continue;
      const blob = new Uint8Array(await r.arrayBuffer());
      const dropManifest = decryptManifest(state.activeFolderKeys, folderId, blob);
      for (const df of dropManifest.files || []) {
        const idx = state.activeManifest.files.findIndex((x) => x.path === df.path);
        if (idx >= 0) state.activeManifest.files[idx] = df;
        else state.activeManifest.files.push(df);
      }
      await apiJson(`/api/drops/${encodeURIComponent(d.drop_id)}/merged`, { method: "POST" });
    }
    await persistManifestOwner();
    await selectFolder(folderId);
  };
}

async function fetchAndDecryptFile(fileEntry, isShare) {
  const fkeys = isShare ? state.shareMode.folderKeys : state.activeFolderKeys;
  const parts = [];
  let total = 0;
  for (const cr of fileEntry.chunks || []) {
    const url = isShare
      ? `/api/s/${encodeURIComponent(state.shareMode.shareId)}/chunks/${cr.ct}`
      : `/api/relay/chunks/${cr.ct}?vault_id=${encodeURIComponent(state.vaultKeys.vaultIdHex)}`;
    const r = await fetch(url, { credentials: "include" });
    if (!r.ok) throw new Error(`Missing encrypted chunk ${cr.ct.slice(0, 10)}`);
    const blob = new Uint8Array(await r.arrayBuffer());
    const pt = decryptChunk(fkeys, blob, cr.pt);
    parts.push(pt);
    total += pt.length;
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

async function downloadFile(fileEntry, isShare) {
  const bytes = await fetchAndDecryptFile(fileEntry, isShare);
  const blob = new Blob([bytes]);
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = fileEntry.path.split("/").pop();
  a.click();
  URL.revokeObjectURL(a.href);
}

async function previewFile(fileEntry, isShare) {
  const bytes = await fetchAndDecryptFile(fileEntry, isShare);
  const lower = fileEntry.path.toLowerCase();
  $("preview-card").classList.remove("hidden");
  $("preview-title").textContent = fileEntry.path;

  if (/\.(png|jpg|jpeg|gif|webp|svg)$/.test(lower)) {
    $("preview-editor").classList.add("hidden");
    $("btn-save-edit").classList.add("hidden");
    $("preview-image").src = URL.createObjectURL(new Blob([bytes]));
    $("preview-image").classList.remove("hidden");
  } else {
    $("preview-image").classList.add("hidden");
    $("preview-editor").classList.remove("hidden");
    $("preview-editor").value = new TextDecoder().decode(bytes);
    const canEdit = !isShare || state.shareMode.info.permission === "edit";
    $("preview-editor").readOnly = !canEdit;
    $("btn-save-edit").classList.toggle("hidden", !canEdit);
    state.editingFilePath = fileEntry.path;
  }
}

async function encryptAndUploadBytes(fileName, bytes, isShare) {
  const fkeys = isShare ? state.shareMode.folderKeys : state.activeFolderKeys;
  const chunks = chunkBytes(bytes);
  const refs = [];
  for (const ch of chunks) {
    const enc = encryptChunk(fkeys, ch);
    const url = isShare
      ? `/api/s/${encodeURIComponent(state.shareMode.shareId)}/chunks/${enc.ctHashHex}`
      : `/api/relay/chunks/${enc.ctHashHex}?vault_id=${encodeURIComponent(state.vaultKeys.vaultIdHex)}`;
    const r = await fetch(url, {
      method: "PUT",
      credentials: "include",
      headers: { "content-type": "application/octet-stream" },
      body: enc.blob,
    });
    if (!r.ok) throw new Error("Chunk upload failed");
    refs.push({ ct: enc.ctHashHex, pt: enc.ptHashHex, sz: enc.plainSize });
  }
  return {
    path: fileName,
    size: bytes.length,
    mtime_ms: Date.now(),
    mode: 420,
    deleted: false,
    file_hash: computeFileHash(refs),
    chunks: refs,
  };
}

async function persistManifestOwner() {
  state.activeManifest.revision = (state.activeManifest.revision || 0) + 1;
  state.activeManifest.updated_at = Math.floor(Date.now() / 1000);
  state.activeManifest.updated_by = state.user.github_login;

  const { blob, manifestHashHex } = encryptManifest(
    state.activeFolderKeys,
    state.activeFolderId,
    state.activeManifest
  );

  await fetch(
    `/api/relay/chunks/${manifestHashHex}?vault_id=${encodeURIComponent(state.vaultKeys.vaultIdHex)}`,
    { method: "PUT", credentials: "include", body: blob }
  );

  await apiJson(`/api/folders/${encodeURIComponent(state.activeFolderId)}/head`, {
    method: "PUT",
    body: JSON.stringify({
      vault_id: state.vaultKeys.vaultIdHex,
      manifest_hash: manifestHashHex,
      revision: state.activeManifest.revision,
      updated_at: state.activeManifest.updated_at,
      updated_by: state.activeManifest.updated_by,
    }),
  });
}

async function deleteFile(path, isShare) {
  const m = isShare ? state.shareMode.manifest : state.activeManifest;
  const entry = m.files.find((f) => f.path === path);
  if (entry) {
    entry.deleted = true;
    entry.chunks = [];
    entry.mtime_ms = Date.now();
  }
  if (isShare) {
    await persistManifestShareEdit();
    renderShareFiles();
  } else {
    await persistManifestOwner();
    renderOwnerFiles();
  }
}

/* =========================================================================
 * Zero-Knowledge Shared Folder Portal (#share=<id>&k=<FK>)
 * ========================================================================= */
async function openShareView() {
  $("share-section").classList.remove("hidden");
  $("dashboard").classList.add("hidden");
  $("unlock-section").classList.add("hidden");
  $("share-error").classList.add("hidden");

  const { shareId, folderKeys } = state.shareMode;
  const res = await apiJson(`/api/s/${encodeURIComponent(shareId)}`);
  if (res.status === 401 && res.data.requires_auth) {
    showAuthPanel(
      "Authentication Required for Shared Folder",
      `This shared folder is restricted by ${res.data.audience_type}. Sign in below — your URL #k= decryption key stays in your browser.`
    );
    return;
  }
  if (!res.ok) {
    $("share-error").textContent = res.data.error || "Unable to open shared folder";
    $("share-error").classList.remove("hidden");
    return;
  }

  const info = res.data;
  state.shareMode.info = info;
  $("share-heading").textContent = `Shared Folder: ${info.folder_id}`;
  $("share-meta").textContent = `Access: ${info.audience_type} • Decrypted strictly client-side via #k= fragment`;
  $("share-perm-badge").textContent =
    info.permission === "view" ? "View Only" : info.permission === "drop" ? "File Drop-Box" : "Can Edit";

  if (info.permission === "drop") {
    $("share-drop-zone").classList.remove("hidden");
    $("share-files-wrap").classList.add("hidden");
    return;
  }

  $("share-drop-zone").classList.add("hidden");
  $("share-files-wrap").classList.remove("hidden");
  $("share-edit-toolbar").classList.toggle("hidden", info.permission !== "edit");

  if (!info.head) {
    state.shareMode.manifest = {
      v: 1,
      folder_id: info.folder_id,
      folder_name: info.folder_id,
      revision: 0,
      updated_at: Math.floor(Date.now() / 1000),
      updated_by: "shared",
      files: [],
    };
  } else {
    const mRes = await fetch(
      `/api/s/${encodeURIComponent(shareId)}/chunks/${info.head.manifest_hash}`,
      { credentials: "include" }
    );
    const mBlob = new Uint8Array(await mRes.arrayBuffer());
    try {
      state.shareMode.manifest = decryptManifest(folderKeys, info.folder_id, mBlob);
      $("share-heading").textContent = state.shareMode.manifest.folder_name || info.folder_id;
    } catch (e) {
      $("share-error").textContent = `Invalid #k= key in link: ${e.message}`;
      $("share-error").classList.remove("hidden");
      return;
    }
  }
  renderShareFiles();
}

function renderShareFiles() {
  const tbody = $("share-files-tbody");
  tbody.innerHTML = "";
  const canEdit = state.shareMode.info.permission === "edit";
  const liveFiles = (state.shareMode.manifest?.files || []).filter((f) => !f.deleted);
  if (!liveFiles.length) {
    tbody.innerHTML = `<tr><td colspan="4" class="muted">No files in this shared folder yet.</td></tr>`;
    return;
  }
  for (const f of liveFiles) {
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td><strong>${escapeHtml(f.path)}</strong></td>
      <td>${fmtBytes(f.size)}</td>
      <td>${new Date(f.mtime_ms || 0).toLocaleString()}</td>
      <td class="row">
        <button class="btn btn-sm btn-secondary" data-act="preview">Preview</button>
        <button class="btn btn-sm btn-secondary" data-act="download">Download</button>
        ${canEdit ? `<button class="btn btn-sm btn-danger" data-act="delete">Delete</button>` : ""}
      </td>
    `;
    tr.querySelector('[data-act="preview"]').onclick = () => previewFile(f, true);
    tr.querySelector('[data-act="download"]').onclick = () => downloadFile(f, true);
    const delBtn = tr.querySelector('[data-act="delete"]');
    if (delBtn) delBtn.onclick = () => deleteFile(f.path, true);
    tbody.appendChild(tr);
  }
}

async function persistManifestShareEdit() {
  const { shareId, folderKeys, info, manifest } = state.shareMode;
  manifest.revision = (manifest.revision || 0) + 1;
  manifest.updated_at = Math.floor(Date.now() / 1000);
  const { blob, manifestHashHex } = encryptManifest(folderKeys, info.folder_id, manifest);
  await fetch(`/api/s/${encodeURIComponent(shareId)}/chunks/${manifestHashHex}`, {
    method: "PUT",
    credentials: "include",
    body: blob,
  });
  await apiJson(`/api/s/${encodeURIComponent(shareId)}/head`, {
    method: "PUT",
    body: JSON.stringify({ manifest_hash: manifestHashHex, revision: manifest.revision }),
  });
}

/* =========================================================================
 * Share Modal Management
 * ========================================================================= */
async function loadActiveShares() {
  const res = await apiJson("/api/shares");
  const list = $("active-shares-list");
  list.innerHTML = "";
  const shares = (res.data.shares || []).filter((s) => s.folder_id === state.activeFolderId);
  if (!shares.length) {
    list.innerHTML = `<p class="muted">No active shares for this folder.</p>`;
    return;
  }
  for (const s of shares) {
    const shareUrl = `${window.location.origin}/#share=${encodeURIComponent(s.share_id)}&k=${state.activeFolderKeys.folderKeyB64Url}`;
    const div = document.createElement("div");
    div.className = "share-row";
    div.innerHTML = `
      <div>
        <span class="badge badge-info">${s.permission}</span>
        <span>${s.audience_type}${s.audience_value ? `: ${escapeHtml(s.audience_value)}` : ""}</span>
      </div>
      <div class="row">
        <button class="btn btn-sm btn-secondary" data-act="copy">Copy Link</button>
        <button class="btn btn-sm btn-danger" data-act="revoke">Revoke</button>
      </div>
    `;
    div.querySelector('[data-act="copy"]').onclick = () => navigator.clipboard.writeText(shareUrl);
    div.querySelector('[data-act="revoke"]').onclick = async () => {
      await apiJson(`/api/shares/${encodeURIComponent(s.share_id)}`, { method: "DELETE" });
      await loadActiveShares();
    };
    list.appendChild(div);
  }
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

/* =========================================================================
 * Event Bindings
 * ========================================================================= */
$("btn-dev-login").onclick = async () => {
  const login = $("dev-login").value.trim() || "jcnossen";
  const email = $("dev-email").value.trim() || `${login}@example.com`;
  const res = await apiJson("/auth/dev-login", {
    method: "POST",
    body: JSON.stringify({ login, email }),
  });
  if (res.ok) window.location.reload();
};

$("btn-logout").onclick = async () => {
  await apiJson("/auth/logout", { method: "POST" });
  window.location.reload();
};

$("btn-unlock-vault").onclick = async () => {
  $("unlock-error").classList.add("hidden");
  try {
    unlockWithPhrase($("vault-phrase-input").value);
    await loadDashboard();
  } catch (e) {
    $("unlock-error").textContent = e.message;
    $("unlock-error").classList.remove("hidden");
  }
};

$("btn-generate-vault").onclick = () => {
  const mk = new Uint8Array(32);
  crypto.getRandomValues(mk);
  const phrase = encodePairingPhrase(mk);
  const vk = deriveVaultKeys(mk);
  $("vault-phrase-input").value = phrase;
  $("vault-phrase-input").type = "text";
  $("generated-phrase-box").classList.remove("hidden");
  $("generated-phrase-box").innerHTML = `
    <div><strong>Save this Pairing Phrase safely!</strong></div>
    <div style="margin:6px 0;"><code>${phrase}</code></div>
    <div class="muted">Public Vault ID (safe for Orange Pi storage-node): <code>${vk.vaultIdHex}</code></div>
  `;
};

$("btn-new-folder").onclick = async () => {
  const name = prompt("Folder name (e.g. Documents):");
  if (!name) return;
  const folderId = name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") || `folder-${Date.now()}`;
  state.activeFolderId = folderId;
  state.activeFolderKeys = deriveFolderKeysFromVault(state.vaultKeys, folderId);
  state.activeManifest = {
    v: 1,
    folder_id: folderId,
    folder_name: name,
    revision: 0,
    updated_at: Math.floor(Date.now() / 1000),
    updated_by: state.user.github_login,
    files: [],
  };
  await persistManifestOwner();
  await loadFolders();
  await selectFolder(folderId);
};

$("btn-new-token").onclick = async () => {
  const label = prompt("Device label (e.g. orange-pi-ssd):", "orange-pi");
  if (!label) return;
  const res = await apiJson("/api/tokens", { method: "POST", body: JSON.stringify({ label }) });
  if (res.ok) {
    const box = $("device-token-box");
    box.classList.remove("hidden");
    box.innerHTML = `
      <div><strong>Device Token (${escapeHtml(label)}):</strong></div>
      <code>${escapeHtml(res.data.token)}</code>
      <div class="muted" style="margin-top:6px;">Orange Pi command (zero-knowledge storage node):</div>
      <code>syncbox storage-node --data-dir ./storage --quota 500G --vault-id ${state.vaultKeys.vaultIdHex} --coordinator ${window.location.origin} --token ${escapeHtml(res.data.token)}</code>
    `;
  }
};

$("btn-refresh").onclick = () => loadDashboard();

$("btn-upload-files").onclick = async () => {
  const files = $("file-upload-input").files;
  if (!files.length || !state.activeFolderId) return;
  for (const file of files) {
    const bytes = new Uint8Array(await file.arrayBuffer());
    const entry = await encryptAndUploadBytes(file.name, bytes, false);
    const idx = state.activeManifest.files.findIndex((x) => x.path === entry.path);
    if (idx >= 0) state.activeManifest.files[idx] = entry;
    else state.activeManifest.files.push(entry);
  }
  await persistManifestOwner();
  $("file-upload-input").value = "";
  renderOwnerFiles();
};

$("btn-new-file").onclick = async () => {
  const name = prompt("New file name (e.g. notes.md):");
  if (!name) return;
  const entry = await encryptAndUploadBytes(name, new TextEncoder().encode(""), false);
  state.activeManifest.files.push(entry);
  await persistManifestOwner();
  renderOwnerFiles();
  await previewFile(entry, false);
};

$("btn-save-edit").onclick = async () => {
  const isShare = !!state.shareMode;
  const bytes = new TextEncoder().encode($("preview-editor").value);
  const entry = await encryptAndUploadBytes(state.editingFilePath, bytes, isShare);
  const m = isShare ? state.shareMode.manifest : state.activeManifest;
  const idx = m.files.findIndex((x) => x.path === entry.path);
  if (idx >= 0) m.files[idx] = entry;
  else m.files.push(entry);
  if (isShare) {
    await persistManifestShareEdit();
    renderShareFiles();
  } else {
    await persistManifestOwner();
    renderOwnerFiles();
  }
  $("preview-title").textContent = `${state.editingFilePath} (Saved!)`;
};

$("btn-close-preview").onclick = () => $("preview-card").classList.add("hidden");

/* Share Modal Events */
$("btn-open-share").onclick = async () => {
  $("share-modal-title").textContent = `Share "${state.activeFolderId}" (Zero-Knowledge)`;
  $("created-share-box").classList.add("hidden");
  $("share-modal").classList.remove("hidden");
  await loadActiveShares();
};
$("btn-close-share").onclick = () => $("share-modal").classList.add("hidden");

$("share-audience-type").onchange = () => {
  $("share-audience-val-wrap").classList.toggle("hidden", $("share-audience-type").value === "link");
};

$("btn-create-share").onclick = async () => {
  const res = await apiJson("/api/shares", {
    method: "POST",
    body: JSON.stringify({
      vault_id: state.vaultKeys.vaultIdHex,
      folder_id: state.activeFolderId,
      permission: $("share-perm").value,
      audience_type: $("share-audience-type").value,
      audience_value: $("share-audience-value").value.trim(),
      expires_in_hours: Number($("share-expires").value || "0") || undefined,
    }),
  });
  if (!res.ok) {
    alert(res.data.error || "Failed to create share");
    return;
  }
  /* Construct zero-knowledge link client-side — #k= is NEVER sent to Cloudflare! */
  const fullUrl = `${window.location.origin}/#share=${encodeURIComponent(res.data.share_id)}&k=${state.activeFolderKeys.folderKeyB64Url}`;
  $("created-share-url").value = fullUrl;
  $("created-share-box").classList.remove("hidden");
  await loadActiveShares();
};

$("btn-copy-share").onclick = () => {
  navigator.clipboard.writeText($("created-share-url").value);
  $("btn-copy-share").textContent = "Copied!";
  setTimeout(() => ($("btn-copy-share").textContent = "Copy"), 1500);
};

/* Shared View Actions */
$("btn-share-drop").onclick = async () => {
  const files = $("share-drop-input").files;
  if (!files.length) return;
  const status = $("share-drop-status");
  status.textContent = "Encrypting & uploading...";
  const entries = [];
  for (const file of files) {
    const bytes = new Uint8Array(await file.arrayBuffer());
    entries.push(await encryptAndUploadBytes(file.name, bytes, true));
  }
  const { shareId, folderKeys, info } = state.shareMode;
  const dropManifest = {
    v: 1,
    folder_id: info.folder_id,
    folder_name: info.folder_id,
    revision: 1,
    updated_at: Math.floor(Date.now() / 1000),
    updated_by: state.user ? state.user.github_login : "drop-guest",
    files: entries,
  };
  const { blob, manifestHashHex } = encryptManifest(folderKeys, info.folder_id, dropManifest);
  await fetch(`/api/s/${encodeURIComponent(shareId)}/chunks/${manifestHashHex}`, {
    method: "PUT",
    credentials: "include",
    body: blob,
  });
  await apiJson(`/api/s/${encodeURIComponent(shareId)}/drops`, {
    method: "POST",
    body: JSON.stringify({ manifest_hash: manifestHashHex }),
  });
  $("share-drop-input").value = "";
  status.textContent = `Encrypted and dropped ${entries.length} file(s)! Only the folder owner can decrypt them.`;
};

$("btn-share-upload").onclick = async () => {
  const files = $("share-upload-input").files;
  if (!files.length) return;
  for (const file of files) {
    const bytes = new Uint8Array(await file.arrayBuffer());
    const entry = await encryptAndUploadBytes(file.name, bytes, true);
    const idx = state.shareMode.manifest.files.findIndex((x) => x.path === entry.path);
    if (idx >= 0) state.shareMode.manifest.files[idx] = entry;
    else state.shareMode.manifest.files.push(entry);
  }
  await persistManifestShareEdit();
  $("share-upload-input").value = "";
  renderShareFiles();
};

$("btn-share-new-note").onclick = async () => {
  const name = prompt("New file name (e.g. feedback.txt):");
  if (!name) return;
  const entry = await encryptAndUploadBytes(name, new TextEncoder().encode(""), true);
  state.shareMode.manifest.files.push(entry);
  await persistManifestShareEdit();
  renderShareFiles();
  await previewFile(entry, true);
};

window.addEventListener("hashchange", () => window.location.reload());
init();
