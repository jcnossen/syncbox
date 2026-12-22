import { SyncHub } from "./hub";

export { SyncHub };

export interface Env {
  DB: D1Database;
  SYNC_HUB: DurableObjectNamespace;
  ASSETS?: Fetcher;
  GITHUB_CLIENT_ID?: string;
  GITHUB_CLIENT_SECRET?: string;
  SESSION_SECRET?: string;
  DEV_AUTH?: string;
}

interface UserRow {
  id: string;
  github_id: string | null;
  github_login: string;
  email: string | null;
  avatar_url: string | null;
}

interface ShareRow {
  share_id: string;
  owner_user_id: string;
  vault_id: string;
  folder_id: string;
  permission: "view" | "drop" | "edit";
  audience_type: "link" | "github" | "email";
  audience_value: string;
  created_at: number;
  expires_at: number | null;
  revoked: number;
}

const HEX64_RE = /^[0-9a-f]{64}$/;

function json(data: unknown, status = 200, extraHeaders: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      ...extraHeaders,
    },
  });
}

function nowSec(): number {
  return Math.floor(Date.now() / 1000);
}

function randomToken(bytes = 24): string {
  const arr = new Uint8Array(bytes);
  crypto.getRandomValues(arr);
  return btoa(String.fromCharCode(...arr))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function parseCookie(header: string | null, name: string): string | null {
  if (!header) return null;
  for (const part of header.split(";")) {
    const [k, ...rest] = part.trim().split("=");
    if (k === name) return decodeURIComponent(rest.join("="));
  }
  return null;
}

async function getAuthedUser(request: Request, env: Env): Promise<UserRow | null> {
  const auth = request.headers.get("Authorization");
  if (auth && auth.startsWith("Bearer ")) {
    const token = auth.slice(7).trim();
    const row = await env.DB.prepare(
      `SELECT u.id, u.github_id, u.github_login, u.email, u.avatar_url
       FROM api_tokens t JOIN users u ON u.id = t.user_id
       WHERE t.token = ?`
    )
      .bind(token)
      .first<UserRow>();
    if (row) return row;

    // Also allow session token in Bearer header for CLI/tests
    const srow = await env.DB.prepare(
      `SELECT u.id, u.github_id, u.github_login, u.email, u.avatar_url
       FROM sessions s JOIN users u ON u.id = s.user_id
       WHERE s.token = ? AND s.expires_at > ?`
    )
      .bind(token, nowSec())
      .first<UserRow>();
    if (srow) return srow;
  }

  const cookieTok = parseCookie(request.headers.get("Cookie"), "sbx_session");
  if (cookieTok) {
    const row = await env.DB.prepare(
      `SELECT u.id, u.github_id, u.github_login, u.email, u.avatar_url
       FROM sessions s JOIN users u ON u.id = s.user_id
       WHERE s.token = ? AND s.expires_at > ?`
    )
      .bind(cookieTok, nowSec())
      .first<UserRow>();
    if (row) return row;
  }

  // In local dev mode, allow unauthenticated C daemon testing with a default dev user
  if (env.DEV_AUTH === "true" && auth === "Bearer dev-token") {
    return await ensureDevUser(env, "localdev", "localdev@syncbox.local");
  }

  return null;
}

async function ensureDevUser(env: Env, login: string, email: string): Promise<UserRow> {
  const cleanLogin = login.trim().toLowerCase().replace(/[^a-z0-9_-]/g, "") || "localdev";
  const cleanEmail = (email || `${cleanLogin}@syncbox.local`).trim().toLowerCase();
  const existing = await env.DB.prepare(
    `SELECT id, github_id, github_login, email, avatar_url FROM users WHERE github_login = ?`
  )
    .bind(cleanLogin)
    .first<UserRow>();
  if (existing) {
    if (cleanEmail && existing.email !== cleanEmail) {
      await env.DB.prepare(`UPDATE users SET email = ? WHERE id = ?`).bind(cleanEmail, existing.id).run();
      existing.email = cleanEmail;
    }
    return existing;
  }

  const id = `usr_${randomToken(12)}`;
  await env.DB.prepare(
    `INSERT INTO users(id, github_id, github_login, email, avatar_url, created_at)
     VALUES(?, ?, ?, ?, ?, ?)`
  )
    .bind(id, `dev_${cleanLogin}`, cleanLogin, cleanEmail, "", nowSec())
    .run();
  return { id, github_id: `dev_${cleanLogin}`, github_login: cleanLogin, email: cleanEmail, avatar_url: "" };
}

async function createSession(env: Env, userId: string): Promise<string> {
  const token = randomToken(32);
  const expiresAt = nowSec() + 60 * 60 * 24 * 30;
  await env.DB.prepare(`INSERT INTO sessions(token, user_id, expires_at) VALUES(?, ?, ?)`)
    .bind(token, userId, expiresAt)
    .run();
  return token;
}

function sessionCookie(token: string, secure: boolean): string {
  return `sbx_session=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${60 * 60 * 24 * 30}${secure ? "; Secure" : ""}`;
}

async function validateShareAccess(
  env: Env,
  shareId: string,
  user: UserRow | null
): Promise<{ share?: ShareRow; error?: Response }> {
  const share = await env.DB.prepare(`SELECT * FROM folder_shares WHERE share_id = ?`)
    .bind(shareId)
    .first<ShareRow>();

  if (!share || share.revoked) {
    return { error: json({ error: "Share link not found or revoked" }, 404) };
  }
  if (share.expires_at && share.expires_at < nowSec()) {
    return { error: json({ error: "Share link has expired" }, 410) };
  }

  if (share.audience_type === "github") {
    if (!user) {
      return {
        error: json(
          {
            error: "Sign in with GitHub required for this shared folder",
            requires_auth: true,
            audience_type: "github",
          },
          401
        ),
      };
    }
    if (
      user.id !== share.owner_user_id &&
      user.github_login.toLowerCase() !== share.audience_value.toLowerCase()
    ) {
      return { error: json({ error: `This share is restricted to GitHub user @${share.audience_value}` }, 403) };
    }
  } else if (share.audience_type === "email") {
    if (!user) {
      return {
        error: json(
          {
            error: "Sign in required to verify email access for this shared folder",
            requires_auth: true,
            audience_type: "email",
          },
          401
        ),
      };
    }
    if (
      user.id !== share.owner_user_id &&
      (user.email || "").toLowerCase() !== share.audience_value.toLowerCase()
    ) {
      return { error: json({ error: `This share is restricted to ${share.audience_value}` }, 403) };
    }
  }

  return { share };
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;
    const isHttps = url.protocol === "https:";

    try {
      /* ======================== AUTH (GitHub OAuth + Local Dev) ======================== */

      if (path === "/auth/github" && request.method === "GET") {
        if (!env.GITHUB_CLIENT_ID) {
          return json(
            { error: "GITHUB_CLIENT_ID not configured. Use local Dev Sign-In or set wrangler secrets." },
            501
          );
        }
        const redirectUri = `${url.origin}/auth/github/callback`;
        const state = randomToken(16);
        const ghUrl =
          `https://github.com/login/oauth/authorize?client_id=${encodeURIComponent(env.GITHUB_CLIENT_ID)}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}` +
          `&scope=${encodeURIComponent("read:user user:email")}` +
          `&state=${encodeURIComponent(state)}`;
        return Response.redirect(ghUrl, 302);
      }

      if (path === "/auth/github/callback" && request.method === "GET") {
        const code = url.searchParams.get("code");
        if (!code || !env.GITHUB_CLIENT_ID || !env.GITHUB_CLIENT_SECRET) {
          return json({ error: "Missing OAuth code or GitHub credentials" }, 400);
        }
        const tokRes = await fetch("https://github.com/login/oauth/access_token", {
          method: "POST",
          headers: { Accept: "application/json", "Content-Type": "application/json" },
          body: JSON.stringify({
            client_id: env.GITHUB_CLIENT_ID,
            client_secret: env.GITHUB_CLIENT_SECRET,
            code,
          }),
        });
        const tokJson = (await tokRes.json()) as { access_token?: string };
        if (!tokJson.access_token) {
          return json({ error: "GitHub OAuth token exchange failed" }, 401);
        }

        const uRes = await fetch("https://api.github.com/user", {
          headers: {
            Authorization: `Bearer ${tokJson.access_token}`,
            "User-Agent": "syncbox-coordinator",
          },
        });
        const ghUser = (await uRes.json()) as {
          id: number;
          login: string;
          email?: string;
          avatar_url?: string;
        };

        let email = ghUser.email || "";
        if (!email) {
          const eRes = await fetch("https://api.github.com/user/emails", {
            headers: {
              Authorization: `Bearer ${tokJson.access_token}`,
              "User-Agent": "syncbox-coordinator",
            },
          });
          if (eRes.ok) {
            const emails = (await eRes.json()) as Array<{ email: string; primary: boolean; verified: boolean }>;
            const primary = emails.find((e) => e.primary && e.verified) || emails.find((e) => e.verified);
            if (primary) email = primary.email;
          }
        }

        const existing = await env.DB.prepare(`SELECT id FROM users WHERE github_id = ?`)
          .bind(String(ghUser.id))
          .first<{ id: string }>();

        let userId: string;
        if (existing) {
          userId = existing.id;
          await env.DB.prepare(`UPDATE users SET github_login = ?, email = ?, avatar_url = ? WHERE id = ?`)
            .bind(ghUser.login, email, ghUser.avatar_url || "", userId)
            .run();
        } else {
          userId = `usr_${randomToken(12)}`;
          await env.DB.prepare(
            `INSERT INTO users(id, github_id, github_login, email, avatar_url, created_at)
             VALUES(?, ?, ?, ?, ?, ?)`
          )
            .bind(userId, String(ghUser.id), ghUser.login, email, ghUser.avatar_url || "", nowSec())
            .run();
        }

        const sess = await createSession(env, userId);
        return new Response(null, {
          status: 302,
          headers: {
            Location: "/",
            "Set-Cookie": sessionCookie(sess, isHttps),
          },
        });
      }

      if (path === "/auth/dev-login" && request.method === "POST") {
        if (env.DEV_AUTH !== "true") {
          return json({ error: "DEV_AUTH is disabled" }, 403);
        }
        const body = (await request.json().catch(() => ({}))) as { login?: string; email?: string };
        const user = await ensureDevUser(
          env,
          body.login || "localdev",
          body.email || `${body.login || "localdev"}@syncbox.local`
        );
        const sess = await createSession(env, user.id);
        return json(
          { user, session_token: sess },
          200,
          { "Set-Cookie": sessionCookie(sess, isHttps) }
        );
      }

      if (path === "/auth/me" && request.method === "GET") {
        const user = await getAuthedUser(request, env);
        return json({
          authenticated: !!user,
          user,
          github_oauth_enabled: !!env.GITHUB_CLIENT_ID,
          dev_auth_enabled: env.DEV_AUTH === "true",
        });
      }

      if (path === "/auth/logout" && request.method === "POST") {
        const cookieTok = parseCookie(request.headers.get("Cookie"), "sbx_session");
        if (cookieTok) {
          await env.DB.prepare(`DELETE FROM sessions WHERE token = ?`).bind(cookieTok).run();
        }
        return json(
          { ok: true },
          200,
          { "Set-Cookie": `sbx_session=; Path=/; HttpOnly; Max-Age=0` }
        );
      }

      /* ======================== WEBSOCKET SIGNALING & RELAY ======================== */

      if (path === "/ws") {
        const vaultId = url.searchParams.get("vault_id") || "default";
        const hubId = env.SYNC_HUB.idFromName(vaultId);
        const stub = env.SYNC_HUB.get(hubId);
        return stub.fetch(request);
      }

      /* ======================== DEVICE TOKENS & REGISTRY ======================== */

      if (path === "/api/tokens" && request.method === "POST") {
        const user = await getAuthedUser(request, env);
        if (!user) return json({ error: "Unauthorized" }, 401);
        const body = (await request.json().catch(() => ({}))) as { label?: string };
        const token = `sbx_tok_${randomToken(24)}`;
        await env.DB.prepare(`INSERT INTO api_tokens(token, user_id, label, created_at) VALUES(?, ?, ?, ?)`)
          .bind(token, user.id, body.label || "device", nowSec())
          .run();
        return json({ token, label: body.label || "device" }, 201);
      }

      if (path === "/api/devices/heartbeat" && request.method === "POST") {
        const user = await getAuthedUser(request, env);
        if (!user) return json({ error: "Unauthorized" }, 401);
        const b = (await request.json()) as {
          device_id: string;
          name?: string;
          role?: string;
          vault_id?: string;
          lan_ip?: string;
          lan_port?: number;
          public_ip?: string;
          public_port?: number;
          quota_bytes?: number;
          used_bytes?: number;
        };
        if (!b.device_id) return json({ error: "device_id required" }, 400);

        const now = nowSec();
        await env.DB.prepare(
          `INSERT INTO devices(device_id, user_id, vault_id, name, role, lan_ip, lan_port, public_ip, public_port, quota_bytes, used_bytes, last_seen)
           VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(device_id) DO UPDATE SET
             vault_id=excluded.vault_id, name=excluded.name, role=excluded.role,
             lan_ip=excluded.lan_ip, lan_port=excluded.lan_port,
             public_ip=excluded.public_ip, public_port=excluded.public_port,
             quota_bytes=excluded.quota_bytes, used_bytes=excluded.used_bytes,
             last_seen=excluded.last_seen`
        )
          .bind(
            b.device_id,
            user.id,
            b.vault_id || "",
            b.name || b.device_id,
            b.role || "client",
            b.lan_ip || "",
            b.lan_port || 0,
            b.public_ip || "",
            b.public_port || 0,
            b.quota_bytes || 0,
            b.used_bytes || 0,
            now
          )
          .run();

        const peers = await env.DB.prepare(
          `SELECT device_id, name, role, lan_ip, lan_port, public_ip, public_port, quota_bytes, used_bytes, last_seen
           FROM devices WHERE user_id = ? AND last_seen > ?`
        )
          .bind(user.id, now - 300)
          .all();

        return json({ ok: true, peers: peers.results || [] });
      }

      if (path === "/api/devices" && request.method === "GET") {
        const user = await getAuthedUser(request, env);
        if (!user) return json({ error: "Unauthorized" }, 401);
        const rows = await env.DB.prepare(
          `SELECT device_id, vault_id, name, role, lan_ip, lan_port, public_ip, public_port, quota_bytes, used_bytes, last_seen
           FROM devices WHERE user_id = ? ORDER BY last_seen DESC`
        )
          .bind(user.id)
          .all();
        return json({ devices: rows.results || [], now: nowSec() });
      }

      /* ======================== FOLDER HEADS & ENCRYPTED RELAY ======================== */

      if (path === "/api/folders" && request.method === "GET") {
        const user = await getAuthedUser(request, env);
        if (!user) return json({ error: "Unauthorized" }, 401);
        const vaultId = url.searchParams.get("vault_id") || "";
        const rows = vaultId
          ? await env.DB.prepare(
              `SELECT vault_id, folder_id, manifest_hash, revision, updated_at, updated_by
               FROM folder_heads WHERE user_id = ? AND vault_id = ? ORDER BY updated_at DESC`
            )
              .bind(user.id, vaultId)
              .all()
          : await env.DB.prepare(
              `SELECT vault_id, folder_id, manifest_hash, revision, updated_at, updated_by
               FROM folder_heads WHERE user_id = ? ORDER BY updated_at DESC`
            )
              .bind(user.id)
              .all();
        return json({ folders: rows.results || [] });
      }

      const folderHeadMatch = path.match(/^\/api\/folders\/([^/]+)\/head$/);
      if (folderHeadMatch) {
        const user = await getAuthedUser(request, env);
        if (!user) return json({ error: "Unauthorized" }, 401);
        const folderId = decodeURIComponent(folderHeadMatch[1]);

        if (request.method === "GET") {
          const vaultId = url.searchParams.get("vault_id") || "";
          const row = await env.DB.prepare(
            `SELECT vault_id, folder_id, manifest_hash, revision, updated_at, updated_by
             FROM folder_heads WHERE user_id = ? AND folder_id = ? AND (? = '' OR vault_id = ?)
             ORDER BY revision DESC LIMIT 1`
          )
            .bind(user.id, folderId, vaultId, vaultId)
            .first();
          if (!row) return json({ error: "Folder head not found" }, 404);
          return json(row);
        }

        if (request.method === "PUT") {
          const b = (await request.json()) as {
            vault_id?: string;
            manifest_hash: string;
            revision: number;
            updated_at?: number;
            updated_by?: string;
          };
          if (!b.manifest_hash || !HEX64_RE.test(b.manifest_hash)) {
            return json({ error: "Invalid manifest_hash" }, 400);
          }
          const vaultId = b.vault_id || "default";
          await env.DB.prepare(
            `INSERT INTO folder_heads(vault_id, folder_id, user_id, manifest_hash, revision, updated_at, updated_by)
             VALUES(?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(vault_id, folder_id) DO UPDATE SET
               manifest_hash=excluded.manifest_hash,
               revision=excluded.revision,
               updated_at=excluded.updated_at,
               updated_by=excluded.updated_by
             WHERE excluded.revision >= folder_heads.revision`
          )
            .bind(vaultId, folderId, user.id, b.manifest_hash, b.revision || 1, b.updated_at || nowSec(), b.updated_by || user.github_login)
            .run();
          return json({ ok: true, folder_id: folderId, manifest_hash: b.manifest_hash, revision: b.revision || 1 });
        }
      }

      const relayChunkMatch = path.match(/^\/api\/relay\/chunks\/([0-9a-f]{64})$/);
      if (relayChunkMatch) {
        const user = await getAuthedUser(request, env);
        if (!user) return json({ error: "Unauthorized" }, 401);
        const ctHash = relayChunkMatch[1];
        const vaultId = url.searchParams.get("vault_id") || "default";

        if (request.method === "PUT") {
          const bytes = new Uint8Array(await request.arrayBuffer());
          if (bytes.byteLength > 2 * 1024 * 1024) {
            return json({ error: "Chunk exceeds 2 MiB limit" }, 413);
          }
          await env.DB.prepare(
            `INSERT OR IGNORE INTO relay_chunks(vault_id, ct_hash, size, data, created_at)
             VALUES(?, ?, ?, ?, ?)`
          )
            .bind(vaultId, ctHash, bytes.byteLength, bytes, nowSec())
            .run();
          return json({ ok: true, ct_hash: ctHash, size: bytes.byteLength });
        }

        if (request.method === "GET") {
          const row = await env.DB.prepare(
            `SELECT data FROM relay_chunks WHERE ct_hash = ? AND (? = 'default' OR vault_id = ?) LIMIT 1`
          )
            .bind(ctHash, vaultId, vaultId)
            .first<{ data: ArrayBuffer | number[] }>();
          if (!row) return json({ error: "Chunk not found" }, 404);
          const body = row.data instanceof ArrayBuffer ? row.data : new Uint8Array(row.data);
          return new Response(body, {
            headers: { "content-type": "application/octet-stream", "cache-control": "public, max-age=31536000, immutable" },
          });
        }
      }

      /* ======================== ZERO-KNOWLEDGE FOLDER SHARING ======================== */

      if (path === "/api/shares" && request.method === "POST") {
        const user = await getAuthedUser(request, env);
        if (!user) return json({ error: "Unauthorized" }, 401);
        const b = (await request.json()) as {
          vault_id: string;
          folder_id: string;
          permission: "view" | "drop" | "edit";
          audience_type: "link" | "github" | "email";
          audience_value?: string;
          expires_in_hours?: number;
        };
        if (!b.folder_id || !b.vault_id) return json({ error: "vault_id and folder_id required" }, 400);
        if (!["view", "drop", "edit"].includes(b.permission)) return json({ error: "Invalid permission" }, 400);
        if (!["link", "github", "email"].includes(b.audience_type)) return json({ error: "Invalid audience_type" }, 400);
        if (b.audience_type !== "link" && !(b.audience_value || "").trim()) {
          return json({ error: "audience_value required for github/email share" }, 400);
        }

        const shareId = randomToken(12);
        const now = nowSec();
        const expiresAt = b.expires_in_hours && b.expires_in_hours > 0 ? now + Math.floor(b.expires_in_hours * 3600) : null;

        await env.DB.prepare(
          `INSERT INTO folder_shares(share_id, owner_user_id, vault_id, folder_id, permission, audience_type, audience_value, created_at, expires_at, revoked)
           VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, 0)`
        )
          .bind(
            shareId,
            user.id,
            b.vault_id,
            b.folder_id,
            b.permission,
            b.audience_type,
            (b.audience_value || "").trim(),
            now,
            expiresAt
          )
          .run();

        /* Notice: server returns only share_id. Browser appends #share=<share_id>&k=<FK> client-side! */
        return json(
          {
            share_id: shareId,
            folder_id: b.folder_id,
            permission: b.permission,
            audience_type: b.audience_type,
            audience_value: (b.audience_value || "").trim(),
            expires_at: expiresAt,
          },
          201
        );
      }

      if (path === "/api/shares" && request.method === "GET") {
        const user = await getAuthedUser(request, env);
        if (!user) return json({ error: "Unauthorized" }, 401);
        const rows = await env.DB.prepare(
          `SELECT share_id, vault_id, folder_id, permission, audience_type, audience_value, created_at, expires_at, revoked
           FROM folder_shares WHERE owner_user_id = ? AND revoked = 0 ORDER BY created_at DESC`
        )
          .bind(user.id)
          .all();
        return json({ shares: rows.results || [] });
      }

      const shareDelMatch = path.match(/^\/api\/shares\/([^/]+)$/);
      if (shareDelMatch && request.method === "DELETE") {
        const user = await getAuthedUser(request, env);
        if (!user) return json({ error: "Unauthorized" }, 401);
        const shareId = decodeURIComponent(shareDelMatch[1]);
        await env.DB.prepare(`UPDATE folder_shares SET revoked = 1 WHERE share_id = ? AND owner_user_id = ?`)
          .bind(shareId, user.id)
          .run();
        return json({ ok: true, revoked: shareId });
      }

      /* Owner lists pending encrypted file drops submitted to their folder */
      const ownerDropsMatch = path.match(/^\/api\/folders\/([^/]+)\/drops$/);
      if (ownerDropsMatch && request.method === "GET") {
        const user = await getAuthedUser(request, env);
        if (!user) return json({ error: "Unauthorized" }, 401);
        const folderId = decodeURIComponent(ownerDropsMatch[1]);
        const rows = await env.DB.prepare(
          `SELECT d.drop_id, d.share_id, d.vault_id, d.folder_id, d.manifest_hash, d.dropped_by, d.created_at, d.merged
           FROM share_drops d JOIN folder_shares s ON s.share_id = d.share_id
           WHERE s.owner_user_id = ? AND d.folder_id = ? AND d.merged = 0
           ORDER BY d.created_at DESC`
        )
          .bind(user.id, folderId)
          .all();
        return json({ drops: rows.results || [] });
      }

      const markDropMergedMatch = path.match(/^\/api\/drops\/([^/]+)\/merged$/);
      if (markDropMergedMatch && request.method === "POST") {
        const user = await getAuthedUser(request, env);
        if (!user) return json({ error: "Unauthorized" }, 401);
        const dropId = decodeURIComponent(markDropMergedMatch[1]);
        await env.DB.prepare(
          `UPDATE share_drops SET merged = 1
           WHERE drop_id = ? AND share_id IN (SELECT share_id FROM folder_shares WHERE owner_user_id = ?)`
        )
          .bind(dropId, user.id)
          .run();
        return json({ ok: true });
      }

      /* ---------------- Shared Folder Public/Invited Visitor Endpoints (/api/s/:share_id) ---------------- */

      const visitorInfoMatch = path.match(/^\/api\/s\/([^/]+)$/);
      if (visitorInfoMatch && request.method === "GET") {
        const shareId = decodeURIComponent(visitorInfoMatch[1]);
        const user = await getAuthedUser(request, env);
        const check = await validateShareAccess(env, shareId, user);
        if (check.error) return check.error;
        const share = check.share!;

        /* Crucial Zero-Knowledge Drop-Box Rule:
         * For permission === "drop", do NOT return the folder's existing manifest_hash!
         * Droppers can only submit encrypted files; they cannot see existing folder contents. */
        let head: Record<string, unknown> | null = null;
        if (share.permission === "view" || share.permission === "edit") {
          head = await env.DB.prepare(
            `SELECT manifest_hash, revision, updated_at, updated_by
             FROM folder_heads WHERE vault_id = ? AND folder_id = ?`
          )
            .bind(share.vault_id, share.folder_id)
            .first();
        }

        return json({
          share_id: share.share_id,
          folder_id: share.folder_id,
          permission: share.permission,
          audience_type: share.audience_type,
          expires_at: share.expires_at,
          head,
        });
      }

      const visitorChunkMatch = path.match(/^\/api\/s\/([^/]+)\/chunks\/([0-9a-f]{64})$/);
      if (visitorChunkMatch) {
        const shareId = decodeURIComponent(visitorChunkMatch[1]);
        const ctHash = visitorChunkMatch[2];
        const user = await getAuthedUser(request, env);
        const check = await validateShareAccess(env, shareId, user);
        if (check.error) return check.error;
        const share = check.share!;

        if (request.method === "GET") {
          if (share.permission === "drop") {
            return json({ error: "Reading chunks is not allowed on a drop-only link" }, 403);
          }
          const row = await env.DB.prepare(
            `SELECT data FROM relay_chunks WHERE vault_id = ? AND ct_hash = ?`
          )
            .bind(share.vault_id, ctHash)
            .first<{ data: ArrayBuffer | number[] }>();
          if (!row) return json({ error: "Chunk not found" }, 404);
          const body = row.data instanceof ArrayBuffer ? row.data : new Uint8Array(row.data);
          return new Response(body, { headers: { "content-type": "application/octet-stream" } });
        }

        if (request.method === "PUT") {
          if (share.permission === "view") {
            return json({ error: "Uploading is not allowed on a view-only link" }, 403);
          }
          const bytes = new Uint8Array(await request.arrayBuffer());
          if (bytes.byteLength > 2 * 1024 * 1024) {
            return json({ error: "Chunk exceeds 2 MiB limit" }, 413);
          }
          await env.DB.prepare(
            `INSERT OR IGNORE INTO relay_chunks(vault_id, ct_hash, size, data, created_at)
             VALUES(?, ?, ?, ?, ?)`
          )
            .bind(share.vault_id, ctHash, bytes.byteLength, bytes, nowSec())
            .run();
          return json({ ok: true, ct_hash: ctHash });
        }
      }

      const visitorHeadMatch = path.match(/^\/api\/s\/([^/]+)\/head$/);
      if (visitorHeadMatch && request.method === "PUT") {
        const shareId = decodeURIComponent(visitorHeadMatch[1]);
        const user = await getAuthedUser(request, env);
        const check = await validateShareAccess(env, shareId, user);
        if (check.error) return check.error;
        const share = check.share!;

        if (share.permission !== "edit") {
          return json({ error: "Modifying folder manifest requires edit permission" }, 403);
        }

        const b = (await request.json()) as { manifest_hash: string; revision: number };
        if (!b.manifest_hash || !HEX64_RE.test(b.manifest_hash)) {
          return json({ error: "Invalid manifest_hash" }, 400);
        }

        await env.DB.prepare(
          `INSERT INTO folder_heads(vault_id, folder_id, user_id, manifest_hash, revision, updated_at, updated_by)
           VALUES(?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(vault_id, folder_id) DO UPDATE SET
             manifest_hash=excluded.manifest_hash,
             revision=excluded.revision,
             updated_at=excluded.updated_at,
             updated_by=excluded.updated_by
           WHERE excluded.revision >= folder_heads.revision`
        )
          .bind(
            share.vault_id,
            share.folder_id,
            share.owner_user_id,
            b.manifest_hash,
            b.revision || 1,
            nowSec(),
            user ? `@${user.github_login}` : `share:${share.share_id.slice(0, 6)}`
          )
          .run();

        return json({ ok: true, manifest_hash: b.manifest_hash, revision: b.revision || 1 });
      }

      const visitorDropMatch = path.match(/^\/api\/s\/([^/]+)\/drops$/);
      if (visitorDropMatch && request.method === "POST") {
        const shareId = decodeURIComponent(visitorDropMatch[1]);
        const user = await getAuthedUser(request, env);
        const check = await validateShareAccess(env, shareId, user);
        if (check.error) return check.error;
        const share = check.share!;

        if (share.permission === "view") {
          return json({ error: "Dropping files is not allowed on a view-only link" }, 403);
        }

        const b = (await request.json()) as { manifest_hash: string; label?: string };
        if (!b.manifest_hash || !HEX64_RE.test(b.manifest_hash)) {
          return json({ error: "Invalid drop manifest_hash" }, 400);
        }

        const dropId = `drp_${randomToken(10)}`;
        await env.DB.prepare(
          `INSERT INTO share_drops(drop_id, share_id, vault_id, folder_id, manifest_hash, dropped_by, created_at, merged)
           VALUES(?, ?, ?, ?, ?, ?, ?, 0)`
        )
          .bind(
            dropId,
            share.share_id,
            share.vault_id,
            share.folder_id,
            b.manifest_hash,
            user ? `@${user.github_login}` : b.label || "link-guest",
            nowSec()
          )
          .run();

        return json({ ok: true, drop_id: dropId }, 201);
      }

      /* ======================== STATIC ZERO-KNOWLEDGE WEB VIEWER ======================== */

      if (env.ASSETS) {
        return env.ASSETS.fetch(request);
      }
      return json({ service: "syncbox-coordinator", status: "ok" });
    } catch (err) {
      return json({ error: err instanceof Error ? err.message : "Internal server error" }, 500);
    }
  },
};
