import { DurableObject } from "cloudflare:workers";

export interface PeerSocketMeta {
  device_id: string;
  name: string;
  role: string;
  lan_ip: string;
  lan_port: number;
  public_ip: string;
  public_port: number;
}

/**
 * SyncHub Durable Object
 *
 * One instance per vault/user coordinates:
 *  1) Live WebSocket presence for connected devices & Web Viewers
 *  2) Simultaneous UDP Hole-Punch signaling (punch_request -> punch_start to both NAT peers)
 *  3) End-to-end encrypted relay forwarding for chunks/manifests when direct UDP is blocked
 */
export class SyncHub extends DurableObject {
  private peers = new Map<WebSocket, PeerSocketMeta>();

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (request.headers.get("Upgrade") !== "websocket") {
      return new Response(
        JSON.stringify({
          online: Array.from(this.peers.values()),
        }),
        { headers: { "content-type": "application/json" } }
      );
    }

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);

    const meta: PeerSocketMeta = {
      device_id: url.searchParams.get("device_id") || `web-${crypto.randomUUID().slice(0, 8)}`,
      name: url.searchParams.get("name") || "web-viewer",
      role: url.searchParams.get("role") || "web",
      lan_ip: url.searchParams.get("lan_ip") || "",
      lan_port: Number(url.searchParams.get("lan_port") || "0"),
      public_ip: url.searchParams.get("public_ip") || "",
      public_port: Number(url.searchParams.get("public_port") || "0"),
    };

    server.accept();
    this.peers.set(server, meta);

    server.addEventListener("message", (evt) => {
      this.onMessage(server, evt.data);
    });
    server.addEventListener("close", () => {
      this.peers.delete(server);
      this.broadcastPresence();
    });
    server.addEventListener("error", () => {
      this.peers.delete(server);
      this.broadcastPresence();
    });

    this.broadcastPresence();
    return new Response(null, { status: 101, webSocket: client });
  }

  private broadcastPresence(): void {
    const msg = JSON.stringify({
      type: "presence",
      peers: Array.from(this.peers.values()),
    });
    for (const ws of this.peers.keys()) {
      try {
        ws.send(msg);
      } catch {
        // ignore broken socket
      }
    }
  }

  private findByDeviceId(deviceId: string): [WebSocket, PeerSocketMeta] | null {
    for (const entry of this.peers.entries()) {
      if (entry[1].device_id === deviceId) return entry;
    }
    return null;
  }

  private onMessage(sender: WebSocket, raw: string | ArrayBuffer): void {
    if (typeof raw !== "string") return;
    let msg: Record<string, unknown>;
    try {
      msg = JSON.parse(raw);
    } catch {
      return;
    }
    const senderMeta = this.peers.get(sender);
    if (!senderMeta) return;

    switch (msg.type) {
      case "endpoint_update": {
        if (typeof msg.lan_ip === "string") senderMeta.lan_ip = msg.lan_ip;
        if (typeof msg.lan_port === "number") senderMeta.lan_port = msg.lan_port;
        if (typeof msg.public_ip === "string") senderMeta.public_ip = msg.public_ip;
        if (typeof msg.public_port === "number") senderMeta.public_port = msg.public_port;
        this.broadcastPresence();
        break;
      }

      case "punch_request": {
        /* Coordinate simultaneous UDP hole-punching between sender and target_device_id */
        const targetId = String(msg.target_device_id || "");
        const target = this.findByDeviceId(targetId);
        if (!target) {
          sender.send(
            JSON.stringify({
              type: "punch_error",
              target_device_id: targetId,
              error: "target offline",
            })
          );
          return;
        }
        const [targetWs, targetMeta] = target;
        const startAt = Date.now() + 100;
        sender.send(
          JSON.stringify({
            type: "punch_start",
            peer: targetMeta,
            start_at_ms: startAt,
          })
        );
        targetWs.send(
          JSON.stringify({
            type: "punch_start",
            peer: senderMeta,
            start_at_ms: startAt,
          })
        );
        break;
      }

      case "relay_chunk_get":
      case "relay_chunk_data":
      case "relay_head_update": {
        /* Opaque end-to-end encrypted relay frame — forward to target or broadcast */
        const targetId = typeof msg.target_device_id === "string" ? msg.target_device_id : "";
        const forwarded = JSON.stringify({
          ...msg,
          from_device_id: senderMeta.device_id,
        });
        if (targetId) {
          const target = this.findByDeviceId(targetId);
          if (target) {
            try {
              target[0].send(forwarded);
            } catch {
              // ignore
            }
          }
        } else {
          for (const [ws] of this.peers.entries()) {
            if (ws !== sender) {
              try {
                ws.send(forwarded);
              } catch {
                // ignore
              }
            }
          }
        }
        break;
      }
    }
  }
}
