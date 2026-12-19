// Kalimon Meet (free edition) — Worker + Durable Object signaling for P2P WebRTC
import { DurableObject } from "cloudflare:workers";

const MAX_PEERS = 5;
const enc = new TextEncoder();
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");

const json = (obj, status = 200) =>
  new Response(JSON.stringify(obj), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" },
  });

async function hmac(env, text) {
  const key = await crypto.subtle.importKey(
    "raw", enc.encode(env.ROOM_SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
  );
  return hex(await crypto.subtle.sign("HMAC", key, enc.encode(text))).slice(0, 16);
}

async function safeEqual(a, b) {
  const [x, y] = await Promise.all([a, b].map((s) => crypto.subtle.digest("SHA-256", enc.encode(String(s)))));
  const xa = new Uint8Array(x), ya = new Uint8Array(y);
  let d = 0;
  for (let i = 0; i < xa.length; i++) d |= xa[i] ^ ya[i];
  return d === 0;
}

// Meeting code = <12 hex>-<16 hex signature>. Only the Worker can mint valid codes.
async function parseCode(env, code) {
  const m = /^([0-9a-f]{12})-([0-9a-f]{16})$/.exec(String(code || ""));
  if (!m) return null;
  return (await safeEqual(m[2], await hmac(env, m[1]))) ? m[1] : null;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/api/create" && request.method === "POST") {
      const body = await request.json().catch(() => ({}));
      if (!(await safeEqual(body.password ?? "", env.CREATE_PASSWORD))) return json({ error: "unauthorized" }, 401);
      const id = hex(crypto.getRandomValues(new Uint8Array(6)));
      return json({ code: `${id}-${await hmac(env, id)}` });
    }

    if (url.pathname === "/api/ice") {
      const iceServers = [{ urls: ["stun:stun.cloudflare.com:3478", "stun:stun.l.google.com:19302"] }];
      if (env.TURN_URL) iceServers.push({ urls: env.TURN_URL, username: env.TURN_USER, credential: env.TURN_PASS });
      return json({ iceServers });
    }

    if (url.pathname === "/ws") {
      if (request.headers.get("Upgrade") !== "websocket") return new Response("Expected WebSocket", { status: 426 });
      const id = await parseCode(env, url.searchParams.get("code"));
      if (!id) return new Response("Invalid code", { status: 400 });
      return env.ROOM.get(env.ROOM.idFromName(id)).fetch(request);
    }

    return env.ASSETS.fetch(request);
  },
};

export class Room extends DurableObject {
  async fetch() {
    const [client, server] = Object.values(new WebSocketPair());

    if (this.ctx.getWebSockets().length >= MAX_PEERS) {
      server.accept();
      server.send(JSON.stringify({ type: "full" }));
      server.close(1008, "full");
      return new Response(null, { status: 101, webSocket: client });
    }

    this.ctx.acceptWebSocket(server); // hibernation API: no duration billing while idle
    server.serializeAttachment({ id: crypto.randomUUID().slice(0, 8), name: "" });
    return new Response(null, { status: 101, webSocket: client });
  }

  peers(except) {
    return this.ctx.getWebSockets().filter((s) => s !== except);
  }

  broadcast(except, msg) {
    const text = JSON.stringify(msg);
    for (const s of this.peers(except)) { try { s.send(text); } catch {} }
  }

  webSocketMessage(ws, message) {
    let m;
    try { m = JSON.parse(message); } catch { return; }
    const me = ws.deserializeAttachment();

    if (m.type === "hello") {
      const name = String(m.name || "").slice(0, 60);
      ws.serializeAttachment({ ...me, name });
      const list = this.peers(ws).map((s) => s.deserializeAttachment()).filter((a) => a.name);
      ws.send(JSON.stringify({ type: "welcome", id: me.id, peers: list }));
      this.broadcast(ws, { type: "peer-joined", id: me.id, name });
    } else if (m.type === "signal") {
      const target = this.peers(ws).find((s) => s.deserializeAttachment().id === m.to);
      if (target) target.send(JSON.stringify({ type: "signal", from: me.id, data: m.data }));
    }
  }

  webSocketClose(ws) { this.left(ws); }
  webSocketError(ws) { this.left(ws); }
  left(ws) {
    const me = ws.deserializeAttachment();
    try { ws.close(); } catch {}
    if (me?.name) this.broadcast(ws, { type: "peer-left", id: me.id });
  }
}
