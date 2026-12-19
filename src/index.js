import { DurableObject } from "cloudflare:workers";

const MAX_PEERS = 5;
const VALID_MIN = 12 * 60;
const enc = new TextEncoder();
const dec = new TextDecoder();
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
const b64u = {
  enc: (s) => btoa(String.fromCharCode(...enc.encode(s))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""),
  dec: (s) => dec.decode(Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0))),
};
const json = (obj, status = 200) => new Response(JSON.stringify(obj), {
  status,
  headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" },
});
const clean = (s, n = 60) => String(s ?? "").replace(/[\u0000-\u001f]/g, "").trim().slice(0, n);

async function hmac(env, text, len = 16) {
  const key = await crypto.subtle.importKey("raw", enc.encode(env.ROOM_SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return hex(await crypto.subtle.sign("HMAC", key, enc.encode(text))).slice(0, len);
}

async function safeEqual(a, b) {
  const [x, y] = await Promise.all([a, b].map((s) => crypto.subtle.digest("SHA-256", enc.encode(String(s)))));
  const xa = new Uint8Array(x);
  const ya = new Uint8Array(y);
  let d = 0;
  for (let i = 0; i < xa.length; i++) { d |= xa[i] ^ ya[i]; }
  return d === 0;
}

const newRoomId = () => hex(crypto.getRandomValues(new Uint8Array(6)));
const codeFor = async (env, id) => id + "-" + (await hmac(env, "c:" + id));

async function parseCode(env, code) {
  const m = /^([0-9a-f]{12})-([0-9a-f]{16})$/.exec(String(code || ""));
  if (!m) { return null; }
  return (await safeEqual(m[2], await hmac(env, "c:" + m[1]))) ? m[1] : null;
}

async function signToken(env, p) {
  const body = b64u.enc(JSON.stringify(p));
  return body + "." + (await hmac(env, "t:" + body, 32));
}

async function verifyToken(env, token) {
  const parts = String(token || "").split(".");
  const body = parts[0];
  const sig = parts[1];
  if (!body || !sig) { return null; }
  if (!(await safeEqual(sig, await hmac(env, "t:" + body, 32)))) { return null; }
  try {
    const p = JSON.parse(b64u.dec(body));
    if (!p.r || !p.n || (p.e && p.e < Date.now() / 1000)) { return null; }
    return p;
  } catch (e) {
    return null;
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const origin = url.origin;
    const path = url.pathname;

    if (path.startsWith("/j/")) {
      return env.ASSETS.fetch(new Request(origin + "/", request));
    }

    if (path === "/api/create" && request.method === "POST") {
      const b = await request.json().catch(() => ({}));
      if (!(await safeEqual(b.password ?? "", env.CREATE_PASSWORD ?? ""))) { return json({ error: "unauthorized" }, 401); }
      const id = newRoomId();
      const title = clean(b.title, 100) || "Kalimon Meeting";
      const exp = Math.floor(Date.now() / 1000) + VALID_MIN * 60;
      const hostToken = await signToken(env, { r: id, n: clean(b.name) || "Host", role: "host", e: exp, t: title });
      return json({ code: await codeFor(env, id), title, hostUrl: origin + "/j/" + hostToken });
    }

    if (path === "/api/session") {
      const p = await verifyToken(env, url.searchParams.get("token"));
      if (!p) { return json({ error: "invalid" }, 401); }
      return json({ name: p.n, role: p.role, title: p.t || "", code: await codeFor(env, p.r) });
    }

    if (path === "/api/ice") {
      const iceServers = [{ urls: ["stun:stun.cloudflare.com:3478", "stun:stun.l.google.com:19302"] }];
      if (env.TURN_URL) { iceServers.push({ urls: env.TURN_URL, username: env.TURN_USER, credential: env.TURN_PASS }); }
      return json({ iceServers });
    }

    if (path === "/ws") {
      if (request.headers.get("Upgrade") !== "websocket") { return new Response("Expected WebSocket", { status: 426 }); }
      let roomId;
      let name;
      let role;
      const tok = url.searchParams.get("token");
      if (tok) {
        const p = await verifyToken(env, tok);
        if (!p) { return new Response("Invalid link", { status: 401 }); }
        roomId = p.r;
        name = p.n;
        role = p.role === "host" ? "host" : "guest";
      } else {
        roomId = await parseCode(env, url.searchParams.get("code"));
        name = clean(url.searchParams.get("name"));
        role = "guest";
        if (!roomId || !name) { return new Response("Invalid code", { status: 400 }); }
      }
      const headers = new Headers(request.headers);
      headers.set("X-KM-Name", encodeURIComponent(name));
      headers.set("X-KM-Role", role);
      return env.ROOM.get(env.ROOM.idFromName(roomId)).fetch(new Request(request, { headers }));
    }

    return env.ASSETS.fetch(request);
  },
};

export class Room extends DurableObject {
  async fetch(request) {
    const pair = Object.values(new WebSocketPair());
    const client = pair[0];
    const server = pair[1];
    const refuse = (type) => {
      server.accept();
      server.send(JSON.stringify({ type: type }));
      server.close(1008, type);
      return new Response(null, { status: 101, webSocket: client });
    };
    if (await this.ctx.storage.get("ended")) { return refuse("ended"); }
    if (this.ctx.getWebSockets().length >= MAX_PEERS) { return refuse("full"); }

    const name = decodeURIComponent(request.headers.get("X-KM-Name") || "Guest");
    const role = request.headers.get("X-KM-Role") === "host" ? "host" : "guest";
    const me = { id: crypto.randomUUID().slice(0, 8), name: name, role: role, cam: true, mic: true, share: false };

    this.ctx.acceptWebSocket(server);
    server.serializeAttachment(me);
    server.send(JSON.stringify({ type: "welcome", me: me, peers: this.others(server).map((s) => s.deserializeAttachment()) }));
    this.broadcast(server, { type: "peer-joined", peer: me });
    return new Response(null, { status: 101, webSocket: client });
  }

  others(except) {
    return this.ctx.getWebSockets().filter((s) => s !== except);
  }

  broadcast(except, msg) {
    const text = JSON.stringify(msg);
    for (const s of this.others(except)) {
      try { s.send(text); } catch (e) { }
    }
  }

  async webSocketMessage(ws, message) {
    let m;
    try { m = JSON.parse(message); } catch (e) { return; }
    const me = ws.deserializeAttachment();
    if (m.type === "signal") {
      const target = this.others(ws).find((s) => s.deserializeAttachment().id === m.to);
      if (target) { target.send(JSON.stringify({ type: "signal", from: me.id, data: m.data })); }
    } else if (m.type === "state") {
      const next = { ...me, cam: !!m.cam, mic: !!m.mic, share: !!m.share };
      ws.serializeAttachment(next);
      this.broadcast(ws, { type: "state", id: me.id, cam: next.cam, mic: next.mic, share: next.share });
    } else if (m.type === "end" && me.role === "host") {
      await this.ctx.storage.put("ended", true);
      this.broadcast(null, { type: "ended" });
      for (const s of this.ctx.getWebSockets()) {
        try { s.close(1000, "ended"); } catch (e) { }
      }
    }
  }

  webSocketClose(ws) { this.left(ws); }

  webSocketError(ws) { this.left(ws); }

  left(ws) {
    const me = ws.deserializeAttachment();
    try { ws.close(); } catch (e) { }
    if (me) { this.broadcast(ws, { type: "peer-left", id: me.id }); }
  }
}
