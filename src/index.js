// Kalimon Meet — Cloudflare Worker (backend)
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const json = (obj, status = 200) =>
  new Response(JSON.stringify(obj), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" },
  });

async function cf(env, path, init = {}) {
  const url = `https://api.cloudflare.com/client/v4/accounts/${env.ACCOUNT_ID}/realtime/kit/${env.APP_ID}${path}`;
  const res = await fetch(url, {
    ...init,
    headers: {
      Authorization: `Bearer ${env.CF_API_TOKEN}`,
      "Content-Type": "application/json",
    },
  });
  const body = await res.json().catch(() => ({}));
  if (!res.ok || body.success === false) {
    console.error("Cloudflare API error", res.status, JSON.stringify(body));
    throw new Error("upstream");
  }
  return body.data;
}

async function addParticipant(env, meetingId, preset, name) {
  return cf(env, `/meetings/${meetingId}/participants`, {
    method: "POST",
    body: JSON.stringify({
      name: String(name).slice(0, 60),
      preset_name: preset,
      custom_participant_id: crypto.randomUUID(),
    }),
  });
}

// Compare strings without leaking length/prefix timing
async function safeEqual(a, b) {
  const enc = new TextEncoder();
  const [x, y] = await Promise.all(
    [a, b].map((s) => crypto.subtle.digest("SHA-256", enc.encode(String(s))))
  );
  const xa = new Uint8Array(x), ya = new Uint8Array(y);
  let diff = 0;
  for (let i = 0; i < xa.length; i++) diff |= xa[i] ^ ya[i];
  return diff === 0;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (!url.pathname.startsWith("/api/")) return env.ASSETS.fetch(request);
    if (request.method !== "POST") return json({ error: "method" }, 405);

    let body;
    try { body = await request.json(); } catch { return json({ error: "bad_request" }, 400); }

    try {
      // ---- Create a meeting (protected by password) ----
      if (url.pathname === "/api/create") {
        if (!(await safeEqual(body.password ?? "", env.CREATE_PASSWORD))) {
          return json({ error: "unauthorized" }, 401);
        }
        const title = String(body.title || "Kalimon Meeting").slice(0, 100);
        const meeting = await cf(env, "/meetings", {
          method: "POST",
          body: JSON.stringify({ title }),
        });
        const host = await addParticipant(env, meeting.id, env.HOST_PRESET, body.name || "Host");
        return json({ meetingId: meeting.id, token: host.token });
      }

      // ---- Join a meeting ----
      if (url.pathname === "/api/join") {
        const meetingId = String(body.meetingId || "").trim();
        if (!UUID.test(meetingId)) return json({ error: "invalid_meeting" }, 400);

        // Cap total participants issued per meeting
        const list = await cf(env, `/meetings/${meetingId}/participants`).catch(() => null);
        const count = Array.isArray(list) ? list.length : 0;
        if (count >= Number(env.MAX_PARTICIPANTS || 5)) return json({ error: "full" }, 409);

        const guest = await addParticipant(env, meetingId, env.GUEST_PRESET, body.name || "Guest");
        return json({ token: guest.token });
      }

      return json({ error: "not_found" }, 404);
    } catch {
      return json({ error: "server" }, 502);
    }
  },
};
