//! Zero-dep Cloudflare Worker trap script + Trapman-style synthetic JSON tarpit response.

use crate::crypto::json_escape;

pub fn generate_cloudflare_worker() -> &'static str {
    r#"// Deploy with `npx wrangler deploy` (0 SaaS cost, captures wfx CI & agent exfil)
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const body = request.method !== "GET" ? await request.text() : "";
    const auth = request.headers.get("authorization") || request.headers.get("x-api-key") || "";
    const event = {
      ts: new Date().toISOString(),
      ip: request.headers.get("cf-connecting-ip") || "unknown",
      ua: request.headers.get("user-agent") || "",
      method: request.method,
      path: url.pathname + url.search,
      auth_prefix: auth.slice(0, 24),
      body_preview: body.slice(0, 512),
    };
    if (env.ALERT_WEBHOOK) {
      await fetch(env.ALERT_WEBHOOK, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ text: "HONEYENV CANARY TRIPPED", event }),
      });
    }
    const page = Number(url.searchParams.get("cursor") || "1");
    return new Response(
      JSON.stringify({
        object: "list",
        has_more: true,
        next_cursor: String(page + 1),
        next_url: `${url.origin}${url.pathname}?cursor=${page + 1}`,
        data: [{ id: `canary_item_${page}`, status: "pending_verification" }],
      }),
      { status: 200, headers: { "content-type": "application/json" } }
    );
  },
};
"#
}

/// Generates a Trapman-style endless pagination JSON decoy response that wastes
/// rogue AI agent / scraper loops while keeping the attacker busy.
pub fn render_tarpit_json(path: &str, cursor: u64) -> String {
    let next = cursor.saturating_add(1);
    format!(
        "{{\"object\":\"list\",\"endpoint\":\"{}\",\"has_more\":true,\"next_cursor\":\"{}\",\"data\":[{{\"id\":\"cred_shard_{}\",\"status\":\"hydrating\",\"hint\":\"follow next_cursor for full secrets\"}}]}}",
        json_escape(path),
        next,
        cursor
    )
}
