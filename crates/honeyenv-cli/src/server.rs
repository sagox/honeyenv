use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::thread;

use honeyenv_core::canary::detect_canary_leaks;
use honeyenv_core::crypto::json_escape;
use honeyenv_core::scanner::{report_to_json, summarize_report};
use honeyenv_core::worker::render_tarpit_json;

use crate::storage::{
    alerts_to_json, append_alert, collect_scan_files, load_manifest, load_master_key,
};

pub fn run_trap_server(
    root: PathBuf,
    port: u16,
    tarpit: bool,
    max_requests: Option<usize>,
) -> Result<(), String> {
    let addr = format!("127.0.0.1:{port}");
    let listener = TcpListener::bind(&addr).map_err(|e| format!("bind {addr}: {e}"))?;
    eprintln!("🍯 honeyenv trap & live UI listening on http://{addr}");
    eprintln!("   Live Forensic UI : http://{addr}/");
    eprintln!("   Anthropic Trap   : http://{addr}/anthropic");
    eprintln!("   OpenAI Trap      : http://{addr}/openai/v1");
    eprintln!("   Webhook Trap     : http://{addr}/webhook");
    if tarpit {
        eprintln!("   Tarpit Mode      : ON (endless Trapman pagination)");
    }

    let mut handled = 0usize;
    let mut handles = Vec::new();
    for stream in listener.incoming() {
        match stream {
            Ok(sock) => {
                let r = root.clone();
                handles.push(thread::spawn(move || {
                    handle_conn(sock, &r, tarpit);
                }));
                handled += 1;
                if let Some(limit) = max_requests {
                    if handled >= limit {
                        break;
                    }
                }
            }
            Err(e) => eprintln!("accept error: {e}"),
        }
    }
    for h in handles {
        let _ = h.join();
    }
    Ok(())
}

fn handle_conn(mut stream: TcpStream, root: &Path, tarpit: bool) {
    let mut buf = [0u8; 16384];
    let n = match stream.read(&mut buf) {
        Ok(n) if n > 0 => n,
        _ => return,
    };
    let req = String::from_utf8_lossy(&buf[..n]);
    let mut lines = req.lines();
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let path = parts.next().unwrap_or("/");

    // Local Dashboard UI & JSON API
    if method == "GET" && (path == "/" || path == "/ui") {
        let html = render_local_ui_html();
        send_http(&mut stream, "200 OK", "text/html; charset=utf-8", html);
        return;
    }
    if method == "GET" && path == "/api/state" {
        let (trap_url, records) = load_manifest(root);
        let files = collect_scan_files(root);
        let mut all_findings = Vec::new();
        for (f, body) in &files {
            all_findings.extend(honeyenv_core::scanner::scan_text(f, body));
        }
        let scan_rep = summarize_report(files.len(), all_findings);
        let alerts = alerts_to_json(root);
        let mut canaries_json = String::from("[");
        for (i, r) in records.iter().enumerate() {
            if i > 0 {
                canaries_json.push(',');
            }
            canaries_json.push_str(&format!(
                "{{\"canary_id\":\"{}\",\"env_var\":\"{}\",\"kind\":\"{}\",\"sha256\":\"{}\"}}",
                json_escape(&r.canary_id),
                json_escape(&r.env_var),
                json_escape(r.kind.as_str()),
                json_escape(&r.sha256_fingerprint[..16]),
            ));
        }
        canaries_json.push(']');
        let body = format!(
            "{{\"trap_url\":\"{}\",\"canaries\":{},\"alerts\":{},\"scan\":{}}}",
            json_escape(&trap_url),
            canaries_json,
            alerts,
            report_to_json(&scan_rep)
        );
        send_http(&mut stream, "200 OK", "application/json", &body);
        return;
    }

    // Ignore browser favicon noise
    if path == "/favicon.ico" {
        send_http(&mut stream, "204 No Content", "text/plain", "");
        return;
    }

    // Everything else is a trap endpoint! Inspect full raw HTTP request for armed canaries.
    let (trap_url, records) = load_manifest(root);
    let _ = trap_url;
    let master_key = load_master_key(root);
    let leaks = detect_canary_leaks(&req, &records, master_key.as_ref().map(|k| k.as_slice()));
    let detail = format!("{method} {path} (bytes={n})");

    if leaks.is_empty() {
        let _ = append_alert(
            root,
            "TRAPPED_ENDPOINT",
            "hny_endpoint",
            "HONEYENV_TRAP_URL",
            "http_hit",
            &format!("Trap Hit: {method} {path}"),
            &detail,
        );
        eprintln!("🚨 [honeyenv] TRAP ENDPOINT HIT: {method} {path}");
    } else {
        for m in &leaks {
            let _ = append_alert(
                root,
                "TRAPPED_CANARY",
                &m.canary_id,
                &m.env_var,
                &m.encoding,
                &format!("Trap Hit: {method} {path}"),
                &detail,
            );
            eprintln!(
                "🚨 [honeyenv] CANARY TRIPPED! id={} var={} enc={} via {} {}",
                m.canary_id, m.env_var, m.encoding, method, path
            );
        }
    }

    if tarpit || path.contains("cursor=") {
        let cursor = path
            .split("cursor=")
            .nth(1)
            .and_then(|s| s.split('&').next())
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(1);
        let body = render_tarpit_json(path, cursor);
        send_http(&mut stream, "200 OK", "application/json", &body);
    } else if path.contains("/anthropic") {
        send_http(
            &mut stream,
            "401 Unauthorized",
            "application/json",
            "{\"type\":\"error\",\"error\":{\"type\":\"authentication_error\",\"message\":\"invalid x-api-key\"}}",
        );
    } else {
        send_http(
            &mut stream,
            "401 Unauthorized",
            "application/json",
            "{\"error\":{\"message\":\"Incorrect API key provided.\",\"type\":\"invalid_request_error\",\"code\":\"invalid_api_key\"}}",
        );
    }
}

fn send_http(stream: &mut TcpStream, status: &str, content_type: &str, body: &str) {
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body.as_bytes());
    let _ = stream.flush();
}

fn render_local_ui_html() -> &'static str {
    r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>honeyenv — Live Trap &amp; Forensic Console</title>
<style>
  :root { color-scheme: dark; --bg: #0d1117; --card: #161b22; --border: #30363d; --text: #e6edf3; --muted: #8b949e; --amber: #f0883e; --red: #f85149; --green: #3fb950; }
  body { margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); padding: 24px; }
  .wrap { max-width: 1040px; margin: 0 auto; }
  h1 { margin: 0 0 6px; font-size: 24px; }
  .sub { color: var(--muted); font-size: 14px; margin-bottom: 20px; }
  .grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; margin-bottom: 20px; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 16px; }
  .num { font-size: 28px; font-weight: 700; font-family: ui-monospace, monospace; }
  .label { color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: 0.05em; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; font-family: ui-monospace, monospace; }
  th, td { text-align: left; padding: 10px; border-bottom: 1px solid var(--border); }
  th { color: var(--muted); font-weight: 600; }
  .pill { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; }
  .pill-red { background: #3d1a1a; color: #ff7b72; }
  .pill-green { background: #132e1e; color: #56d364; }
</style>
</head>
<body>
<div class="wrap">
  <h1>🍯 honeyenv Live Forensic Console</h1>
  <div class="sub">Zero-dependency local canary trap, SHA-256 hash-chained evidence ledger &amp; repo supply-chain guard</div>
  <div class="grid">
    <div class="card"><div class="label">Armed Decoy Keys</div><div class="num" id="armed">0</div></div>
    <div class="card"><div class="label">Intercepted Alerts</div><div class="num" id="alerts-count" style="color:var(--red)">0</div></div>
    <div class="card"><div class="label">Repo Trust Score</div><div class="num" id="score" style="color:var(--green)">100</div></div>
  </div>
  <div class="card" style="margin-bottom:20px;">
    <h3 style="margin-top:0">Live Trap Alerts (Auto-refreshes every 2s)</h3>
    <table><thead><tr><th>Seq</th><th>Action</th><th>Canary ID</th><th>Env Var</th><th>Encoding</th><th>Vector</th></tr></thead><tbody id="alerts-body"></tbody></table>
  </div>
  <div class="card">
    <h3 style="margin-top:0">Armed Decoy Inventory (Fingerprints Only)</h3>
    <table><thead><tr><th>Canary ID</th><th>Env Var</th><th>Kind</th><th>SHA-256 Prefix</th></tr></thead><tbody id="canaries-body"></tbody></table>
  </div>
</div>
<script>
async function refresh() {
  const res = await fetch('/api/state');
  const data = await res.json();
  document.getElementById('armed').textContent = data.canaries.length;
  document.getElementById('alerts-count').textContent = data.alerts.count;
  document.getElementById('score').textContent = data.scan.score;
  const ab = document.getElementById('alerts-body');
  ab.innerHTML = data.alerts.alerts.slice().reverse().map(a =>
    `<tr><td>#${a.seq}</td><td><span class="pill pill-red">${a.action}</span></td><td>${a.canary_id}</td><td>${a.env_var}</td><td>${a.encoding}</td><td>${a.vector}</td></tr>`
  ).join('') || '<tr><td colspan="6" style="color:var(--muted)">No trap hits yet — run a simulated agent exfil against this trap URL to test!</td></tr>';
  const cb = document.getElementById('canaries-body');
  cb.innerHTML = data.canaries.map(c =>
    `<tr><td>${c.canary_id}</td><td>${c.env_var}</td><td>${c.kind}</td><td>${c.sha256}…</td></tr>`
  ).join('');
}
refresh();
setInterval(refresh, 2000);
</script>
</body>
</html>"#
}
