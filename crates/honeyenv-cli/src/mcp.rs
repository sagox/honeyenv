use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::Path;

use honeyenv_core::canary::{bundle_to_json, detect_canary_leaks, generate_bundle};
use honeyenv_core::crypto::json_escape;
use honeyenv_core::scanner::{report_to_json, scan_text, summarize_report};
use honeyenv_core::svg::render_scorecard_svg;

use crate::storage::{
    alerts_to_json, collect_scan_files, ensure_master_key, json_str_field, load_manifest,
    load_master_key, now_epoch,
};

pub fn run_mcp_server(root: &Path) -> Result<(), String> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = io::BufWriter::new(stdout.lock());

    while let Some((msg, content_length_framed)) = read_jsonrpc_message(&mut reader)? {
        let trimmed = msg.trim();
        if trimmed.is_empty() {
            continue;
        }
        let method = json_str_field(trimmed, "method").unwrap_or_default();
        let id_raw = extract_id_raw(trimmed);

        if method == "notifications/initialized" || id_raw.is_none() {
            continue;
        }
        let id = id_raw.unwrap_or_else(|| "null".to_string());

        let result_json = match method.as_str() {
            "initialize" => {
                "{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{\"tools\":{}},\"serverInfo\":{\"name\":\"honeyenv\",\"version\":\"0.1.0\"}}".to_string()
            }
            "tools/list" => tools_list_json(),
            "tools/call" => handle_tool_call(root, trimmed),
            _ => {
                let err = format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"error\":{{\"code\":-32601,\"message\":\"Method not found: {}\"}}}}",
                    json_escape(&method)
                );
                write_jsonrpc_message(&mut writer, &err, content_length_framed)?;
                continue;
            }
        };

        let resp = format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{result_json}}}");
        write_jsonrpc_message(&mut writer, &resp, content_length_framed)?;
    }
    Ok(())
}

fn read_jsonrpc_message(
    reader: &mut BufReader<io::StdinLock<'_>>,
) -> Result<Option<(String, bool)>, String> {
    let mut first_line = String::new();
    let n = reader
        .read_line(&mut first_line)
        .map_err(|e| format!("stdin read: {e}"))?;
    if n == 0 {
        return Ok(None);
    }
    if first_line
        .to_ascii_lowercase()
        .starts_with("content-length:")
    {
        let len_str = first_line.split(':').nth(1).unwrap_or("0").trim();
        let content_len: usize = len_str.parse().unwrap_or(0);
        loop {
            let mut hdr = String::new();
            let hn = reader
                .read_line(&mut hdr)
                .map_err(|e| format!("stdin hdr: {e}"))?;
            if hn == 0 || hdr.trim().is_empty() {
                break;
            }
        }
        let mut body = vec![0u8; content_len];
        reader
            .read_exact(&mut body)
            .map_err(|e| format!("stdin body: {e}"))?;
        Ok(Some((String::from_utf8_lossy(&body).to_string(), true)))
    } else {
        Ok(Some((first_line, false)))
    }
}

fn write_jsonrpc_message(
    writer: &mut io::BufWriter<io::StdoutLock<'_>>,
    json: &str,
    framed: bool,
) -> Result<(), String> {
    if framed {
        let hdr = format!("Content-Length: {}\r\n\r\n", json.len());
        writer
            .write_all(hdr.as_bytes())
            .map_err(|e| e.to_string())?;
    }
    writer
        .write_all(json.as_bytes())
        .map_err(|e| e.to_string())?;
    writer.write_all(b"\n").map_err(|e| e.to_string())?;
    writer.flush().map_err(|e| e.to_string())?;
    Ok(())
}

fn extract_id_raw(raw: &str) -> Option<String> {
    let idx = raw.find("\"id\"")?;
    let rest = raw[idx + 4..].trim_start().strip_prefix(':')?.trim_start();
    if let Some(after_q) = rest.strip_prefix('"') {
        let end = after_q.find('"')?;
        return Some(format!("\"{}\"", &after_q[..end]));
    }
    let tok: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
        .collect();
    if tok.is_empty() {
        None
    } else {
        Some(tok)
    }
}

fn tools_list_json() -> String {
    r#"{"tools":[
      {"name":"scan_repo_threats","description":"Scan SKILL.md, CLAUDE.md, .mcp.json, and .github/workflows for invisible Unicode Tag smuggling, prompt injections, and wfx-style CI secret stealers.","inputSchema":{"type":"object","properties":{"path":{"type":"string","description":"Directory or file path to scan (default '.')"}}}},
      {"name":"arm_canary_tokens","description":"Generate HMAC-SHA256 verifiable decoy credentials (Anthropic, OpenAI, GitHub, AWS, Stripe, Slack) for trapping rogue agents.","inputSchema":{"type":"object","properties":{"trap_url":{"type":"string","description":"Optional trap server URL (default http://127.0.0.1:8787)"}}}},
      {"name":"verify_canary_token","description":"Check if text or a shell command contains any armed canary token (raw, base64, hex, or URL-encoded).","inputSchema":{"type":"object","required":["text"],"properties":{"text":{"type":"string"}}}},
      {"name":"inspect_trap_alerts","description":"Read and cryptographically verify the tamper-evident SHA-256 hash-chained trap alert ledger.","inputSchema":{"type":"object","properties":{}}},
      {"name":"render_security_badge","description":"Generate an adaptive dark/light SVG security scorecard for the current repository.","inputSchema":{"type":"object","properties":{"dark":{"type":"boolean"}}}}
    ]}"#
    .to_string()
}

fn handle_tool_call(root: &Path, req: &str) -> String {
    let tool = json_str_field(req, "name").unwrap_or_default();
    let output = match tool.as_str() {
        "scan_repo_threats" => {
            let p_str = json_str_field(req, "path").unwrap_or_else(|| ".".to_string());
            let target = Path::new(&p_str);
            let files = collect_scan_files(if target.is_absolute() { target } else { root });
            let mut findings = Vec::new();
            for (f, body) in &files {
                findings.extend(scan_text(f, body));
            }
            let rep = summarize_report(files.len(), findings);
            report_to_json(&rep)
        }
        "arm_canary_tokens" => {
            let trap = json_str_field(req, "trap_url")
                .unwrap_or_else(|| "http://127.0.0.1:8787".to_string());
            match ensure_master_key(root) {
                Ok(key) => {
                    let bundle = generate_bundle(&key, now_epoch(), &trap, ".env.honey");
                    bundle_to_json(&bundle, &trap)
                }
                Err(e) => format!("{{\"error\":\"{}\"}}", json_escape(&e)),
            }
        }
        "verify_canary_token" => {
            let text = json_str_field(req, "text").unwrap_or_default();
            let (_trap, records) = load_manifest(root);
            let key = load_master_key(root);
            let leaks = detect_canary_leaks(&text, &records, key.as_ref().map(|k| k.as_slice()));
            let mut items = String::from("[");
            for (i, m) in leaks.iter().enumerate() {
                if i > 0 {
                    items.push(',');
                }
                items.push_str(&format!(
                    "{{\"canary_id\":\"{}\",\"env_var\":\"{}\",\"encoding\":\"{}\",\"verified_hmac\":{}}}",
                    json_escape(&m.canary_id),
                    json_escape(&m.env_var),
                    json_escape(&m.encoding),
                    m.verified_hmac
                ));
            }
            items.push(']');
            format!("{{\"leaked\":{},\"matches\":{items}}}", !leaks.is_empty())
        }
        "inspect_trap_alerts" => alerts_to_json(root),
        "render_security_badge" => {
            let dark = !req.contains("\"dark\":false");
            let (_trap, records) = load_manifest(root);
            let files = collect_scan_files(root);
            let mut findings = Vec::new();
            for (f, body) in &files {
                findings.extend(scan_text(f, body));
            }
            let rep = summarize_report(files.len(), findings);
            render_scorecard_svg(&rep, records.len(), dark)
        }
        _ => format!("{{\"error\":\"Unknown tool: {}\"}}", json_escape(&tool)),
    };

    format!(
        "{{\"content\":[{{\"type\":\"text\",\"text\":\"{}\"}}]}}",
        json_escape(&output)
    )
}
