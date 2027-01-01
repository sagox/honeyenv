use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use honeyenv_core::canary::{CanaryKind, CanaryRecord};
use honeyenv_core::crypto::{hex_decode, hex_encode, json_escape};
use honeyenv_core::ledger::{verify_chain, LedgerEntry, GENESIS_HASH};

pub fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_767_280_000)
}

pub fn now_iso() -> String {
    let secs = now_epoch();
    format!("epoch:{secs}")
}

pub fn random_32_bytes() -> [u8; 32] {
    #[cfg(unix)]
    {
        use std::io::Read;
        if let Ok(mut f) = fs::File::open("/dev/urandom") {
            let mut buf = [0u8; 32];
            if f.read_exact(&mut buf).is_ok() {
                return buf;
            }
        }
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(42);
    honeyenv_core::crypto::sha256(
        format!("honeyenv-fallback-{nanos}-{}", std::process::id()).as_bytes(),
    )
}

pub fn state_dir(root: &Path) -> PathBuf {
    root.join(".honeyenv")
}

pub fn ensure_master_key(root: &Path) -> Result<[u8; 32], String> {
    let dir = state_dir(root);
    fs::create_dir_all(&dir).map_err(|e| format!("create .honeyenv: {e}"))?;
    let key_path = dir.join("master.key");
    if key_path.exists() {
        let raw = fs::read_to_string(&key_path).map_err(|e| format!("read master.key: {e}"))?;
        let bytes = hex_decode(raw.trim()).ok_or("invalid hex in .honeyenv/master.key")?;
        if bytes.len() != 32 {
            return Err("master.key must be 32 bytes".to_string());
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        return Ok(out);
    }
    let key = random_32_bytes();
    fs::write(&key_path, format!("{}\n", hex_encode(&key)))
        .map_err(|e| format!("write master.key: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600));
    }
    ensure_gitignore(root);
    Ok(key)
}

pub fn load_master_key(root: &Path) -> Option<[u8; 32]> {
    let key_path = state_dir(root).join("master.key");
    let raw = fs::read_to_string(key_path).ok()?;
    let bytes = hex_decode(raw.trim())?;
    if bytes.len() != 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Some(out)
}

pub fn ensure_gitignore(root: &Path) {
    let gi = root.join(".gitignore");
    let existing = fs::read_to_string(&gi).unwrap_or_default();
    let mut additions = Vec::new();
    if !existing.lines().any(|l| l.trim() == ".honeyenv/") {
        additions.push(".honeyenv/");
    }
    if !existing.lines().any(|l| l.trim() == ".env.honey") {
        additions.push(".env.honey");
    }
    if !additions.is_empty() {
        let mut content = existing;
        if !content.is_empty() && !content.ends_with('\n') {
            content.push('\n');
        }
        content.push_str("# honeyenv local secret decoys & master key\n");
        for line in additions {
            content.push_str(line);
            content.push('\n');
        }
        let _ = fs::write(gi, content);
    }
}

pub fn save_manifest(root: &Path, trap_url: &str, records: &[CanaryRecord]) -> Result<(), String> {
    let dir = state_dir(root);
    fs::create_dir_all(&dir).map_err(|e| format!("create .honeyenv: {e}"))?;
    let mut lines = vec![format!("trap_url={trap_url}")];
    for r in records {
        lines.push(format!(
            "{}|{}|{}|{}|{}|{}",
            r.canary_id,
            r.kind.as_str(),
            r.env_var,
            r.sha256_fingerprint,
            r.placement,
            r.token
        ));
    }
    let manifest_path = dir.join("manifest.tsv");
    fs::write(&manifest_path, lines.join("\n") + "\n")
        .map_err(|e| format!("write manifest: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

pub fn load_manifest(root: &Path) -> (String, Vec<CanaryRecord>) {
    let path = state_dir(root).join("manifest.tsv");
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(_) => return ("http://127.0.0.1:8787".to_string(), Vec::new()),
    };
    let mut trap_url = "http://127.0.0.1:8787".to_string();
    let mut out = Vec::new();
    for line in raw.lines() {
        if let Some(u) = line.strip_prefix("trap_url=") {
            trap_url = u.trim().to_string();
            continue;
        }
        let parts: Vec<&str> = line.splitn(6, '|').collect();
        if parts.len() == 6 {
            let kind = match parts[1] {
                "anthropic" => CanaryKind::Anthropic,
                "openai" => CanaryKind::OpenAi,
                "github" => CanaryKind::GitHub,
                "aws_access_key" => CanaryKind::AwsAccessKey,
                "aws_secret_key" => CanaryKind::AwsSecretKey,
                "stripe" => CanaryKind::Stripe,
                _ => CanaryKind::Slack,
            };
            out.push(CanaryRecord {
                canary_id: parts[0].to_string(),
                kind,
                env_var: parts[2].to_string(),
                sha256_fingerprint: parts[3].to_string(),
                placement: parts[4].to_string(),
                token: parts[5].to_string(),
            });
        }
    }
    (trap_url, out)
}

pub fn load_alerts(root: &Path) -> Vec<LedgerEntry> {
    let path = state_dir(root).join("alerts.tsv");
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    let mut out = Vec::new();
    for line in raw.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let p: Vec<&str> = line.split('\t').collect();
        if p.len() == 10 {
            if let Ok(seq) = p[0].parse::<u64>() {
                out.push(LedgerEntry {
                    seq,
                    timestamp: unescape_tab(p[1]),
                    action: unescape_tab(p[2]),
                    canary_id: unescape_tab(p[3]),
                    env_var: unescape_tab(p[4]),
                    encoding: unescape_tab(p[5]),
                    vector: unescape_tab(p[6]),
                    detail: unescape_tab(p[7]),
                    prev_hash: p[8].to_string(),
                    entry_hash: p[9].to_string(),
                });
            }
        }
    }
    out
}

pub fn append_alert(
    root: &Path,
    action: &str,
    canary_id: &str,
    env_var: &str,
    encoding: &str,
    vector: &str,
    detail: &str,
) -> Result<LedgerEntry, String> {
    let dir = state_dir(root);
    fs::create_dir_all(&dir).map_err(|e| format!("create .honeyenv: {e}"))?;
    let existing = load_alerts(root);
    let seq = existing.last().map(|e| e.seq + 1).unwrap_or(1);
    let prev = existing
        .last()
        .map(|e| e.entry_hash.clone())
        .unwrap_or_else(|| GENESIS_HASH.to_string());

    let entry = LedgerEntry::new(
        seq,
        &now_iso(),
        action,
        canary_id,
        env_var,
        encoding,
        vector,
        detail,
        &prev,
    );

    let line = format!(
        "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
        entry.seq,
        escape_tab(&entry.timestamp),
        escape_tab(&entry.action),
        escape_tab(&entry.canary_id),
        escape_tab(&entry.env_var),
        escape_tab(&entry.encoding),
        escape_tab(&entry.vector),
        escape_tab(&entry.detail),
        entry.prev_hash,
        entry.entry_hash
    );

    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("alerts.tsv"))
        .map_err(|e| format!("open alerts.tsv: {e}"))?;
    f.write_all(line.as_bytes())
        .map_err(|e| format!("write alerts.tsv: {e}"))?;
    Ok(entry)
}

pub fn verify_alerts_file(root: &Path) -> Result<usize, String> {
    let entries = load_alerts(root);
    verify_chain(&entries)?;
    Ok(entries.len())
}

pub fn alerts_to_json(root: &Path) -> String {
    let entries = load_alerts(root);
    let valid = verify_chain(&entries).is_ok();
    let mut out = format!(
        "{{\"chain_valid\":{valid},\"count\":{},\"alerts\":[",
        entries.len()
    );
    for (idx, e) in entries.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&e.to_json());
    }
    out.push_str("]}");
    out
}

fn escape_tab(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\t', "\\t")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

fn unescape_tab(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Walks a directory cleanly (skipping .git, target, node_modules, .honeyenv)
/// and returns `(relative_path, utf8_content)` for scannable text files.
pub fn collect_scan_files(target: &Path) -> Vec<(String, String)> {
    let mut files = Vec::new();
    if target.is_file() {
        if let Ok(text) = fs::read_to_string(target) {
            files.push((target.display().to_string(), text));
        }
        return files;
    }
    walk_dir(target, target, &mut files);
    files
}

fn walk_dir(root: &Path, dir: &Path, out: &mut Vec<(String, String)>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for ent in entries.flatten() {
        let path = ent.path();
        let name = ent.file_name();
        let name_str = name.to_string_lossy();
        if path.is_dir() {
            if matches!(
                name_str.as_ref(),
                ".git" | "target" | "node_modules" | ".honeyenv" | "dist" | "_site"
            ) {
                continue;
            }
            walk_dir(root, &path, out);
        } else if path.is_file() {
            let low = name_str.to_ascii_lowercase();
            let interesting = low.ends_with(".md")
                || low.ends_with(".yml")
                || low.ends_with(".yaml")
                || low.ends_with(".json")
                || low == ".cursorrules"
                || low == "makefile"
                || low.ends_with(".sh")
                || low.ends_with(".env")
                || low.ends_with(".env.example");
            if !interesting {
                continue;
            }
            if let Ok(meta) = ent.metadata() {
                if meta.len() > 512 * 1024 {
                    continue;
                }
            }
            if let Ok(text) = fs::read_to_string(&path) {
                let rel = path
                    .strip_prefix(root)
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|_| path.display().to_string());
                out.push((rel, text));
            }
        }
    }
}

pub fn json_str_field(raw: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let idx = raw.find(&needle)?;
    let rest = raw[idx + needle.len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    if let Some(after_q) = rest.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = after_q.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some(other) => out.push(other),
                    None => break,
                }
            } else if c == '"' {
                return Some(out);
            } else {
                out.push(c);
            }
        }
    }
    None
}

pub fn escape_for_hook_reason(s: &str) -> String {
    json_escape(s)
}
