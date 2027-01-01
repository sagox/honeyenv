use std::slice;
use std::str;

use honeyenv_core::canary::{bundle_to_json, generate_bundle};
use honeyenv_core::ledger::simulate_attack_json;
use honeyenv_core::scanner::{report_to_json, scan_text, summarize_report};
use honeyenv_core::svg::render_scorecard_svg;

#[no_mangle]
pub extern "C" fn alloc(len: usize) -> *mut u8 {
    let mut buf = Vec::<u8>::with_capacity(len);
    let ptr = buf.as_mut_ptr();
    std::mem::forget(buf);
    ptr
}

/// # Safety
/// `ptr` must have been allocated by `alloc(cap)` and not already freed.
#[no_mangle]
pub unsafe extern "C" fn dealloc(ptr: *mut u8, cap: usize) {
    if !ptr.is_null() && cap > 0 {
        drop(Vec::from_raw_parts(ptr, 0, cap));
    }
}

fn read_str<'a>(ptr: *const u8, len: usize) -> &'a str {
    if ptr.is_null() || len == 0 {
        return "";
    }
    let bytes = unsafe { slice::from_raw_parts(ptr, len) };
    str::from_utf8(bytes).unwrap_or("")
}

/// Writes string bytes as [u32 len][utf8 bytes...] and returns packed u64: (ptr << 32) | len
fn return_str(s: String) -> u64 {
    let mut bytes = s.into_bytes();
    bytes.shrink_to_fit();
    let len = bytes.len() as u64;
    let ptr = bytes.as_ptr() as u32 as u64;
    std::mem::forget(bytes);
    (ptr << 32) | len
}

#[no_mangle]
pub extern "C" fn wasm_simulate_attack(scenario_ptr: *const u8, scenario_len: usize) -> u64 {
    let scenario = read_str(scenario_ptr, scenario_len);
    return_str(simulate_attack_json(scenario))
}

#[no_mangle]
pub extern "C" fn wasm_scan_text(
    file_ptr: *const u8,
    file_len: usize,
    body_ptr: *const u8,
    body_len: usize,
) -> u64 {
    let file = read_str(file_ptr, file_len);
    let body = read_str(body_ptr, body_len);
    let findings = scan_text(if file.is_empty() { "SKILL.md" } else { file }, body);
    let report = summarize_report(1, findings);
    return_str(report_to_json(&report))
}

#[no_mangle]
pub extern "C" fn wasm_generate_canaries(
    seed_ptr: *const u8,
    seed_len: usize,
    trap_ptr: *const u8,
    trap_len: usize,
    epoch_secs: u32,
) -> u64 {
    let seed = read_str(seed_ptr, seed_len);
    let trap = read_str(trap_ptr, trap_len);
    let key = if seed.is_empty() {
        b"honeyenv-browser-demo-master-key"
    } else {
        seed.as_bytes()
    };
    let trap_url = if trap.is_empty() {
        "http://127.0.0.1:8787"
    } else {
        trap
    };
    let bundle = generate_bundle(key, epoch_secs as u64, trap_url, ".env.honey");
    return_str(bundle_to_json(&bundle, trap_url))
}

#[no_mangle]
pub extern "C" fn wasm_render_badge_svg(
    file_ptr: *const u8,
    file_len: usize,
    body_ptr: *const u8,
    body_len: usize,
    armed_count: u32,
    dark: u32,
) -> u64 {
    let file = read_str(file_ptr, file_len);
    let body = read_str(body_ptr, body_len);
    let findings = scan_text(if file.is_empty() { "SKILL.md" } else { file }, body);
    let report = summarize_report(1, findings);
    return_str(render_scorecard_svg(
        &report,
        armed_count as usize,
        dark != 0,
    ))
}
