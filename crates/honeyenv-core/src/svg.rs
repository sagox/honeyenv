//! Adaptive Dark/Light SVG Security Scorecard & Trap Badge generator (zero <style> tags).

use crate::crypto::xml_escape;
use crate::scanner::{ScanReport, Severity};

pub fn render_scorecard_svg(report: &ScanReport, armed_count: usize, dark: bool) -> String {
    let (bg, panel, border, text, muted) = if dark {
        ("#0d1117", "#161b22", "#30363d", "#e6edf3", "#8b949e")
    } else {
        ("#ffffff", "#f6f8fa", "#d0d7de", "#1f2328", "#656d76")
    };

    let (accent, status_bg, status_fg) = if report
        .findings
        .iter()
        .any(|f| f.severity == Severity::Critical)
    {
        ("#f85149", "#3d1a1a", "#ff7b72")
    } else if report.findings.iter().any(|f| f.severity == Severity::High) {
        ("#d29922", "#33250c", "#e3b341")
    } else {
        ("#3fb950", "#132e1e", "#56d364")
    };

    let crit = report
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Critical)
        .count();
    let high = report
        .findings
        .iter()
        .filter(|f| f.severity == Severity::High)
        .count();
    let med = report
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Medium)
        .count();

    let mut rows = String::new();
    if report.findings.is_empty() {
        rows.push_str(&format!(
            r#"<rect x="28" y="138" width="764" height="58" rx="8" fill="{panel}" stroke="{border}" stroke-width="1"/>
<text x="48" y="172" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="14" fill="{status_fg}">✓ 0 prompt injections, 0 Unicode tag smuggling, 0 wfx CI secret exfils · {armed_count} decoy keys armed</text>"#
        ));
    } else {
        for (i, f) in report.findings.iter().take(4).enumerate() {
            let y = 138 + i * 44;
            let badge_fill = match f.severity {
                Severity::Critical => "#f85149",
                Severity::High => "#d29922",
                Severity::Medium => "#58a6ff",
                Severity::Low => "#8b949e",
            };
            let y_badge = y + 8;
            let y_txt = y + 22;
            let rule_esc = xml_escape(&f.rule_id);
            let title_short: String = f.title.chars().take(54).collect();
            let title_esc = xml_escape(&title_short);
            let file_esc = xml_escape(&f.file);
            let line_num = f.line;
            rows.push_str(&format!(
                r##"<rect x="28" y="{y}" width="764" height="36" rx="7" fill="{panel}" stroke="{border}" stroke-width="1"/>
<rect x="40" y="{y_badge}" width="92" height="20" rx="4" fill="{badge_fill}"/>
<text x="86" y="{y_txt}" text-anchor="middle" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="11" font-weight="700" fill="#ffffff">{rule_esc}</text>
<text x="144" y="{y_txt}" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="12" fill="{text}">{title_esc} ({file_esc}:{line_num})</text>"##
            ));
        }
    }

    let height = if report.findings.is_empty() {
        224
    } else {
        150 + report.findings.len().min(4) * 44
    };
    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="820" height="{height}" viewBox="0 0 820 {height}" role="img" aria-label="honeyenv Security &amp; Canary Scorecard">
<rect width="820" height="{height}" rx="12" fill="{bg}" stroke="{border}" stroke-width="1.5"/>
<rect x="28" y="22" width="764" height="96" rx="10" fill="{panel}" stroke="{border}" stroke-width="1"/>
<text x="48" y="54" font-family="system-ui,-apple-system,Segoe UI,sans-serif" font-size="20" font-weight="700" fill="{text}">honeyenv Tripwire &amp; Supply-Chain Scorecard</text>
<text x="48" y="80" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="13" fill="{muted}">Files: {}  ·  Armed Canaries: {armed_count}  ·  Crit: {crit}  High: {high}  Med: {med}</text>
<rect x="48" y="92" width="212" height="16" rx="4" fill="{status_bg}"/>
<text x="154" y="104" text-anchor="middle" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="11" font-weight="700" fill="{status_fg}">{}</text>
<circle cx="742" cy="70" r="34" fill="{bg}" stroke="{accent}" stroke-width="4"/>
<text x="742" y="75" text-anchor="middle" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="20" font-weight="700" fill="{accent}">{}</text>
{rows}
</svg>"##,
        report.files_scanned,
        xml_escape(&report.verdict),
        report.score,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::summarize_report;

    #[test]
    fn renders_svg_without_style_tags() {
        let rep = summarize_report(4, vec![]);
        let svg = render_scorecard_svg(&rep, 7, true);
        assert!(svg.contains("<svg"));
        assert!(!svg.contains("<style"));
        assert!(svg.contains("CLEAN &amp; ARMED"));
    }
}
