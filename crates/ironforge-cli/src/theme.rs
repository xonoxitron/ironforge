//! Molten-Steel ANSI terminal theme and table rendering helpers (`owo-colors`).
//!
//! Automatically respects `NO_COLOR` and provides crisp, aligned tables, badges,
//! section banners, and digest formatting without panicking.

use std::env;

use ironforge_cleanroom::Severity;
use owo_colors::{OwoColorize as _, Rgb};

/// Molten Ember Orange (`#FF6B35`) - primary IRONFORGE forge accent.
pub const MOLTEN: Rgb = Rgb(255, 107, 53);
/// Forge Gold / Amber (`#FFB84D`) - warnings, key highlights, timings.
pub const AMBER: Rgb = Rgb(255, 184, 77);
/// Forged Steel Slate (`#94A3B8`) - borders, labels, secondary metadata.
pub const STEEL: Rgb = Rgb(148, 163, 184);
/// Tempered Steel Blue (`#6495ED`) - cryptographic digests, URIs, schemas.
pub const STEEL_BLUE: Rgb = Rgb(100, 149, 237);
/// Verified Emerald (`#2ECC71`) - PASS / VERIFIED / KILLED / SEALED.
pub const EMERALD: Rgb = Rgb(46, 204, 113);
/// Molten Crimson (`#EF4444`) - FAIL / BLOCKED / CRITICAL.
pub const CRIMSON: Rgb = Rgb(239, 68, 68);
/// Bright White (`#F8FAFC`) - crisp primary headings and values.
pub const WHITE: Rgb = Rgb(248, 250, 252);

/// Returns `true` when ANSI color output should be emitted.
#[must_use]
pub fn use_color() -> bool {
    env::var_os("NO_COLOR").is_none()
}

/// Formats text in Molten Ember Orange + bold.
#[must_use]
pub fn molten_bold(s: &str) -> String {
    if use_color() {
        format!("{}", s.color(MOLTEN).bold())
    } else {
        s.to_string()
    }
}

/// Formats text in Forge Gold / Amber + bold.
#[must_use]
pub fn amber_bold(s: &str) -> String {
    if use_color() {
        format!("{}", s.color(AMBER).bold())
    } else {
        s.to_string()
    }
}

/// Formats text in Forged Steel Slate.
#[must_use]
pub fn steel(s: &str) -> String {
    if use_color() {
        format!("{}", s.color(STEEL))
    } else {
        s.to_string()
    }
}

/// Formats text in Tempered Steel Blue (digests, URIs).
#[must_use]
pub fn steel_blue(s: &str) -> String {
    if use_color() {
        format!("{}", s.color(STEEL_BLUE))
    } else {
        s.to_string()
    }
}

/// Formats text in Verified Emerald + bold.
#[must_use]
pub fn emerald_bold(s: &str) -> String {
    if use_color() {
        format!("{}", s.color(EMERALD).bold())
    } else {
        s.to_string()
    }
}

/// Formats text in Molten Crimson + bold.
#[must_use]
pub fn crimson_bold(s: &str) -> String {
    if use_color() {
        format!("{}", s.color(CRIMSON).bold())
    } else {
        s.to_string()
    }
}

/// Formats text in crisp bright white + bold.
#[must_use]
pub fn white_bold(s: &str) -> String {
    if use_color() {
        format!("{}", s.color(WHITE).bold())
    } else {
        s.to_string()
    }
}

/// Renders a colorized `[PASS]` / `[VERIFIED]` / `[SEALED]` badge.
#[must_use]
pub fn badge_pass(label: &str) -> String {
    let raw = format!(" {label} ");
    if use_color() {
        format!("{}", raw.black().on_color(EMERALD).bold())
    } else {
        format!("[{label}]")
    }
}

/// Renders a colorized `[WARN]` badge.
#[must_use]
pub fn badge_warn(label: &str) -> String {
    let raw = format!(" {label} ");
    if use_color() {
        format!("{}", raw.black().on_color(AMBER).bold())
    } else {
        format!("[{label}]")
    }
}

/// Renders a colorized `[FAIL]` / `[BLOCKED]` badge.
#[must_use]
pub fn badge_fail(label: &str) -> String {
    let raw = format!(" {label} ");
    if use_color() {
        format!("{}", raw.color(WHITE).on_color(CRIMSON).bold())
    } else {
        format!("[{label}]")
    }
}

/// Renders a colorized Molten-Steel info/gate badge.
#[must_use]
pub fn badge_gate(label: &str) -> String {
    let raw = format!(" {label} ");
    if use_color() {
        format!("{}", raw.black().on_color(MOLTEN).bold())
    } else {
        format!("[{label}]")
    }
}

/// Renders a severity badge aligned for tabular output.
#[must_use]
pub fn severity_label(severity: Severity) -> String {
    match severity {
        Severity::Critical => crimson_bold("CRITICAL"),
        Severity::High => molten_bold("HIGH"),
        Severity::Medium => amber_bold("MEDIUM"),
        Severity::Low => steel_blue("LOW"),
        Severity::Info => steel("INFO"),
    }
}

/// Prints the compact Molten-Steel IRONFORGE command banner.
pub fn print_banner(command_title: &str, subtitle: &str) {
    let rule = "━".repeat(78);
    println!("{}", steel(&rule));
    println!(
        "  {}  {}  {}",
        molten_bold("IRONFORGE"),
        steel("│"),
        white_bold(command_title)
    );
    println!("  {}", steel(subtitle));
    println!("{}", steel(&rule));
}

/// Prints a section divider inside multi-stage reports (`demo`, `scan`, `cra-report`).
pub fn print_section(tag: &str, title: &str) {
    println!();
    println!("{} {}", badge_gate(tag), white_bold(title));
    println!("{}", steel(&"─".repeat(78)));
}

/// Prints an aligned key-value detail row.
pub fn print_kv(key: &str, value: &str) {
    let padded = format!("{key:<24}");
    println!("  {} {}", steel(&padded), value);
}

/// Shortens long prefixed digests (`blake3:<64-hex>`) for compact table cells while preserving
/// prefix + 12 leading + 6 trailing hex characters.
#[must_use]
pub fn short_digest(digest: &str) -> String {
    if let Some((prefix, body)) = digest.split_once(':') {
        let count = body.chars().count();
        if count > 22 {
            let head: String = body.chars().take(12).collect();
            let tail: String = body.chars().skip(count - 6).collect();
            return format!("{prefix}:{head}…{tail}");
        }
    } else {
        let count = digest.chars().count();
        if count > 22 {
            let head: String = digest.chars().take(12).collect();
            let tail: String = digest.chars().skip(count - 6).collect();
            return format!("{head}…{tail}");
        }
    }
    digest.to_string()
}

/// Truncates a string to at most `max_chars` Unicode scalar values, appending `…` if needed.
#[must_use]
pub fn truncate_chars(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars || max_chars < 2 {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max_chars - 1).collect();
    out.push('…');
    out
}

/// Renders a crisp UTF-8 box table with plain-text width calculation (so ANSI escapes never break
/// column alignment). Each cell is `(plain_text, rendered_text)`.
pub fn print_table(headers: &[&str], rows: &[Vec<(String, String)>]) {
    let cols = headers.len();
    let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
    for row in rows {
        for (i, (plain, _)) in row.iter().enumerate().take(cols) {
            widths[i] = widths[i].max(plain.chars().count());
        }
    }

    let make_border = |left: &str, mid: &str, right: &str| -> String {
        let mut s = String::from("  ");
        s.push_str(left);
        for (i, w) in widths.iter().enumerate() {
            s.push_str(&"─".repeat(w + 2));
            if i + 1 < cols {
                s.push_str(mid);
            }
        }
        s.push_str(right);
        steel(&s)
    };

    println!("{}", make_border("┌", "┬", "┐"));

    // Header row
    print!("  {}", steel("│"));
    for (i, h) in headers.iter().enumerate() {
        let pad = widths[i].saturating_sub(h.chars().count());
        print!(" {}{} {}", amber_bold(h), " ".repeat(pad), steel("│"));
    }
    println!();
    println!("{}", make_border("├", "┼", "┤"));

    // Data rows
    for row in rows {
        print!("  {}", steel("│"));
        for (i, w) in widths.iter().enumerate() {
            let (plain, rendered) = row
                .get(i)
                .map(|(p, r)| (p.as_str(), r.as_str()))
                .unwrap_or(("", ""));
            let pad = w.saturating_sub(plain.chars().count());
            print!(" {}{} {}", rendered, " ".repeat(pad), steel("│"));
        }
        println!();
    }

    println!("{}", make_border("└", "┴", "┘"));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_digest_and_truncate_chars_handle_multibyte_utf8_without_panicking() {
        let ascii = "blake3:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert_eq!(short_digest(ascii), "blake3:0123456789ab…abcdef");

        // Multi-byte UTF-8 body > 22 chars must never panic on char boundaries!
        let utf8_prefixed = "blake3:🚀🎉🔥αβγδεζηθικλμνξοπρστυφχψω";
        let shortened = short_digest(utf8_prefixed);
        assert!(shortened.starts_with("blake3:🚀🎉🔥αβγδεζηθι…"));
        assert!(shortened.ends_with("υφχψω"));

        let utf8_plain = "🚀🎉🔥αβγδεζηθικλμνξοπρστυφχψω";
        let shortened_plain = short_digest(utf8_plain);
        assert!(shortened_plain.starts_with("🚀🎉🔥αβγδεζηθι…"));

        assert_eq!(truncate_chars("🚀🎉🔥abc", 4), "🚀🎉🔥…");
        assert_eq!(truncate_chars("ok", 10), "ok");
    }
}
