//! TypeScript / JavaScript (Express / Fastify / Next.js / MCP) route, barrier, and function extractor.

use std::sync::OnceLock;

use ironforge_protocol::{SbmBarrier, SbmEntry};
use regex::Regex;

use super::sanitizer::{
    extract_brace_block, has_inline_brace_in_call, has_opening_brace_before_semicolon,
    inline_handler_opens_brace, sanitize_all_lines, SanitizedLine,
};
use super::{
    compute_barrier_ast_digest, compute_barrier_policy_digest, is_barrier_function_name,
    make_entry_id, static_regex, ExtractedBarrierDetail, FileExtractor, PendingRoute,
    SourceLanguage, TRUST_ZONE_EXTERNAL_OR_MCP,
};
use crate::clones::tokenize_canonical;

fn re_express_route() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    static_regex(
        &RE,
        r#"\b[A-Za-z_][A-Za-z0-9_]*\.(get|post|put|delete|patch|all)\(\s*["'`]([^"'`]+)["'`]\s*,\s*(.+)"#,
    )
}

fn re_mcp_ts_tool() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    static_regex(
        &RE,
        r#"\b[A-Za-z_][A-Za-z0-9_]*\.(?:tool|registerTool)\(\s*["'`]([^"'`]+)["'`]"#,
    )
}

/// Fast byte prefilter verifying a sanitized (`no_strings`) line contains a real Express/Fastify
/// route registration call with a string literal first argument before invoking regex once.
#[inline]
fn has_express_route_call(trimmed_no_str: &str) -> bool {
    let bytes = trimmed_no_str.as_bytes();
    if memchr::memchr(b'(', bytes).is_none() || memchr::memchr(b'.', bytes).is_none() {
        return false;
    }
    for verb in [".get(", ".post(", ".put(", ".delete(", ".patch(", ".all("] {
        let mut search_from = 0;
        while let Some(rel_idx) = trimmed_no_str[search_from..].find(verb) {
            let after_open = search_from + rel_idx + verb.len();
            let rest = trimmed_no_str[after_open..].trim_start();
            if rest.starts_with('"') || rest.starts_with('\'') || rest.starts_with('`') {
                return true;
            }
            search_from = after_open;
        }
    }
    false
}

/// Fast byte prefilter verifying a sanitized (`no_strings`) line contains `.tool(` or
/// `.registerTool(` with a string literal first argument before invoking regex once.
#[inline]
fn has_mcp_ts_tool_call(trimmed_no_str: &str) -> bool {
    let bytes = trimmed_no_str.as_bytes();
    if memchr::memchr(b'(', bytes).is_none() || memchr::memchr(b'.', bytes).is_none() {
        return false;
    }
    for verb in [".tool(", ".registerTool("] {
        let mut search_from = 0;
        while let Some(rel_idx) = trimmed_no_str[search_from..].find(verb) {
            let after_open = search_from + rel_idx + verb.len();
            let rest = trimmed_no_str[after_open..].trim_start();
            if rest.starts_with('"') || rest.starts_with('\'') || rest.starts_with('`') {
                return true;
            }
            search_from = after_open;
        }
    }
    false
}

pub(crate) fn scan_ts_js(state: &mut FileExtractor, rel: &str, content: &str) {
    let lines: Vec<&str> = content.lines().collect();
    let sanitized = sanitize_all_lines(&lines, SourceLanguage::TypeScriptJavaScript);

    let mut i = 0;
    while i < lines.len() {
        let trimmed_code = sanitized[i].no_comments.trim();
        let trimmed_no_str = sanitized[i].no_strings.trim();

        if trimmed_no_str.is_empty() {
            i += 1;
            continue;
        }

        // 1. Named functions & arrow functions
        if let Some((fn_name, fn_line, body, next_idx)) =
            extract_ts_function(&lines, &sanitized, i, trimmed_no_str)
        {
            let fn_id = format!("fn::{rel}::{fn_name}");
            let is_nextjs_route = is_nextjs_api_route(rel)
                && matches!(
                    fn_name.as_str(),
                    "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "handler"
                );
            let is_barrier_def = !is_nextjs_route && is_barrier_function_name(&fn_name);
            if is_barrier_def {
                let barrier_id = format!("barrier::{rel}::{fn_name}");
                state.add_barrier(ExtractedBarrierDetail {
                    barrier: SbmBarrier {
                        id: barrier_id,
                        kind: "AUTHZ_MIDDLEWARE".to_string(),
                        ast_digest: compute_barrier_ast_digest(&body),
                        policy_digest: compute_barrier_policy_digest(None),
                    },
                    name: fn_name.clone(),
                    file: rel.to_string(),
                    line: fn_line,
                    raw_body: body.clone(),
                });
            }
            let func = state.analyze_function_body(
                fn_id.clone(),
                fn_name.clone(),
                rel,
                fn_line,
                SourceLanguage::TypeScriptJavaScript,
                &body,
                &lines[i..next_idx],
                &sanitized[i..next_idx],
                is_barrier_def,
                is_nextjs_route,
            );
            state.functions.push(func);

            if is_nextjs_route {
                let route = format!(
                    "{} {}",
                    fn_name.to_ascii_uppercase(),
                    nextjs_route_path(rel)
                );
                let entry_id = make_entry_id(rel, &route);
                state.pending_routes.push(PendingRoute {
                    entry: SbmEntry {
                        id: entry_id,
                        trust_zone: TRUST_ZONE_EXTERNAL_OR_MCP.to_string(),
                        route,
                        file: rel.to_string(),
                    },
                    handler_name: Some(fn_name),
                    handler_node_id: Some(fn_id),
                    barrier_names: Vec::new(),
                    file: rel.to_string(),
                });
            }

            i = next_idx;
            continue;
        }

        // 2. Express / Fastify route registrations: `app.post("/path", authMw, handler)` or inline arrow
        if has_express_route_call(trimmed_no_str) {
            if let Some(re) = re_express_route() {
                if let Some(caps) = re.captures(trimmed_code) {
                    let method = caps
                        .get(1)
                        .map(|m| m.as_str().to_ascii_uppercase())
                        .unwrap_or_else(|| "ANY".to_string());
                    let path = caps.get(2).map(|m| m.as_str()).unwrap_or("/");
                    let rest = caps.get(3).map(|m| m.as_str()).unwrap_or("");
                    let route = format!("{method} {path}");
                    let entry_id = make_entry_id(rel, &route);
                    let line_no = (i + 1) as u32;

                    let (barriers, named_handler, has_inline_body) = parse_express_route_args(rest);

                    if has_inline_body {
                        let inline_has_brace =
                            inline_handler_opens_brace(trimmed_no_str, &lines, &sanitized, i);
                        let (body, end_idx) = if inline_has_brace {
                            extract_brace_block(&lines, i, false)
                        } else {
                            (lines[i].to_string(), i + 1)
                        };
                        let next_i = end_idx.max(i + 1);
                        let synth_name = format!("route_handler_L{line_no}");
                        let synth_id = format!("fn::{rel}::{synth_name}");
                        let mut func = state.analyze_function_body(
                            synth_id.clone(),
                            synth_name,
                            rel,
                            line_no,
                            SourceLanguage::TypeScriptJavaScript,
                            &body,
                            &lines[i..next_i],
                            &sanitized[i..next_i],
                            false,
                            true,
                        );
                        func.barrier_names.extend(barriers.clone());
                        state.functions.push(func);
                        state.pending_routes.push(PendingRoute {
                            entry: SbmEntry {
                                id: entry_id,
                                trust_zone: TRUST_ZONE_EXTERNAL_OR_MCP.to_string(),
                                route,
                                file: rel.to_string(),
                            },
                            handler_name: None,
                            handler_node_id: Some(synth_id),
                            barrier_names: barriers,
                            file: rel.to_string(),
                        });
                        i = next_i;
                        continue;
                    } else {
                        state.pending_routes.push(PendingRoute {
                            entry: SbmEntry {
                                id: entry_id,
                                trust_zone: TRUST_ZONE_EXTERNAL_OR_MCP.to_string(),
                                route,
                                file: rel.to_string(),
                            },
                            handler_name: named_handler,
                            handler_node_id: None,
                            barrier_names: barriers,
                            file: rel.to_string(),
                        });
                    }
                }
            }
        }

        // 3. MCP TypeScript SDK: `server.tool("tool_name", ...)` / `registerTool(...)`
        if has_mcp_ts_tool_call(trimmed_no_str) {
            if let Some(re) = re_mcp_ts_tool() {
                if let Some(caps) = re.captures(trimmed_code) {
                    let tool_name = caps.get(1).map(|m| m.as_str()).unwrap_or("unknown");
                    let route = format!("MCP {tool_name}");
                    let entry_id = make_entry_id(rel, &route);
                    let line_no = (i + 1) as u32;
                    let has_brace = has_inline_brace_in_call(&sanitized, i);
                    let (body, end_idx) = if has_brace {
                        extract_brace_block(&lines, i, false)
                    } else {
                        (lines[i].to_string(), i + 1)
                    };
                    let next_i = end_idx.max(i + 1);
                    let synth_name = format!("mcp_tool_{tool_name}");
                    let synth_id = format!("fn::{rel}::{synth_name}");
                    let func = state.analyze_function_body(
                        synth_id.clone(),
                        synth_name,
                        rel,
                        line_no,
                        SourceLanguage::TypeScriptJavaScript,
                        &body,
                        &lines[i..next_i],
                        &sanitized[i..next_i],
                        false,
                        true,
                    );
                    state.functions.push(func);
                    state.pending_routes.push(PendingRoute {
                        entry: SbmEntry {
                            id: entry_id,
                            trust_zone: TRUST_ZONE_EXTERNAL_OR_MCP.to_string(),
                            route,
                            file: rel.to_string(),
                        },
                        handler_name: None,
                        handler_node_id: Some(synth_id),
                        barrier_names: Vec::new(),
                        file: rel.to_string(),
                    });
                    i = next_i;
                    continue;
                }
            }
        }

        i += 1;
    }
}

fn extract_ts_function(
    lines: &[&str],
    sanitized: &[SanitizedLine<'_>],
    start: usize,
    trimmed: &str,
) -> Option<(String, u32, String, usize)> {
    // `export async function name(` or `function name(` (single-line or multi-line params)
    if let Some(pos) = trimmed.find("function ") {
        let before = &trimmed[..pos];
        if before.is_empty()
            || before
                .split_whitespace()
                .all(|w| matches!(w, "export" | "default" | "async"))
        {
            let rest = &trimmed[pos + "function ".len()..];
            let name: String = rest
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '$')
                .collect();
            if !name.is_empty() && has_opening_brace_before_semicolon(sanitized, start) {
                let (body, end) = extract_brace_block(lines, start, false);
                return Some((name, (start + 1) as u32, body, end));
            }
        }
    }

    // `export const name = async (...) => {` or `const name = (...) => expr`
    let stripped = trimmed.strip_prefix("export ").unwrap_or(trimmed);
    let after_kw = stripped
        .strip_prefix("const ")
        .or_else(|| stripped.strip_prefix("let "))
        .or_else(|| stripped.strip_prefix("var "))?;
    if !after_kw.contains("=>") {
        return None;
    }
    let (lhs, rhs) = after_kw.split_once('=')?;
    let name = lhs.split(':').next().unwrap_or(lhs).trim();
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_alphanumeric() || c == '_' || c == '$')
    {
        return None;
    }
    let after_arrow = rhs.split_once("=>").map(|(_, tail)| tail).unwrap_or("");
    if after_arrow.contains('{') {
        let (body, end) = extract_brace_block(lines, start, false);
        Some((name.to_string(), (start + 1) as u32, body, end))
    } else {
        Some((
            name.to_string(),
            (start + 1) as u32,
            lines[start].trim().to_string(),
            start + 1,
        ))
    }
}

/// Splits top-level comma-separated route arguments (respecting nested `()`, `{}`, `[]`, and
/// quoted strings) and stops at the closing `)` of the route registration call.
fn split_top_level_route_args(rest: &str) -> Vec<&str> {
    let mut args = Vec::new();
    let bytes = rest.as_bytes();
    let mut paren: usize = 0;
    let mut brace: usize = 0;
    let mut bracket: usize = 0;
    let mut in_str: Option<u8> = None;
    let mut start = 0;
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_str {
            if b == b'\\' && q != b'`' {
                i += 1;
                if i < bytes.len() {
                    if let Some(ch) = rest[i..].chars().next() {
                        i += ch.len_utf8();
                    } else {
                        i += 1;
                    }
                }
                continue;
            }
            if b == q {
                in_str = None;
            }
            i += 1;
            continue;
        }

        match b {
            b'"' | b'\'' | b'`' => in_str = Some(b),
            b'(' => paren += 1,
            b')' => {
                if paren == 0 && brace == 0 && bracket == 0 {
                    let piece = rest[start..i].trim();
                    if !piece.is_empty() {
                        args.push(piece);
                    }
                    return args;
                }
                paren = paren.saturating_sub(1);
            }
            b'{' => brace += 1,
            b'}' => brace = brace.saturating_sub(1),
            b'[' => bracket += 1,
            b']' => bracket = bracket.saturating_sub(1),
            b',' if paren == 0 && brace == 0 && bracket == 0 => {
                let piece = rest[start..i].trim();
                if !piece.is_empty() {
                    args.push(piece);
                }
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }

    let tail = rest[start..].trim().trim_end_matches(';').trim();
    if !tail.is_empty() {
        args.push(tail);
    }
    args
}

pub(crate) fn parse_express_route_args(rest: &str) -> (Vec<String>, Option<String>, bool) {
    let args = split_top_level_route_args(rest);
    if args.is_empty() {
        return (Vec::new(), None, false);
    }

    let last = args[args.len() - 1];
    let has_inline = last.contains("=>")
        || last.starts_with("function(")
        || last.starts_with("function (")
        || last.starts_with("async function")
        || last.starts_with("func(")
        || last.starts_with("func (");

    let mut barriers = Vec::new();
    let mw_slice = &args[..args.len() - 1];
    for &mw in mw_slice {
        if mw.starts_with('{') {
            if mw.contains("preHandler") || mw.contains("onRequest") {
                for tok in tokenize_canonical(mw) {
                    if is_barrier_function_name(&tok) && !barriers.contains(&tok) {
                        barriers.push(tok);
                    }
                }
            }
            continue;
        }
        let leaf = mw.rsplit('.').next().unwrap_or(mw).trim();
        if !leaf.is_empty()
            && leaf.chars().all(|c| c.is_alphanumeric() || c == '_')
            && !barriers.contains(&leaf.to_string())
        {
            barriers.push(leaf.to_string());
        }
    }

    if has_inline {
        (barriers, None, true)
    } else {
        let handler = last
            .trim_end_matches([')', ';', ' '])
            .rsplit('.')
            .next()
            .map(str::trim)
            .filter(|h| !h.is_empty())
            .map(str::to_string);
        (barriers, handler, false)
    }
}

fn is_nextjs_api_route(rel: &str) -> bool {
    (rel.contains("/api/") || rel.starts_with("api/"))
        && (rel.ends_with("route.ts") || rel.ends_with("route.js") || rel.contains("pages/api/"))
}

fn nextjs_route_path(rel: &str) -> String {
    let trimmed = rel
        .trim_start_matches("src/")
        .trim_start_matches("app")
        .trim_start_matches("pages")
        .trim_end_matches("/route.ts")
        .trim_end_matches("/route.js")
        .trim_end_matches(".ts")
        .trim_end_matches(".js");
    if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    }
}
