//! Rust (Axum / Actix-web / MCP) and Go (`net/http` / Gin / Echo / Chi) extractors.

use std::borrow::Cow;
use std::sync::OnceLock;

use ironforge_protocol::{SbmBarrier, SbmEntry};
use regex::Regex;

use super::imports::{extract_go_imports, extract_rust_imports};
use super::sanitizer::{
    extract_brace_block_slice, has_inline_brace_in_call, has_opening_brace_before_semicolon,
    sanitize_all_lines, skip_rust_cfg_test_item, split_lines_with_spans, LineView, SanitizedLine,
};
use super::ts_js::parse_express_route_args_with_imports;
use super::{
    compute_barrier_ast_digest, compute_barrier_policy_digest, is_barrier_function_name,
    make_entry_id, static_regex, ExtractedBarrierDetail, FileExtractor, PendingRoute,
    SourceLanguage, TRUST_ZONE_EXTERNAL_OR_MCP,
};

fn re_axum_route() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    static_regex(
        &RE,
        r#"\.route\(\s*"([^"]+)"\s*,\s*(get|post|put|delete|patch|any)\(\s*([A-Za-z_][A-Za-z0-9_:]*)\s*\)"#,
    )
}

fn re_axum_layer() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    static_regex(
        &RE,
        r#"(?i)\.(?:route_)?layer\([^)]*\b((?:[A-Za-z_][A-Za-z0-9_]*)?(?:auth|admin|guard|jwt|rbac|verify|tenant)[A-Za-z0-9_]*)\b"#,
    )
}

fn re_go_handle_func() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    static_regex(
        &RE,
        r#"\.HandleFunc\(\s*"([^"]+)"\s*,\s*([A-Za-z_][A-Za-z0-9_\.]*)"#,
    )
}

fn re_go_gin_route() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    static_regex(
        &RE,
        r#"\b[A-Za-z_][A-Za-z0-9_]*\.(GET|POST|PUT|DELETE|PATCH)\(\s*"([^"]+)"\s*,\s*(.+)"#,
    )
}

/// Fast byte prefilter verifying a sanitized Go line contains a Gin/Echo uppercase HTTP verb call
/// with a double-quoted path before running `re_go_gin_route` once.
#[inline]
fn has_go_gin_route_call(trimmed_no_str: &str) -> bool {
    let bytes = trimmed_no_str.as_bytes();
    if memchr::memchr(b'(', bytes).is_none() || memchr::memchr(b'.', bytes).is_none() {
        return false;
    }
    for verb in [".GET(", ".POST(", ".PUT(", ".DELETE(", ".PATCH("] {
        let mut search_from = 0;
        while let Some(rel_idx) = trimmed_no_str[search_from..].find(verb) {
            let after_open = search_from + rel_idx + verb.len();
            if trimmed_no_str[after_open..].trim_start().starts_with('"') {
                return true;
            }
            search_from = after_open;
        }
    }
    false
}

pub(crate) fn scan_rust(state: &mut FileExtractor, rel: &str, content: &str) {
    let view = split_lines_with_spans(content);
    let sanitized = sanitize_all_lines(&view.lines, SourceLanguage::Rust);
    extract_rust_imports(&sanitized, &mut state.imports);

    // Pass 1: Capture all Axum `.route(...)` registrations anywhere in non-test code
    // (including inside `fn router()` / `fn main()`).
    let mut r_idx = 0;
    while r_idx < view.lines.len() {
        let trimmed_code = sanitized[r_idx].no_comments.trim();
        let trimmed_no_str = sanitized[r_idx].no_strings.trim();

        if trimmed_no_str.is_empty() {
            r_idx += 1;
            continue;
        }
        if trimmed_code.starts_with("#[cfg(test)]") {
            r_idx = skip_rust_cfg_test_item(&view.lines, &sanitized, r_idx);
            continue;
        }
        if trimmed_no_str.contains(".route(") {
            if let Some(re) = re_axum_route() {
                for caps in re.captures_iter(trimmed_code) {
                    let path = caps.get(1).map(|m| m.as_str()).unwrap_or("/");
                    let method = caps
                        .get(2)
                        .map(|m| m.as_str().to_ascii_uppercase())
                        .unwrap_or_else(|| "ANY".to_string());
                    let handler = caps.get(3).map(|m| m.as_str()).unwrap_or("");
                    let route = format!("{method} {path}");
                    let entry_id = make_entry_id(rel, &route);
                    let mut barriers = Vec::new();
                    if let Some(re_layer) = re_axum_layer() {
                        if let Some(lcaps) = re_layer.captures(trimmed_code) {
                            if let Some(m) = lcaps.get(1) {
                                barriers.push(m.as_str().to_string());
                            }
                        } else if let Some(next_line) = view.lines.get(r_idx + 1) {
                            let next_trim = next_line.trim();
                            if next_trim.starts_with(".layer(")
                                || next_trim.starts_with(".route_layer(")
                            {
                                if let Some(lcaps) = re_layer.captures(next_trim) {
                                    if let Some(m) = lcaps.get(1) {
                                        barriers.push(m.as_str().to_string());
                                    }
                                }
                            }
                        }
                    }
                    state.pending_routes.push(PendingRoute {
                        entry: SbmEntry {
                            id: entry_id,
                            trust_zone: TRUST_ZONE_EXTERNAL_OR_MCP.to_string(),
                            route,
                            file: rel.to_string(),
                        },
                        handler_name: Some(handler.to_string()),
                        handler_node_id: None,
                        barrier_names: barriers,
                        file: rel.to_string(),
                    });
                }
            }
        }
        r_idx += 1;
    }

    // Pass 2: Extract Rust function definitions, Actix/MCP route attributes, and barriers.
    let mut i = 0;
    while i < view.lines.len() {
        let trimmed_code = sanitized[i].no_comments.trim();
        let trimmed_no_str = sanitized[i].no_strings.trim();

        if trimmed_no_str.is_empty() {
            i += 1;
            continue;
        }

        if trimmed_code.starts_with("#[cfg(test)]") {
            i = skip_rust_cfg_test_item(&view.lines, &sanitized, i);
            continue;
        }

        // Collect Actix / MCP attributes before `fn` (allowing doc comments and blank lines between)
        let mut attrs = Vec::new();
        let attr_start = i;
        let mut j = i;
        if trimmed_code.starts_with("#[") {
            while j < view.lines.len() {
                let tc = sanitized[j].no_comments.trim();
                let ns = sanitized[j].no_strings.trim();
                if tc.starts_with("#[") {
                    attrs.push(tc.to_string());
                    j += 1;
                } else if ns.is_empty() {
                    j += 1;
                } else {
                    break;
                }
            }
        }

        if j < view.lines.len() {
            let fn_trimmed = sanitized[j].no_comments.trim();
            if let Some((fn_name, fn_line, body_cow, next_idx)) =
                extract_rust_fn(content, &view, &sanitized, j, fn_trimmed)
            {
                let body = body_cow.as_ref();
                let fn_id = format!("fn::{rel}::{fn_name}");
                let mut route_spec: Option<String> = None;
                let mut barriers = Vec::new();

                for attr in &attrs {
                    if let Some(r) = parse_actix_attr(attr, &fn_name) {
                        route_spec = Some(r);
                    }
                    if attr.contains("protect(") || attr.contains("require_auth") {
                        barriers.push("actix_protect".to_string());
                    }
                }

                // Check Rust extractor-based auth parameters across the FULL function signature
                // (before the opening `{`), supporting multi-line parameter lists.
                let sig_header = body.split('{').next().unwrap_or(body);
                for extractor_guard in [
                    "AdminUser",
                    "AuthUser",
                    "AuthenticatedUser",
                    "VerifiedClaims",
                    "RequireAuth",
                ] {
                    if sig_header.contains(extractor_guard) {
                        barriers.push(extractor_guard.to_string());
                    }
                }

                let is_barrier_def = is_barrier_function_name(&fn_name);
                if is_barrier_def {
                    let barrier_id = format!("barrier::{rel}::{fn_name}");
                    state.add_barrier(ExtractedBarrierDetail {
                        barrier: SbmBarrier {
                            id: barrier_id,
                            kind: "AUTHZ_GUARD".to_string(),
                            ast_digest: compute_barrier_ast_digest(body),
                            policy_digest: compute_barrier_policy_digest(None),
                        },
                        name: fn_name.clone(),
                        file: rel.to_string(),
                        line: fn_line,
                        raw_body: body.to_string(),
                    });
                }

                let mut func = state.analyze_function_body(
                    fn_id.clone(),
                    fn_name.clone(),
                    rel,
                    fn_line,
                    SourceLanguage::Rust,
                    body,
                    &view.lines[j..next_idx],
                    &sanitized[j..next_idx],
                    is_barrier_def,
                    route_spec.is_some(),
                );
                func.barrier_names.extend(barriers.clone());
                state.functions.push(func);

                if let Some(route) = route_spec {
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
                        barrier_names: barriers,
                        file: rel.to_string(),
                    });
                }

                i = next_idx;
                continue;
            }
        }

        i = attr_start + 1;
    }
}

pub(crate) fn scan_go(state: &mut FileExtractor, rel: &str, content: &str) {
    let view = split_lines_with_spans(content);
    let sanitized = sanitize_all_lines(&view.lines, SourceLanguage::Go);
    extract_go_imports(&sanitized, &mut state.imports);

    // Pass 1: Capture all `HandleFunc` and Gin/Echo route registrations anywhere in the file
    // (typically inside `func main()` / `func setup(r *gin.Engine)`).
    for (idx, sline) in sanitized.iter().enumerate() {
        let trimmed_code = sline.no_comments.trim();
        let trimmed_no_str = sline.no_strings.trim();
        if trimmed_no_str.is_empty() {
            continue;
        }
        if trimmed_no_str.contains(".HandleFunc(") {
            if let Some(re) = re_go_handle_func() {
                if let Some(caps) = re.captures(trimmed_code) {
                    let raw_path = caps.get(1).map(|m| m.as_str()).unwrap_or("/");
                    let handler = caps.get(2).map(|m| m.as_str()).unwrap_or("");
                    let route = if raw_path.contains(' ') {
                        raw_path.to_string()
                    } else {
                        format!("ANY {raw_path}")
                    };
                    let entry_id = make_entry_id(rel, &route);
                    let is_inline_anon =
                        handler == "func" && has_inline_brace_in_call(&sanitized, idx);
                    if is_inline_anon {
                        let line_no = (idx + 1) as u32;
                        let (body_cow, end_idx) =
                            extract_brace_block_slice(content, &view, idx, false);
                        let end = end_idx.max(idx + 1);
                        let synth_name = format!("go_handler_L{line_no}");
                        let synth_id = format!("fn::{rel}::{synth_name}");
                        let func = state.analyze_function_body(
                            synth_id.clone(),
                            synth_name,
                            rel,
                            line_no,
                            SourceLanguage::Go,
                            body_cow.as_ref(),
                            &view.lines[idx..end],
                            &sanitized[idx..end],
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
                    } else {
                        state.pending_routes.push(PendingRoute {
                            entry: SbmEntry {
                                id: entry_id,
                                trust_zone: TRUST_ZONE_EXTERNAL_OR_MCP.to_string(),
                                route,
                                file: rel.to_string(),
                            },
                            handler_name: Some(handler.to_string()),
                            handler_node_id: None,
                            barrier_names: Vec::new(),
                            file: rel.to_string(),
                        });
                    }
                }
            }
        }

        if has_go_gin_route_call(trimmed_no_str) {
            if let Some(re) = re_go_gin_route() {
                if let Some(caps) = re.captures(trimmed_code) {
                    let method = caps
                        .get(1)
                        .map(|m| m.as_str().to_ascii_uppercase())
                        .unwrap_or_else(|| "ANY".to_string());
                    let path = caps.get(2).map(|m| m.as_str()).unwrap_or("/");
                    let rest = caps.get(3).map(|m| m.as_str()).unwrap_or("");
                    let route = format!("{method} {path}");
                    let entry_id = make_entry_id(rel, &route);
                    let (barriers, named_handler, has_inline) =
                        parse_express_route_args_with_imports(rest, &state.imports);
                    if has_inline && has_inline_brace_in_call(&sanitized, idx) {
                        let line_no = (idx + 1) as u32;
                        let (body_cow, end_idx) =
                            extract_brace_block_slice(content, &view, idx, false);
                        let end = end_idx.max(idx + 1);
                        let synth_name = format!("gin_handler_L{line_no}");
                        let synth_id = format!("fn::{rel}::{synth_name}");
                        let mut func = state.analyze_function_body(
                            synth_id.clone(),
                            synth_name,
                            rel,
                            line_no,
                            SourceLanguage::Go,
                            body_cow.as_ref(),
                            &view.lines[idx..end],
                            &sanitized[idx..end],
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
    }

    // Pass 2: Extract Go function definitions & middleware barriers.
    let mut i = 0;
    while i < view.lines.len() {
        if sanitized[i].no_strings.trim().is_empty() {
            i += 1;
            continue;
        }
        if let Some((fn_name, fn_line, body_cow, next_idx)) = extract_go_func(
            content,
            &view,
            &sanitized,
            i,
            sanitized[i].no_comments.trim(),
        ) {
            let body = body_cow.as_ref();
            let fn_id = format!("fn::{rel}::{fn_name}");
            let is_barrier_def = is_barrier_function_name(&fn_name);
            if is_barrier_def {
                let barrier_id = format!("barrier::{rel}::{fn_name}");
                state.add_barrier(ExtractedBarrierDetail {
                    barrier: SbmBarrier {
                        id: barrier_id,
                        kind: "AUTHZ_MIDDLEWARE".to_string(),
                        ast_digest: compute_barrier_ast_digest(body),
                        policy_digest: compute_barrier_policy_digest(None),
                    },
                    name: fn_name.clone(),
                    file: rel.to_string(),
                    line: fn_line,
                    raw_body: body.to_string(),
                });
            }
            let func = state.analyze_function_body(
                fn_id,
                fn_name,
                rel,
                fn_line,
                SourceLanguage::Go,
                body,
                &view.lines[i..next_idx],
                &sanitized[i..next_idx],
                is_barrier_def,
                false,
            );
            state.functions.push(func);
            i = next_idx;
            continue;
        }
        i += 1;
    }
}

fn extract_rust_fn<'a>(
    content: &'a str,
    view: &LineView<'a>,
    sanitized: &[SanitizedLine<'a>],
    start: usize,
    trimmed: &str,
) -> Option<(String, u32, Cow<'a, str>, usize)> {
    let pos = trimmed.find("fn ")?;
    let before = &trimmed[..pos];
    let valid_prefix = before.split_whitespace().all(|w| {
        matches!(w, "pub" | "async" | "const" | "extern" | "unsafe") || w.starts_with("pub(")
    });
    if !valid_prefix {
        return None;
    }
    let rest = &trimmed[pos + 3..];
    let name: String = rest
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect();
    if name.is_empty() {
        return None;
    }
    if !has_opening_brace_before_semicolon(sanitized, start) {
        return None;
    }
    let (body, end) = extract_brace_block_slice(content, view, start, true);
    Some((name, (start + 1) as u32, body, end))
}

fn extract_go_func<'a>(
    content: &'a str,
    view: &LineView<'a>,
    sanitized: &[SanitizedLine<'a>],
    start: usize,
    trimmed: &str,
) -> Option<(String, u32, Cow<'a, str>, usize)> {
    let rest = trimmed.strip_prefix("func ")?;
    let after_recv = if rest.starts_with('(') {
        let (_, after) = rest.split_once(')')?;
        after.trim_start()
    } else {
        rest
    };
    let name: String = after_recv
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect();
    if name.is_empty() {
        return None;
    }
    if !has_opening_brace_before_semicolon(sanitized, start) {
        return None;
    }
    let (body, end) = extract_brace_block_slice(content, view, start, false);
    Some((name, (start + 1) as u32, body, end))
}

fn parse_actix_attr(attr: &str, fn_name: &str) -> Option<String> {
    for (kw, method) in [
        ("#[get(", "GET"),
        ("#[post(", "POST"),
        ("#[put(", "PUT"),
        ("#[delete(", "DELETE"),
        ("#[patch(", "PATCH"),
    ] {
        if let Some(rest) = attr.strip_prefix(kw) {
            let path = rest.trim_start().strip_prefix('"')?.split('"').next()?;
            return Some(format!("{method} {path}"));
        }
    }
    if attr.starts_with("#[tool") {
        return Some(format!("MCP {fn_name}"));
    }
    None
}
