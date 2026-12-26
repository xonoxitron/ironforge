//! Python (FastAPI / Flask / Django / MCP) route, barrier, import, and function extractor.

use std::borrow::Cow;
use std::sync::OnceLock;

use ironforge_protocol::{SbmBarrier, SbmEntry};
use regex::Regex;

use super::imports::{extract_python_imports, FileImport};
use super::sanitizer::{
    paren_delta, sanitize_all_lines, slice_line_range, split_lines_with_spans, LineView,
    SanitizedLine,
};
use super::sinks::extract_async_consume_topics;
use super::{
    compute_barrier_ast_digest, compute_barrier_policy_digest, is_barrier_function_name,
    make_entry_id, static_regex, ExtractedBarrierDetail, FileExtractor, PendingRoute,
    SourceLanguage, TRUST_ZONE_EXTERNAL_OR_MCP,
};

fn re_django_path() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    static_regex(
        &RE,
        r#"(?:re_)?path\(\s*["']([^"']+)["']\s*,\s*([A-Za-z_][A-Za-z0-9_\.]*)"#,
    )
}

fn re_py_route_dec() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    static_regex(
        &RE,
        r#"@[A-Za-z_][A-Za-z0-9_]*\.(get|post|put|delete|patch|route|api_route)\(\s*["']([^"']+)["']"#,
    )
}

fn re_py_mcp_dec() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    static_regex(&RE, r#"@[A-Za-z_][A-Za-z0-9_]*\.tool\("#)
}

fn re_py_depends() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    static_regex(
        &RE,
        r#"(?:Depends|Security)\(\s*([A-Za-z_][A-Za-z0-9_\.]*)"#,
    )
}

pub(crate) fn scan_python(state: &mut FileExtractor, rel: &str, content: &str) {
    let view = split_lines_with_spans(content);
    let sanitized = sanitize_all_lines(&view.lines, SourceLanguage::Python);
    extract_python_imports(&sanitized, &mut state.imports);

    let mut i = 0;

    while i < view.lines.len() {
        let trimmed_code = sanitized[i].no_comments.trim();
        let trimmed_no_str = sanitized[i].no_strings.trim();

        if trimmed_no_str.is_empty() {
            i += 1;
            continue;
        }

        // Django `path("route/", view_fn)` / `re_path(...)` (must appear in real code, not strings/comments)
        if trimmed_no_str.contains("path(") {
            if let Some(re) = re_django_path() {
                if let Some(caps) = re.captures(trimmed_code) {
                    let raw_path = caps.get(1).map(|m| m.as_str()).unwrap_or("/");
                    let view_name = caps.get(2).map(|m| m.as_str()).unwrap_or("");
                    let route = format!("ANY /{}", raw_path.trim_start_matches('/'));
                    let entry_id = make_entry_id(rel, &route);
                    let entry = SbmEntry {
                        id: entry_id,
                        trust_zone: TRUST_ZONE_EXTERNAL_OR_MCP.to_string(),
                        route,
                        file: rel.to_string(),
                    };
                    state.pending_routes.push(PendingRoute {
                        entry,
                        handler_name: Some(view_name.to_string()),
                        handler_node_id: None,
                        barrier_names: Vec::new(),
                        file: rel.to_string(),
                    });
                }
            }
        }

        // Collect contiguous (including multi-line balanced-paren) decorators before `def` / `async def`
        if trimmed_code.starts_with('@') {
            let dec_start = i;
            let mut decorators = Vec::new();
            let mut j = i;
            while j < view.lines.len() {
                let tc = sanitized[j].no_comments.trim();
                if tc.is_empty() {
                    j += 1;
                    continue;
                }
                if !tc.starts_with('@') {
                    break;
                }
                let mut full_dec = tc.to_string();
                let mut paren_depth = paren_delta(&sanitized[j].no_strings);
                j += 1;
                while paren_depth > 0 && j < view.lines.len() {
                    paren_depth += paren_delta(&sanitized[j].no_strings);
                    let tc2 = sanitized[j].no_comments.trim();
                    if !tc2.is_empty() {
                        full_dec.push(' ');
                        full_dec.push_str(tc2);
                    }
                    j += 1;
                }
                decorators.push(full_dec);
            }

            if j < view.lines.len() {
                if let Some((fn_name, fn_line, body, sig_header, next_idx)) =
                    extract_python_def(content, &view, &sanitized, j)
                {
                    process_python_function(
                        state,
                        rel,
                        &fn_name,
                        fn_line,
                        body.as_ref(),
                        &view.lines[j..next_idx],
                        &sanitized[j..next_idx],
                        &decorators,
                        &sig_header,
                    );
                    i = next_idx;
                    continue;
                }
            }
            i = dec_start + 1;
            continue;
        }

        // Undecorated `def` / `async def`
        if let Some((fn_name, fn_line, body, sig_header, next_idx)) =
            extract_python_def(content, &view, &sanitized, i)
        {
            process_python_function(
                state,
                rel,
                &fn_name,
                fn_line,
                body.as_ref(),
                &view.lines[i..next_idx],
                &sanitized[i..next_idx],
                &[],
                &sig_header,
            );
            i = next_idx;
            continue;
        }

        i += 1;
    }
}

#[allow(clippy::too_many_arguments)]
fn process_python_function(
    state: &mut FileExtractor,
    rel: &str,
    fn_name: &str,
    fn_line: u32,
    body: &str,
    raw_lines: &[&str],
    sanitized_lines: &[SanitizedLine<'_>],
    decorators: &[String],
    sig_header: &str,
) {
    let fn_id = format!("fn::{rel}::{fn_name}");
    let mut route_spec: Option<String> = None;
    let mut barrier_names = Vec::new();
    let mut async_consumes = Vec::new();

    for dec in decorators {
        if let Some(route) = parse_python_route_decorator(dec, fn_name) {
            route_spec = Some(route);
        }
        extract_python_depends_barriers(dec, &state.imports, &mut barrier_names);
        if let Some(b) = parse_python_auth_decorator(dec, &state.imports) {
            barrier_names.push(b);
        }
        extract_async_consume_topics(dec, &mut async_consumes);
    }
    extract_python_depends_barriers(sig_header, &state.imports, &mut barrier_names);

    let is_barrier_def = is_barrier_function_name(fn_name);
    if is_barrier_def {
        let barrier_id = format!("barrier::{rel}::{fn_name}");
        let ast_digest = compute_barrier_ast_digest(body);
        let policy_digest = compute_barrier_policy_digest(None);
        state.add_barrier(ExtractedBarrierDetail {
            barrier: SbmBarrier {
                id: barrier_id,
                kind: "AUTHZ_GUARD".to_string(),
                ast_digest,
                policy_digest,
            },
            name: fn_name.to_string(),
            file: rel.to_string(),
            line: fn_line,
            raw_body: body.to_string(),
        });
    }

    let mut func = state.analyze_function_body(
        fn_id.clone(),
        fn_name.to_string(),
        rel,
        fn_line,
        SourceLanguage::Python,
        body,
        raw_lines,
        sanitized_lines,
        is_barrier_def,
        route_spec.is_some(),
    );
    func.barrier_names.extend(barrier_names.clone());
    func.async_consumes.extend(async_consumes);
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
            handler_name: Some(fn_name.to_string()),
            handler_node_id: Some(fn_id),
            barrier_names,
            file: rel.to_string(),
        });
    }
}

fn parse_python_route_decorator(dec: &str, fn_name: &str) -> Option<String> {
    if let Some(re) = re_py_route_dec() {
        if let Some(caps) = re.captures(dec) {
            let method = caps.get(1)?.as_str();
            let path = caps.get(2)?.as_str();
            let http_method = if method.eq_ignore_ascii_case("route")
                || method.eq_ignore_ascii_case("api_route")
            {
                if dec.contains("POST") {
                    "POST"
                } else if dec.contains("DELETE") {
                    "DELETE"
                } else if dec.contains("PUT") {
                    "PUT"
                } else if dec.contains("PATCH") {
                    "PATCH"
                } else {
                    "GET"
                }
            } else {
                match method {
                    "get" => "GET",
                    "post" => "POST",
                    "put" => "PUT",
                    "delete" => "DELETE",
                    "patch" => "PATCH",
                    _ => "ANY",
                }
            };
            return Some(format!("{http_method} {path}"));
        }
    }
    if re_py_mcp_dec().is_some_and(|re| re.is_match(dec)) {
        return Some(format!("MCP {fn_name}"));
    }
    None
}

fn is_imported_barrier_alias(name: &str, imports: &[FileImport]) -> bool {
    let root = name.split('.').next().unwrap_or(name);
    imports.iter().any(|imp| {
        imp.local_name == name
            && imp
                .original_name
                .as_deref()
                .is_some_and(is_barrier_function_name)
            || (name.contains('.')
                && imp.local_name == root
                && name
                    .rsplit('.')
                    .next()
                    .is_some_and(is_barrier_function_name))
    })
}

fn parse_python_auth_decorator(dec: &str, imports: &[FileImport]) -> Option<String> {
    let rest = dec.strip_prefix('@')?;
    let ident: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '.')
        .collect();
    let leaf = ident.rsplit('.').next().unwrap_or(&ident);
    if is_imported_barrier_alias(&ident, imports) {
        Some(ident)
    } else if is_barrier_function_name(leaf) {
        Some(leaf.to_string())
    } else {
        None
    }
}

fn extract_python_depends_barriers(text: &str, imports: &[FileImport], out: &mut Vec<String>) {
    if !text.contains("Depends(") && !text.contains("Security(") {
        return;
    }
    if let Some(re) = re_py_depends() {
        for caps in re.captures_iter(text) {
            if let Some(m) = caps.get(1) {
                let name = m.as_str();
                let leaf = name.rsplit('.').next().unwrap_or(name);
                if is_imported_barrier_alias(name, imports)
                    || is_barrier_function_name(leaf)
                    || leaf.to_ascii_lowercase().contains("auth")
                    || leaf.to_ascii_lowercase().contains("admin")
                    || leaf.to_ascii_lowercase().contains("user")
                    || leaf.to_ascii_lowercase().contains("token")
                    || leaf.to_ascii_lowercase().contains("tenant")
                {
                    out.push(name.to_string());
                }
            }
        }
    }
}

fn extract_python_def<'a>(
    content: &'a str,
    view: &LineView<'a>,
    sanitized: &[SanitizedLine<'a>],
    start: usize,
) -> Option<(String, u32, Cow<'a, str>, String, usize)> {
    let line = view.lines.get(start)?;
    let indent = line.len() - line.trim_start_matches([' ', '\t']).len();
    let trimmed = line.trim();
    let rest = trimmed
        .strip_prefix("async def ")
        .or_else(|| trimmed.strip_prefix("def "))?;
    let fn_name: String = rest
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect();
    if fn_name.is_empty() {
        return None;
    }

    let first_code = sanitized[start].no_comments.trim();
    let mut sig_header = first_code.to_string();
    let mut end = start + 1;
    let mut sig_complete = first_code.ends_with(':');
    while !sig_complete && end < view.lines.len() {
        let tc = sanitized[end].no_comments.trim();
        if !tc.is_empty() {
            sig_header.push(' ');
            sig_header.push_str(tc);
        }
        if tc.ends_with(':') {
            sig_complete = true;
        }
        end += 1;
    }

    while end < view.lines.len() {
        let l = view.lines[end];
        let l_trimmed = l.trim();
        if sanitized[end].started_in_py_triple || l_trimmed.is_empty() || l_trimmed.starts_with('#')
        {
            end += 1;
            continue;
        }
        let l_indent = l.len() - l.trim_start_matches([' ', '\t']).len();
        if l_indent <= indent {
            break;
        }
        end += 1;
    }

    let body = slice_line_range(content, view, start, end);
    Some((fn_name, (start + 1) as u32, body, sig_header, end))
}
