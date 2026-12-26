//! Java / Kotlin (Spring Boot / JAX-RS) and C / C++ polyglot extractors (`extractor/jvm_cpp.rs`).
//!
//! - **Java / Kotlin:** Extracts Spring Boot (`@GetMapping`, `@PostMapping`, `@PutMapping`,
//!   `@DeleteMapping`, `@PatchMapping`, `@RequestMapping`) and JAX-RS (`@Path` + `@GET`/`@POST`/...)
//!   routes with class + method path composition, `@PreAuthorize`/`@Secured`/`@RolesAllowed` auth
//!   barriers (normalizing SpEL predicates for deterministic BLAKE3 `ast_digest` and automatic
//!   differential behavioral probing), and named barrier methods (`verify*`, `require*`, `checkAuth*`).
//! - **C / C++:** Extracts function declarations and brace-delimited bodies (skipping forward
//!   declarations, preprocessor macros, and type/namespace headers), wiring word-boundary-guarded
//!   command/env sinks and `dlopen`/`dlsym` opaque escapes.

use ironforge_protocol::{SbmBarrier, SbmEntry};

use super::sanitizer::{
    extract_brace_block_slice, has_opening_brace_before_semicolon, paren_delta, sanitize_all_lines,
    split_lines_with_spans, LineView, SanitizedLine,
};
use super::{
    compute_barrier_ast_digest, compute_barrier_policy_digest, is_barrier_function_name,
    make_entry_id, ExtractedBarrierDetail, FileExtractor, PendingRoute, SourceLanguage,
    TRUST_ZONE_EXTERNAL_OR_MCP,
};

// =============================================================================
// 1. JAVA / KOTLIN (SPRING BOOT / JAX-RS) EXTRACTOR
// =============================================================================

#[derive(Default)]
struct ClassScope {
    base_path: String,
    barrier_names: Vec<String>,
    /// Brace depth at which this class scope ends (when current depth drops back to `exit_depth`).
    exit_depth: i32,
}

pub(crate) fn scan_jvm(state: &mut FileExtractor, rel: &str, content: &str) {
    let view = split_lines_with_spans(content);
    let sanitized = sanitize_all_lines(&view.lines, SourceLanguage::JavaKotlin);

    let mut class_stack: Vec<ClassScope> = Vec::new();
    let mut brace_depth: i32 = 0;
    let mut i = 0usize;

    while i < view.lines.len() {
        let trimmed_code = sanitized[i].no_comments.trim();
        let trimmed_no_str = sanitized[i].no_strings.trim();

        if trimmed_no_str.is_empty() {
            i += 1;
            continue;
        }

        // Pop class scopes whose closing `}` has been passed.
        while class_stack
            .last()
            .is_some_and(|scope| brace_depth <= scope.exit_depth)
        {
            class_stack.pop();
        }

        // Collect contiguous annotations (`@...`, supporting multiline balanced parens)
        let mut annotations: Vec<String> = Vec::new();
        let mut j = i;
        if trimmed_code.starts_with('@') {
            while j < view.lines.len() {
                let tc = sanitized[j].no_comments.trim();
                let ns = sanitized[j].no_strings.trim();
                if ns.is_empty() {
                    j += 1;
                    continue;
                }
                if !tc.starts_with('@') {
                    break;
                }
                let mut full_ann = tc.to_string();
                let mut p_depth = paren_delta(ns);
                j += 1;
                while p_depth > 0 && j < view.lines.len() {
                    let ns2 = sanitized[j].no_strings.trim();
                    p_depth += paren_delta(ns2);
                    let tc2 = sanitized[j].no_comments.trim();
                    if !tc2.is_empty() {
                        full_ann.push(' ');
                        full_ann.push_str(tc2);
                    }
                    j += 1;
                }
                annotations.push(full_ann);
            }
        }

        if j < view.lines.len() {
            let decl_no_str = sanitized[j].no_strings.trim();

            // Check for class / interface / object declaration carrying base path or class barriers.
            if let Some(class_name) = parse_jvm_class_decl(decl_no_str) {
                let mut base_path = String::new();
                let mut class_barriers = Vec::new();
                for ann in &annotations {
                    if let Some((_, p)) = parse_jvm_route_annotation(ann) {
                        if !p.is_empty() {
                            base_path = p;
                        }
                    }
                    if let Some((b_name, detail)) =
                        extract_jvm_annotation_barrier(ann, rel, &class_name, (j + 1) as u32)
                    {
                        state.add_barrier(detail);
                        class_barriers.push(b_name);
                    }
                }
                let exit_depth = brace_depth;
                brace_depth += brace_delta(decl_no_str);
                if brace_depth > exit_depth {
                    class_stack.push(ClassScope {
                        base_path,
                        barrier_names: class_barriers,
                        exit_depth,
                    });
                }
                i = j + 1;
                continue;
            }

            // Check for Java or Kotlin method declaration.
            if let Some((fn_name, fn_line, body_cow, next_idx)) =
                extract_jvm_method(content, &view, &sanitized, j, decl_no_str)
            {
                let body = body_cow.as_ref();
                let fn_id = format!("fn::{rel}::{fn_name}");
                let mut method_http: Option<&'static str> = None;
                let mut method_path: Option<String> = None;
                let mut barrier_names: Vec<String> = class_stack
                    .last()
                    .map(|c| c.barrier_names.clone())
                    .unwrap_or_default();

                for ann in &annotations {
                    if let Some((verb, path)) = parse_jvm_route_annotation(ann) {
                        if let Some(v) = verb {
                            method_http = Some(v);
                        }
                        if !path.is_empty() || method_path.is_none() {
                            method_path = Some(path);
                        }
                    }
                    if let Some((b_name, detail)) =
                        extract_jvm_annotation_barrier(ann, rel, &fn_name, fn_line)
                    {
                        state.add_barrier(detail);
                        if !barrier_names.contains(&b_name) {
                            barrier_names.push(b_name);
                        }
                    }
                }

                let route_spec = if method_http.is_some() || method_path.is_some() {
                    let class_base = class_stack
                        .last()
                        .map(|c| c.base_path.as_str())
                        .unwrap_or("");
                    let m_path = method_path.as_deref().unwrap_or("");
                    let composed = compose_route_path(class_base, m_path);
                    let verb = method_http.unwrap_or("ANY");
                    Some(format!("{verb} {composed}"))
                } else {
                    None
                };

                let is_barrier_def = route_spec.is_none()
                    && (is_barrier_function_name(&fn_name) || is_jvm_barrier_method_name(&fn_name));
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
                    SourceLanguage::JavaKotlin,
                    body,
                    &view.lines[j..next_idx],
                    &sanitized[j..next_idx],
                    is_barrier_def,
                    route_spec.is_some(),
                );
                func.barrier_names.extend(barrier_names.clone());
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
                        barrier_names,
                        file: rel.to_string(),
                    });
                }

                // Update outer brace_depth over the skipped method block (which is brace-balanced).
                for sline in &sanitized[j..next_idx] {
                    brace_depth += brace_delta(&sline.no_strings);
                }
                i = next_idx;
                continue;
            }
        }

        brace_depth += brace_delta(trimmed_no_str);
        i += 1;
    }
}

fn is_jvm_barrier_method_name(name: &str) -> bool {
    let starts_camel = |prefix: &str| {
        name.strip_prefix(prefix)
            .and_then(|rest| rest.chars().next())
            .is_some_and(|c| c.is_ascii_uppercase() || c == '_')
    };
    starts_camel("verify")
        || starts_camel("require")
        || starts_camel("checkAuth")
        || starts_camel("checkAdmin")
        || starts_camel("checkRole")
        || starts_camel("checkPermission")
        || name == "checkAuth"
        || name == "checkAdmin"
}

fn parse_jvm_class_decl(no_str: &str) -> Option<String> {
    let tokens: Vec<&str> = no_str
        .split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .filter(|t| !t.is_empty())
        .collect();
    for (idx, &tok) in tokens.iter().enumerate() {
        if matches!(tok, "class" | "interface" | "object") {
            if let Some(&name) = tokens.get(idx + 1) {
                return Some(name.to_string());
            }
        }
    }
    None
}

fn extract_jvm_method<'a>(
    content: &'a str,
    view: &LineView<'a>,
    sanitized: &[SanitizedLine<'a>],
    start: usize,
    trimmed_no_str: &str,
) -> Option<(String, u32, std::borrow::Cow<'a, str>, usize)> {
    if trimmed_no_str.starts_with("package ")
        || trimmed_no_str.starts_with("import ")
        || trimmed_no_str.starts_with('@')
    {
        return None;
    }

    // Kotlin `fun [modifiers] name(...)`
    if let Some(fun_pos) = find_keyword(trimmed_no_str, "fun") {
        let after = trimmed_no_str[fun_pos + 3..].trim_start();
        // Skip optional generic parameter list `<T>`
        let after = if after.starts_with('<') {
            after
                .split_once('>')
                .map(|(_, tail)| tail.trim_start())
                .unwrap_or(after)
        } else {
            after
        };
        let paren_pos = after.find('(')?;
        let raw_name = after[..paren_pos].trim();
        let name = raw_name.rsplit('.').next().unwrap_or(raw_name).trim();
        if !is_valid_fn_ident(name) {
            return None;
        }
        if has_opening_brace_before_semicolon(sanitized, start) {
            let (body, end) = extract_brace_block_slice(content, view, start, false);
            return Some((
                name.to_string(),
                (start + 1) as u32,
                body,
                end.max(start + 1),
            ));
        }
        // Kotlin single-expression function `fun foo(...) = expr`
        if trimmed_no_str.contains('=') {
            return Some((
                name.to_string(),
                (start + 1) as u32,
                std::borrow::Cow::Borrowed(view.lines[start]),
                start + 1,
            ));
        }
        return None;
    }

    // Java method declaration: `[mods] <RetType> <name>(...) [throws ...] {`
    let paren_pos = trimmed_no_str.find('(')?;
    let before_paren = trimmed_no_str[..paren_pos].trim_end();
    if before_paren.is_empty()
        || before_paren.contains('=')
        || before_paren.contains("->")
        || before_paren.contains('.')
    {
        return None;
    }
    let name_start = before_paren
        .rfind(|c: char| !(c.is_alphanumeric() || c == '_'))
        .map(|p| p + 1)
        .unwrap_or(0);
    let name = &before_paren[name_start..];
    if !is_valid_fn_ident(name) || is_jvm_control_keyword(name) {
        return None;
    }
    // Java methods require at least a return type or modifier token before the method name
    // (excludes bare function calls `foo()` and constructors unless preceded by visibility).
    let prefix = before_paren[..name_start].trim();
    if prefix.is_empty() {
        return None;
    }
    if prefix
        .split_whitespace()
        .any(|w| matches!(w, "return" | "throw" | "new" | "case" | "else"))
    {
        return None;
    }
    if !has_opening_brace_before_semicolon(sanitized, start) {
        return None;
    }
    let (body, end) = extract_brace_block_slice(content, view, start, false);
    Some((
        name.to_string(),
        (start + 1) as u32,
        body,
        end.max(start + 1),
    ))
}

fn parse_jvm_route_annotation(ann: &str) -> Option<(Option<&'static str>, String)> {
    let rest = ann.strip_prefix('@')?;
    let name: &str = rest
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .next()?;
    let args = rest
        .find('(')
        .and_then(|s| rest.rfind(')').and_then(|e| rest.get(s + 1..e)))
        .unwrap_or("");

    match name {
        "GetMapping" => Some((Some("GET"), extract_annotation_path(args))),
        "PostMapping" => Some((Some("POST"), extract_annotation_path(args))),
        "PutMapping" => Some((Some("PUT"), extract_annotation_path(args))),
        "DeleteMapping" => Some((Some("DELETE"), extract_annotation_path(args))),
        "PatchMapping" => Some((Some("PATCH"), extract_annotation_path(args))),
        "RequestMapping" => {
            let verb = if args.contains("RequestMethod.POST") {
                Some("POST")
            } else if args.contains("RequestMethod.PUT") {
                Some("PUT")
            } else if args.contains("RequestMethod.DELETE") {
                Some("DELETE")
            } else if args.contains("RequestMethod.PATCH") {
                Some("PATCH")
            } else if args.contains("RequestMethod.GET") {
                Some("GET")
            } else {
                None
            };
            Some((verb, extract_annotation_path(args)))
        }
        "Path" => Some((None, extract_annotation_path(args))),
        "GET" => Some((Some("GET"), String::new())),
        "POST" => Some((Some("POST"), String::new())),
        "PUT" => Some((Some("PUT"), String::new())),
        "DELETE" => Some((Some("DELETE"), String::new())),
        "PATCH" => Some((Some("PATCH"), String::new())),
        _ => None,
    }
}

fn extract_annotation_path(args: &str) -> String {
    // Prefer `path = "..."` or `value = "..."`, otherwise first double-quoted string literal.
    for key in ["path", "value"] {
        if let Some(pos) = args.find(key) {
            let tail = args[pos + key.len()..].trim_start();
            if let Some(after_eq) = tail.strip_prefix('=') {
                if let Some(s) = first_double_quoted(after_eq.trim_start()) {
                    return s;
                }
            }
        }
    }
    first_double_quoted(args).unwrap_or_default()
}

fn extract_jvm_annotation_barrier(
    ann: &str,
    rel: &str,
    owner_name: &str,
    line: u32,
) -> Option<(String, ExtractedBarrierDetail)> {
    let rest = ann.strip_prefix('@')?;
    let name: &str = rest
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .next()?;
    let args = rest
        .find('(')
        .and_then(|s| rest.rfind(')').and_then(|e| rest.get(s + 1..e)))?;

    match name {
        "PreAuthorize" => {
            let raw_expr = first_double_quoted(args)?;
            let normalized = normalize_spel_predicate(&raw_expr);
            let b_name = format!("preauthorize_{owner_name}");
            let b_id = format!("barrier::{rel}::{owner_name}::preauthorize");
            Some((
                b_name.clone(),
                ExtractedBarrierDetail {
                    barrier: SbmBarrier {
                        id: b_id,
                        kind: "SPRING_PREAUTHORIZE".to_string(),
                        ast_digest: compute_barrier_ast_digest(&normalized),
                        policy_digest: compute_barrier_policy_digest(None),
                    },
                    name: b_name,
                    file: rel.to_string(),
                    line,
                    raw_body: normalized,
                },
            ))
        }
        "Secured" | "RolesAllowed" => {
            let roles = all_double_quoted(args);
            if roles.is_empty() {
                return None;
            }
            let clauses: Vec<String> = roles
                .iter()
                .map(|r| {
                    let norm = r
                        .trim()
                        .strip_prefix("ROLE_")
                        .unwrap_or(r.trim())
                        .to_ascii_lowercase();
                    format!(r#"role == "{norm}""#)
                })
                .collect();
            let normalized = format!("authenticated && ({})", clauses.join(" || "));
            let tag = if name == "Secured" {
                "secured"
            } else {
                "roles_allowed"
            };
            let kind = if name == "Secured" {
                "SPRING_SECURED"
            } else {
                "JAXRS_ROLES_ALLOWED"
            };
            let b_name = format!("{tag}_{owner_name}");
            let b_id = format!("barrier::{rel}::{owner_name}::{tag}");
            Some((
                b_name.clone(),
                ExtractedBarrierDetail {
                    barrier: SbmBarrier {
                        id: b_id,
                        kind: kind.to_string(),
                        ast_digest: compute_barrier_ast_digest(&normalized),
                        policy_digest: compute_barrier_policy_digest(None),
                    },
                    name: b_name,
                    file: rel.to_string(),
                    line,
                    raw_body: normalized,
                },
            ))
        }
        _ => None,
    }
}

/// Translates Spring Security SpEL expressions (`hasRole('ADMIN')`, `hasAnyRole(...)`,
/// `hasAuthority(...)`, `permitAll()`, `denyAll()`, `isAuthenticated()`, `#tenant`) into
/// canonical `AuthPredicate`-compatible boolean expressions free of raw `#` characters
/// (so neither `compute_barrier_ast_digest` nor `auto_probe_mutated_barriers` truncates SpEL
/// parameter references as hash comments).
pub(crate) fn normalize_spel_predicate(expr: &str) -> String {
    let bytes = expr.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len + 32);
    let mut i = 0usize;

    while i < len {
        let rest = &expr[i..];

        // Preserve quoted string literals verbatim (only replace outer single quotes if needed).
        if bytes[i] == b'\'' || bytes[i] == b'"' {
            let q = bytes[i];
            out.push(q as char);
            i += 1;
            while i < len {
                let c = bytes[i];
                if c == b'\\' && i + 1 < len {
                    out.push('\\');
                    i += 1;
                    if let Some(ch) = expr[i..].chars().next() {
                        out.push(ch);
                        i += ch.len_utf8();
                    }
                    continue;
                }
                if let Some(ch) = expr[i..].chars().next() {
                    out.push(ch);
                    i += ch.len_utf8();
                    if c == q {
                        break;
                    }
                } else {
                    break;
                }
            }
            continue;
        }

        // SpEL parameter reference `#tenant` -> `req.tenant`, `#req.tenant` -> `req.tenant`.
        if bytes[i] == b'#' {
            let after = &expr[i + 1..];
            let ident_len: usize = after
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                .count();
            if ident_len > 0 {
                let ident = &after[..ident_len];
                if ident.eq_ignore_ascii_case("req") || ident.eq_ignore_ascii_case("request") {
                    out.push_str("req");
                } else {
                    out.push_str("req.");
                    out.push_str(ident);
                }
                i += 1 + ident_len;
                continue;
            }
        }

        // Well-known Spring Security SpEL helper functions (only on non-identifier boundary so
        // e.g. `my_permitAll()` or `helper.permitAll()` is not mis-translated).
        let at_word_boundary = !out
            .chars()
            .next_back()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.');
        if at_word_boundary {
            if let Some((replacement, consumed)) = try_translate_spel_call(rest) {
                out.push_str(&replacement);
                i += consumed;
                continue;
            }
        }

        if let Some(ch) = rest.chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    out
}

fn try_translate_spel_call(rest: &str) -> Option<(String, usize)> {
    for (name, replacement) in [
        ("permitAll", "true"),
        ("denyAll", "false"),
        ("isFullyAuthenticated", "authenticated"),
        ("isAuthenticated", "authenticated"),
        ("isAnonymous", "!authenticated"),
    ] {
        if let Some(after) = rest.strip_prefix(name) {
            let trimmed = after.trim_start();
            if let Some(after_open) = trimmed.strip_prefix('(') {
                let after_open = after_open.trim_start();
                if let Some(after_close) = after_open.strip_prefix(')') {
                    let consumed = rest.len() - after_close.len();
                    return Some((replacement.to_string(), consumed));
                }
            }
        }
    }

    for fn_name in ["hasRole", "hasAnyRole", "hasAuthority", "hasAnyAuthority"] {
        if let Some(after) = rest.strip_prefix(fn_name) {
            let trimmed = after.trim_start();
            if let Some(after_open) = trimmed.strip_prefix('(') {
                if let Some(close_rel) = after_open.find(')') {
                    let args = &after_open[..close_rel];
                    let consumed = rest.len() - after_open[close_rel + 1..].len();
                    let items = all_quoted_any(args);
                    if !items.is_empty() {
                        let is_authority = fn_name.contains("Authority");
                        let parts: Vec<String> = items
                            .iter()
                            .map(|raw| {
                                let norm = raw
                                    .trim()
                                    .strip_prefix("ROLE_")
                                    .unwrap_or(raw.trim())
                                    .to_ascii_lowercase();
                                if is_authority && !raw.trim().starts_with("ROLE_") {
                                    format!(r#"("{norm}" in scopes || role == "{norm}")"#)
                                } else {
                                    format!(r#"role == "{norm}""#)
                                }
                            })
                            .collect();
                        let expr = if parts.len() == 1 {
                            format!("(authenticated && {})", parts[0])
                        } else {
                            format!("(authenticated && ({}))", parts.join(" || "))
                        };
                        return Some((expr, consumed));
                    }
                }
            }
        }
    }

    None
}

fn compose_route_path(class_base: &str, method_path: &str) -> String {
    let base = class_base.trim().trim_end_matches('/');
    let sub = method_path.trim().trim_start_matches('/');
    match (base.is_empty(), sub.is_empty()) {
        (true, true) => "/".to_string(),
        (true, false) => format!("/{sub}"),
        (false, true) => {
            if base.starts_with('/') {
                base.to_string()
            } else {
                format!("/{base}")
            }
        }
        (false, false) => {
            if base.starts_with('/') {
                format!("{base}/{sub}")
            } else {
                format!("/{base}/{sub}")
            }
        }
    }
}

// =============================================================================
// 2. C / C++ EXTRACTOR
// =============================================================================

pub(crate) fn scan_c_cpp(state: &mut FileExtractor, rel: &str, content: &str) {
    let view = split_lines_with_spans(content);
    let sanitized = sanitize_all_lines(&view.lines, SourceLanguage::CCpp);

    let mut i = 0usize;
    while i < view.lines.len() {
        let trimmed_no_str = sanitized[i].no_strings.trim();
        if trimmed_no_str.is_empty() || trimmed_no_str.starts_with('#') {
            i += 1;
            continue;
        }

        if let Some((fn_name, fn_line, body_cow, next_idx)) =
            extract_c_cpp_function(content, &view, &sanitized, i, trimmed_no_str)
        {
            let body = body_cow.as_ref();
            let fn_id = format!("fn::{rel}::{fn_name}");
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

            let func = state.analyze_function_body(
                fn_id,
                fn_name,
                rel,
                fn_line,
                SourceLanguage::CCpp,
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

fn extract_c_cpp_function<'a>(
    content: &'a str,
    view: &LineView<'a>,
    sanitized: &[SanitizedLine<'a>],
    start: usize,
    trimmed_no_str: &str,
) -> Option<(String, u32, std::borrow::Cow<'a, str>, usize)> {
    // Skip namespace, struct, class, enum, union, typedef, and control-flow headers.
    let first_word = trimmed_no_str
        .split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .next()
        .unwrap_or("");
    if matches!(
        first_word,
        "if" | "else"
            | "for"
            | "while"
            | "do"
            | "switch"
            | "case"
            | "catch"
            | "try"
            | "return"
            | "namespace"
            | "class"
            | "struct"
            | "union"
            | "enum"
            | "typedef"
            | "using"
            | "public"
            | "private"
            | "protected"
            | "extern"
            | "template"
    ) && !trimmed_no_str.contains('(')
    {
        return None;
    }
    if matches!(
        first_word,
        "if" | "else"
            | "for"
            | "while"
            | "switch"
            | "catch"
            | "return"
            | "namespace"
            | "class"
            | "struct"
            | "union"
            | "enum"
            | "typedef"
    ) {
        return None;
    }

    let paren_pos = trimmed_no_str.find('(')?;
    let before_paren = trimmed_no_str[..paren_pos].trim_end();
    if before_paren.is_empty()
        || before_paren.contains('=')
        || before_paren.contains(';')
        || before_paren.contains('.')
        || before_paren.contains("->")
    {
        return None;
    }

    // Extract identifier (handling `Class::method` -> `method` and pointer/ref return types like `char *fn`).
    let name_start = before_paren
        .rfind(|c: char| !(c.is_alphanumeric() || c == '_'))
        .map(|p| p + 1)
        .unwrap_or(0);
    let name = &before_paren[name_start..];
    if !is_valid_fn_ident(name) || is_c_control_keyword(name) {
        return None;
    }

    let prefix = before_paren[..name_start].trim();
    if prefix.is_empty() {
        return None;
    }
    // Reject function calls like `return foo(` or `delete foo(`.
    if prefix
        .split_whitespace()
        .any(|w| matches!(w, "return" | "throw" | "sizeof" | "new" | "delete" | "goto"))
    {
        return None;
    }

    if !has_opening_brace_before_semicolon(sanitized, start) {
        return None;
    }

    let (body, end) = extract_brace_block_slice(content, view, start, false);
    Some((
        name.to_string(),
        (start + 1) as u32,
        body,
        end.max(start + 1),
    ))
}

// =============================================================================
// 3. SHARED HELPERS
// =============================================================================

fn brace_delta(no_str: &str) -> i32 {
    let mut d = 0i32;
    for b in no_str.bytes() {
        match b {
            b'{' => d = d.saturating_add(1),
            b'}' => d = d.saturating_sub(1),
            _ => {}
        }
    }
    d
}

fn find_keyword(line: &str, kw: &str) -> Option<usize> {
    let mut from = 0usize;
    while let Some(rel) = line[from..].find(kw) {
        let pos = from + rel;
        let before_ok = line[..pos]
            .chars()
            .next_back()
            .is_none_or(|c| !(c.is_alphanumeric() || c == '_'));
        let after_ok = line[pos + kw.len()..]
            .chars()
            .next()
            .is_none_or(|c| !(c.is_alphanumeric() || c == '_'));
        if before_ok && after_ok {
            return Some(pos);
        }
        from = pos + kw.len();
    }
    None
}

fn is_valid_fn_ident(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_alphabetic() || first == '_') && chars.all(|c| c.is_alphanumeric() || c == '_')
}

fn is_jvm_control_keyword(name: &str) -> bool {
    matches!(
        name,
        "if" | "for"
            | "while"
            | "switch"
            | "catch"
            | "synchronized"
            | "return"
            | "new"
            | "throw"
            | "try"
            | "when"
            | "class"
            | "interface"
            | "enum"
            | "record"
    )
}

fn is_c_control_keyword(name: &str) -> bool {
    matches!(
        name,
        "if" | "for"
            | "while"
            | "switch"
            | "catch"
            | "return"
            | "sizeof"
            | "alignof"
            | "decltype"
            | "static_assert"
            | "typeof"
    )
}

fn first_double_quoted(s: &str) -> Option<String> {
    all_double_quoted(s).into_iter().next()
}

fn all_double_quoted(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            i += 1;
            let mut val = String::new();
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 1;
                    if let Some(ch) = s[i..].chars().next() {
                        val.push(ch);
                        i += ch.len_utf8();
                    }
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                if let Some(ch) = s[i..].chars().next() {
                    val.push(ch);
                    i += ch.len_utf8();
                } else {
                    break;
                }
            }
            out.push(val);
            continue;
        }
        i += 1;
    }
    out
}

fn all_quoted_any(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\'' || bytes[i] == b'"' {
            let q = bytes[i];
            i += 1;
            let mut val = String::new();
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 1;
                    if let Some(ch) = s[i..].chars().next() {
                        val.push(ch);
                        i += ch.len_utf8();
                    }
                    continue;
                }
                if bytes[i] == q {
                    i += 1;
                    break;
                }
                if let Some(ch) = s[i..].chars().next() {
                    val.push(ch);
                    i += ch.len_utf8();
                } else {
                    break;
                }
            }
            out.push(val);
            continue;
        }
        i += 1;
    }
    out
}
