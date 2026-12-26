//! Cross-file import, export, and alias symbol resolver (`extractor/imports.rs`).
//!
//! Parses import statements in a single pass during file scanning across Python,
//! TypeScript/JavaScript, Rust, and Go, then resolves qualified (`alias.func` / `mod::func`)
//! and bare imported function and auth-barrier references inside `ExtractorState::finalize()`
//! with strict priority:
//! 1. Same-file exact match
//! 2. Explicit import / alias resolution (resolving both functions AND auth barriers)
//! 3. Repo-wide `fn_by_name` fallback ONLY when the importing file declares no conflicting
//!    import binding for the callee.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use super::sanitizer::SanitizedLine;
use crate::datalog::FxBuildHasher;

/// A single extracted file-level import or alias binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileImport {
    /// Local identifier bound inside the importing file (alias if renamed, else symbol/module name).
    pub local_name: String,
    /// Original exported symbol name in the target module, or `None` for module/namespace imports.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_name: Option<String>,
    /// Raw module specifier (e.g., `"./auth"`, `"app.guards"`, `"crate::iam"`, `"acme/billing"`).
    pub module_spec: String,
}

// =============================================================================
// 1. SINGLE-PASS LANGUAGE IMPORT EXTRACTORS
// =============================================================================

/// Extracts Python `from pkg.mod import a, b as c`, relative `from .mod import a`, and
/// `import pkg.mod [as m]` bindings from pre-sanitized lines.
pub(crate) fn extract_python_imports(sanitized: &[SanitizedLine<'_>], out: &mut Vec<FileImport>) {
    let mut i = 0usize;
    while i < sanitized.len() {
        let code = sanitized[i].no_comments.trim();
        if code.is_empty() {
            i += 1;
            continue;
        }

        if let Some(rest) = code.strip_prefix("from ") {
            // Accumulate parenthesized multiline `from pkg import (\n a, b as c\n)`
            let mut stmt = rest.to_string();
            let mut open_parens = stmt.bytes().filter(|&b| b == b'(').count() as isize
                - stmt.bytes().filter(|&b| b == b')').count() as isize;
            while (open_parens > 0 || stmt.ends_with('\\')) && i + 1 < sanitized.len() {
                if stmt.ends_with('\\') {
                    stmt.pop();
                }
                i += 1;
                let next = sanitized[i].no_comments.trim();
                stmt.push(' ');
                stmt.push_str(next);
                open_parens += next.bytes().filter(|&b| b == b'(').count() as isize
                    - next.bytes().filter(|&b| b == b')').count() as isize;
            }
            if let Some((module_raw, items_raw)) = stmt.split_once(" import ") {
                let module_spec = module_raw.trim();
                let cleaned = items_raw
                    .trim()
                    .trim_start_matches('(')
                    .trim_end_matches(')');
                for item in cleaned.split(',') {
                    let item = item.trim();
                    if item.is_empty() || item == "*" {
                        continue;
                    }
                    let (orig, local) = split_as_alias(item);
                    if is_ident(orig) && is_ident(local) {
                        out.push(FileImport {
                            local_name: local.to_string(),
                            original_name: Some(orig.to_string()),
                            module_spec: module_spec.to_string(),
                        });
                    }
                }
            }
        } else if let Some(rest) = code.strip_prefix("import ") {
            for item in rest.split(',') {
                let item = item.trim();
                if item.is_empty() {
                    continue;
                }
                let (mod_path, alias) = split_as_alias(item);
                let mod_path = mod_path.trim();
                if mod_path.is_empty() {
                    continue;
                }
                if alias != mod_path {
                    if is_ident(alias) {
                        out.push(FileImport {
                            local_name: alias.to_string(),
                            original_name: None,
                            module_spec: mod_path.to_string(),
                        });
                    }
                } else {
                    out.push(FileImport {
                        local_name: mod_path.to_string(),
                        original_name: None,
                        module_spec: mod_path.to_string(),
                    });
                }
            }
        }

        i += 1;
    }
}

/// Extracts TypeScript / JavaScript ES module `import` (named, aliased, default, namespace)
/// and CommonJS `require(...)` bindings from pre-sanitized lines.
pub(crate) fn extract_ts_js_imports(sanitized: &[SanitizedLine<'_>], out: &mut Vec<FileImport>) {
    let mut i = 0usize;
    while i < sanitized.len() {
        let code = sanitized[i].no_comments.trim();
        let no_str = sanitized[i].no_strings.trim();
        if no_str.is_empty() {
            i += 1;
            continue;
        }

        // ES module `import ... from '...'` (supports multiline `{ ... }`)
        if code.starts_with("import ") || code.starts_with("import{") {
            let mut stmt = code.to_string();
            let mut no_str_stmt = no_str.to_string();
            while !no_str_stmt.contains(" from ")
                && !no_str_stmt.contains("}from ")
                && !no_str_stmt.ends_with(';')
                && i + 1 < sanitized.len()
            {
                i += 1;
                stmt.push(' ');
                stmt.push_str(sanitized[i].no_comments.trim());
                no_str_stmt.push(' ');
                no_str_stmt.push_str(sanitized[i].no_strings.trim());
            }
            parse_ts_import_stmt(&stmt, out);
        } else if no_str.contains("require(") {
            parse_ts_require_stmt(code, out);
        }

        i += 1;
    }
}

fn parse_ts_import_stmt(stmt: &str, out: &mut Vec<FileImport>) {
    let trimmed = stmt.trim().trim_end_matches(';').trim();
    let Some(after_import) = trimmed.strip_prefix("import") else {
        return;
    };
    let rest = after_import.trim_start();
    // Skip `import type ...` (TypeScript type-only imports have zero runtime call targets).
    if rest.starts_with("type ") {
        return;
    }
    let Some(from_idx) = rest.rfind("from") else {
        return;
    };
    let spec_part = rest[from_idx + 4..].trim();
    let Some(module_spec) = extract_quoted_str(spec_part) else {
        return;
    };
    let clause = rest[..from_idx].trim();
    if clause.is_empty() {
        return;
    }

    // Handle `{ a, b as c }`, `* as ns`, `def`, `def, { a, b as c }`, `def, * as ns`.
    if let Some(brace_start) = clause.find('{') {
        let before = clause[..brace_start].trim().trim_end_matches(',').trim();
        if is_ident(before) {
            out.push(FileImport {
                local_name: before.to_string(),
                original_name: Some(before.to_string()),
                module_spec: module_spec.to_string(),
            });
        }
        if let Some(brace_end) = clause[brace_start + 1..].find('}') {
            let inner = &clause[brace_start + 1..brace_start + 1 + brace_end];
            for item in inner.split(',') {
                let item = item.trim();
                let item = item.strip_prefix("type ").map(str::trim).unwrap_or(item);
                if item.is_empty() {
                    continue;
                }
                let (orig, local) = split_as_alias(item);
                if is_ident(orig) && is_ident(local) {
                    out.push(FileImport {
                        local_name: local.to_string(),
                        original_name: Some(orig.to_string()),
                        module_spec: module_spec.to_string(),
                    });
                }
            }
        }
        return;
    }

    if let Some(star_idx) = clause.find("* as ") {
        let before = clause[..star_idx].trim().trim_end_matches(',').trim();
        if is_ident(before) {
            out.push(FileImport {
                local_name: before.to_string(),
                original_name: Some(before.to_string()),
                module_spec: module_spec.to_string(),
            });
        }
        let ns = clause[star_idx + 5..].trim();
        if is_ident(ns) {
            out.push(FileImport {
                local_name: ns.to_string(),
                original_name: None,
                module_spec: module_spec.to_string(),
            });
        }
        return;
    }

    if is_ident(clause) {
        out.push(FileImport {
            local_name: clause.to_string(),
            original_name: Some(clause.to_string()),
            module_spec: module_spec.to_string(),
        });
    }
}

fn parse_ts_require_stmt(line: &str, out: &mut Vec<FileImport>) {
    let trimmed = line.trim().trim_end_matches(';').trim();
    let after_kw = trimmed
        .strip_prefix("const ")
        .or_else(|| trimmed.strip_prefix("let "))
        .or_else(|| trimmed.strip_prefix("var "))
        .map(str::trim);
    let Some(after_kw) = after_kw else {
        return;
    };
    let Some((lhs, rhs)) = after_kw.split_once('=') else {
        return;
    };
    let rhs = rhs.trim();
    let Some(req_pos) = rhs.find("require(") else {
        return;
    };
    let after_req = &rhs[req_pos + "require(".len()..];
    let Some(module_spec) = extract_quoted_str(after_req.trim_start()) else {
        return;
    };
    let lhs = lhs.trim();
    if let Some(inner) = lhs.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
        for item in inner.split(',') {
            let item = item.trim();
            if item.is_empty() {
                continue;
            }
            if let Some((orig, alias)) = item.split_once(':') {
                let orig = orig.trim();
                let alias = alias.trim();
                if is_ident(orig) && is_ident(alias) {
                    out.push(FileImport {
                        local_name: alias.to_string(),
                        original_name: Some(orig.to_string()),
                        module_spec: module_spec.to_string(),
                    });
                }
            } else if is_ident(item) {
                out.push(FileImport {
                    local_name: item.to_string(),
                    original_name: Some(item.to_string()),
                    module_spec: module_spec.to_string(),
                });
            }
        }
    } else if is_ident(lhs) {
        out.push(FileImport {
            local_name: lhs.to_string(),
            original_name: None,
            module_spec: module_spec.to_string(),
        });
    }
}

/// Extracts Rust `use crate::foo::bar;`, `use crate::foo::{a, b as c};`, `use super::bar;`,
/// and `use self::...;` bindings from pre-sanitized lines.
pub(crate) fn extract_rust_imports(sanitized: &[SanitizedLine<'_>], out: &mut Vec<FileImport>) {
    let mut i = 0usize;
    while i < sanitized.len() {
        let code = sanitized[i].no_comments.trim();
        let no_str = sanitized[i].no_strings.trim();
        if no_str.is_empty() {
            i += 1;
            continue;
        }
        let after_vis = strip_rust_vis_prefix(code);
        if let Some(after_use) = after_vis.strip_prefix("use ") {
            let mut stmt = after_use.to_string();
            while !stmt.contains(';') && i + 1 < sanitized.len() {
                i += 1;
                stmt.push(' ');
                stmt.push_str(sanitized[i].no_comments.trim());
            }
            if let Some((body, _)) = stmt.split_once(';') {
                parse_rust_use_tree("", body.trim(), out);
            }
        }
        i += 1;
    }
}

fn strip_rust_vis_prefix(line: &str) -> &str {
    let trimmed = line.trim_start();
    if let Some(rest) = trimmed.strip_prefix("pub(") {
        if let Some((_, after)) = rest.split_once(')') {
            return after.trim_start();
        }
    }
    trimmed
        .strip_prefix("pub ")
        .map(str::trim_start)
        .unwrap_or(trimmed)
}

fn parse_rust_use_tree(prefix: &str, tree: &str, out: &mut Vec<FileImport>) {
    let tree = tree.trim();
    if tree.is_empty() || tree == "*" {
        return;
    }
    if let Some(brace_idx) = tree.find('{') {
        let before = tree[..brace_idx].trim().trim_end_matches("::").trim();
        let combined_prefix = if prefix.is_empty() {
            before.to_string()
        } else if before.is_empty() {
            prefix.to_string()
        } else {
            format!("{prefix}::{before}")
        };
        if let Some(inner) = tree
            .rfind('}')
            .and_then(|close_idx| tree.get(brace_idx + 1..close_idx))
        {
            for item in split_top_level_commas(inner) {
                parse_rust_use_tree(&combined_prefix, item, out);
            }
        }
        return;
    }

    let (path_raw, alias) = split_as_alias(tree);
    let path_raw = path_raw.trim();
    if path_raw == "self" {
        if !prefix.is_empty() {
            let local = if alias != path_raw {
                alias
            } else {
                prefix.rsplit("::").next().unwrap_or(prefix)
            };
            if is_ident(local) {
                out.push(FileImport {
                    local_name: local.to_string(),
                    original_name: None,
                    module_spec: prefix.to_string(),
                });
            }
        }
        return;
    }

    let full_path = if prefix.is_empty() {
        path_raw.to_string()
    } else {
        format!("{prefix}::{path_raw}")
    };
    let Some((mod_spec, orig_name)) = full_path.rsplit_once("::") else {
        return;
    };
    if orig_name == "*" {
        return;
    }
    let local = if alias != path_raw { alias } else { orig_name };
    if is_ident(orig_name) && is_ident(local) && local != "_" {
        out.push(FileImport {
            local_name: local.to_string(),
            original_name: Some(orig_name.to_string()),
            module_spec: mod_spec.to_string(),
        });
    }
}

/// Extracts Go `import "mod/pkg"`, `import alias "mod/pkg"`, and grouped `import ( ... )` blocks.
pub(crate) fn extract_go_imports(sanitized: &[SanitizedLine<'_>], out: &mut Vec<FileImport>) {
    let mut i = 0usize;
    while i < sanitized.len() {
        let code = sanitized[i].no_comments.trim();
        if code.is_empty() {
            i += 1;
            continue;
        }
        if let Some(rest) = code.strip_prefix("import") {
            let rest_trim = rest.trim_start();
            if let Some(after_open) = rest_trim.strip_prefix('(') {
                if let Some((same_line, _)) = after_open.split_once(')') {
                    parse_go_import_spec(same_line, out);
                } else {
                    parse_go_import_spec(after_open, out);
                    i += 1;
                    while i < sanitized.len() {
                        let line = sanitized[i].no_comments.trim();
                        if let Some((before_close, _)) = line.split_once(')') {
                            parse_go_import_spec(before_close, out);
                            break;
                        }
                        parse_go_import_spec(line, out);
                        i += 1;
                    }
                }
            } else if rest.starts_with(char::is_whitespace) {
                parse_go_import_spec(rest_trim, out);
            }
        }
        i += 1;
    }
}

fn parse_go_import_spec(spec: &str, out: &mut Vec<FileImport>) {
    let trimmed = spec.trim().trim_end_matches(';').trim();
    if trimmed.is_empty() {
        return;
    }
    let Some(quote_pos) = trimmed.find('"') else {
        return;
    };
    let alias_part = trimmed[..quote_pos].trim();
    let Some(module_spec) = extract_quoted_str(&trimmed[quote_pos..]) else {
        return;
    };
    if module_spec.is_empty() || alias_part == "_" {
        return;
    }
    let local_name = if !alias_part.is_empty() {
        if alias_part == "." || is_ident(alias_part) {
            alias_part.to_string()
        } else {
            return;
        }
    } else {
        default_go_pkg_name(module_spec).to_string()
    };
    out.push(FileImport {
        local_name,
        original_name: None,
        module_spec: module_spec.to_string(),
    });
}

fn default_go_pkg_name(module_spec: &str) -> &str {
    let mut parts = module_spec.rsplit('/');
    let last = parts.next().unwrap_or(module_spec);
    // Strip semantic import major-version suffix like `/v2`, `/v3`.
    if last.starts_with('v') && last.len() >= 2 && last[1..].bytes().all(|b| b.is_ascii_digit()) {
        parts.next().unwrap_or(last)
    } else {
        last
    }
}

// =============================================================================
// 2. FAST O(1) REPO FILE INDEX & MODULE-SPEC PATH RESOLVER
// =============================================================================

/// Pre-indexed repository file lookup table enabling O(1) cross-file module-spec resolution
/// inside `ExtractorState::finalize()`.
pub(crate) struct RepoFileIndex<'a> {
    exact: HashSet<&'a str, FxBuildHasher>,
    by_suffix: HashMap<&'a str, Vec<&'a str>, FxBuildHasher>,
    go_by_dir: HashMap<&'a str, Vec<&'a str>, FxBuildHasher>,
}

impl<'a> RepoFileIndex<'a> {
    pub(crate) fn build(files: impl IntoIterator<Item = &'a str>) -> Self {
        let mut exact: HashSet<&'a str, FxBuildHasher> = HashSet::with_hasher(FxBuildHasher);
        let mut by_suffix: HashMap<&'a str, Vec<&'a str>, FxBuildHasher> =
            HashMap::with_hasher(FxBuildHasher);
        let mut go_by_dir: HashMap<&'a str, Vec<&'a str>, FxBuildHasher> =
            HashMap::with_hasher(FxBuildHasher);

        let mut unique: Vec<&'a str> = files.into_iter().collect();
        unique.sort_unstable();
        unique.dedup();

        for path in unique {
            exact.insert(path);

            // Index every path-boundary suffix (`a/b/c.py` -> `a/b/c.py`, `b/c.py`, `c.py`).
            by_suffix.entry(path).or_default().push(path);
            let mut offset = 0usize;
            while let Some(rel_slash) = path[offset..].find('/') {
                let next_start = offset + rel_slash + 1;
                if next_start < path.len() {
                    by_suffix.entry(&path[next_start..]).or_default().push(path);
                }
                offset = next_start;
            }

            // Index Go package directories and every directory suffix for package-level resolution.
            if path.ends_with(".go") {
                let dir = parent_dir(path);
                if !dir.is_empty() {
                    go_by_dir.entry(dir).or_default().push(path);
                    let mut d_off = 0usize;
                    while let Some(rel_slash) = dir[d_off..].find('/') {
                        let next_start = d_off + rel_slash + 1;
                        if next_start < dir.len() {
                            go_by_dir.entry(&dir[next_start..]).or_default().push(path);
                        }
                        d_off = next_start;
                    }
                }
            }
        }

        Self {
            exact,
            by_suffix,
            go_by_dir,
        }
    }

    /// Resolves `module_spec` imported from `caller_file` into matching repository file paths.
    pub(crate) fn resolve_module_files(
        &self,
        caller_file: &str,
        module_spec: &str,
    ) -> Vec<&'a str> {
        let mut out: Vec<&'a str> = Vec::new();
        let spec = module_spec.trim();
        if spec.is_empty() {
            return out;
        }

        // 1. Rust `crate::`, `super::`, `self::`
        if spec == "crate"
            || spec == "super"
            || spec == "self"
            || spec.starts_with("crate::")
            || spec.starts_with("super::")
            || spec.starts_with("self::")
        {
            self.resolve_rust_module(caller_file, spec, &mut out);
            dedup_preserve_order(&mut out);
            return out;
        }

        // 2. Relative JS/TS (`./...`, `../...`)
        if spec.starts_with("./") || spec.starts_with("../") || spec == "." || spec == ".." {
            if caller_file.ends_with(".py") {
                self.resolve_python_module(caller_file, spec, &mut out);
            } else {
                self.resolve_ts_relative_module(caller_file, spec, &mut out);
            }
            dedup_preserve_order(&mut out);
            return out;
        }

        // 3. Python relative dotted (`.mod`, `..pkg.mod`) or Python file caller
        if caller_file.ends_with(".py") {
            self.resolve_python_module(caller_file, spec, &mut out);
            dedup_preserve_order(&mut out);
            return out;
        }

        // 4. Go package import (`"acme/billing"`, `"github.com/org/repo/internal/auth"`)
        if caller_file.ends_with(".go") {
            self.resolve_go_package(spec, &mut out);
            dedup_preserve_order(&mut out);
            return out;
        }

        // 5. JS/TS non-relative path alias (`@/auth`, `~/auth`, `src/auth`)
        let cleaned = spec
            .strip_prefix("@/")
            .or_else(|| spec.strip_prefix("~/"))
            .unwrap_or(spec);
        self.push_ts_candidates(cleaned, false, &mut out);
        dedup_preserve_order(&mut out);
        out
    }

    fn push_exact_or_suffix(&self, candidate: &str, allow_suffix: bool, out: &mut Vec<&'a str>) {
        if let Some(&f) = self.exact.get(candidate) {
            out.push(f);
            return;
        }
        if allow_suffix {
            if let Some(matches) = self.by_suffix.get(candidate) {
                out.extend(matches.iter().copied());
            }
        }
    }

    fn resolve_ts_relative_module(&self, caller_file: &str, spec: &str, out: &mut Vec<&'a str>) {
        let base_dir = parent_dir(caller_file);
        let joined = normalize_rel_path(base_dir, spec);
        self.push_ts_candidates(&joined, false, out);
    }

    fn push_ts_candidates(&self, base: &str, allow_suffix: bool, out: &mut Vec<&'a str>) {
        let base = base.trim_start_matches('/').trim_end_matches('/');
        if base.is_empty() {
            return;
        }
        self.push_exact_or_suffix(base, allow_suffix, out);

        // Handle TS ESM imports that write `.js`/`.mjs`/`.cjs` pointing to `.ts`/`.tsx` sources.
        let stem = base
            .strip_suffix(".js")
            .or_else(|| base.strip_suffix(".mjs"))
            .or_else(|| base.strip_suffix(".cjs"))
            .unwrap_or(base);

        for ext in [
            ".ts",
            ".tsx",
            ".js",
            ".jsx",
            ".mjs",
            ".cjs",
            "/index.ts",
            "/index.tsx",
            "/index.js",
            "/index.jsx",
        ] {
            let cand = format!("{stem}{ext}");
            self.push_exact_or_suffix(&cand, allow_suffix, out);
        }
    }

    fn resolve_python_module(&self, caller_file: &str, spec: &str, out: &mut Vec<&'a str>) {
        let leading_dots = spec.bytes().take_while(|&b| b == b'.').count();
        let tail = &spec[leading_dots..];
        let rel_mod = tail.replace('.', "/");

        if leading_dots > 0 {
            let mut dir = parent_dir(caller_file);
            for _ in 1..leading_dots {
                dir = parent_dir(dir);
            }
            let base = if rel_mod.is_empty() {
                dir.to_string()
            } else if dir.is_empty() {
                rel_mod
            } else {
                format!("{dir}/{rel_mod}")
            };
            if !base.is_empty() {
                self.push_exact_or_suffix(&format!("{base}.py"), false, out);
                self.push_exact_or_suffix(&format!("{base}/__init__.py"), false, out);
            } else {
                self.push_exact_or_suffix("__init__.py", false, out);
            }
        } else {
            self.push_exact_or_suffix(&format!("{rel_mod}.py"), true, out);
            self.push_exact_or_suffix(&format!("{rel_mod}/__init__.py"), true, out);
        }
    }

    fn resolve_rust_module(&self, caller_file: &str, spec: &str, out: &mut Vec<&'a str>) {
        let push_rs = |base: &str, out: &mut Vec<&'a str>| {
            let b = base.trim_matches('/');
            if b.is_empty() {
                self.push_exact_or_suffix("lib.rs", false, out);
                self.push_exact_or_suffix("main.rs", false, out);
                return;
            }
            self.push_exact_or_suffix(&format!("{b}.rs"), false, out);
            self.push_exact_or_suffix(&format!("{b}/mod.rs"), false, out);
        };

        if let Some(rest) = spec.strip_prefix("crate") {
            let src_root = find_rust_src_root(caller_file);
            let sub = rest.trim_start_matches("::").replace("::", "/");
            if sub.is_empty() {
                if src_root.is_empty() {
                    self.push_exact_or_suffix("lib.rs", false, out);
                    self.push_exact_or_suffix("main.rs", false, out);
                } else {
                    self.push_exact_or_suffix(&format!("{src_root}/lib.rs"), false, out);
                    self.push_exact_or_suffix(&format!("{src_root}/main.rs"), false, out);
                }
            } else if src_root.is_empty() {
                push_rs(&sub, out);
            } else {
                push_rs(&format!("{src_root}/{sub}"), out);
            }
        } else if let Some(rest) = spec.strip_prefix("super") {
            let mut dir = rust_parent_module_dir(caller_file);
            let mut tail = rest.trim_start_matches("::");
            while let Some(next_tail) = tail.strip_prefix("super") {
                dir = parent_dir(dir);
                tail = next_tail.trim_start_matches("::");
            }
            let sub = tail.replace("::", "/");
            if sub.is_empty() {
                push_rs(dir, out);
                if !dir.is_empty() {
                    self.push_exact_or_suffix(&format!("{dir}/lib.rs"), false, out);
                    self.push_exact_or_suffix(&format!("{dir}/main.rs"), false, out);
                }
            } else if dir.is_empty() {
                push_rs(&sub, out);
            } else {
                push_rs(&format!("{dir}/{sub}"), out);
            }
        } else if let Some(rest) = spec.strip_prefix("self") {
            let dir = rust_self_module_dir(caller_file);
            let sub = rest.trim_start_matches("::").replace("::", "/");
            if sub.is_empty() {
                self.push_exact_or_suffix(caller_file, false, out);
            } else if dir.is_empty() {
                push_rs(&sub, out);
            } else {
                push_rs(&format!("{dir}/{sub}"), out);
            }
        }
    }

    fn resolve_go_package(&self, spec: &str, out: &mut Vec<&'a str>) {
        // Match the longest trailing path suffix of `spec` against Go package directories.
        let mut cur = spec.trim_matches('/');
        loop {
            if let Some(files) = self.go_by_dir.get(cur) {
                out.extend(files.iter().copied());
                return;
            }
            if let Some((_, next)) = cur.split_once('/') {
                cur = next;
            } else {
                break;
            }
        }
    }
}

/// Computes the effective module specifier when calling a qualified callee `qual.func` /
/// `qual::func` through an import `imp` (handling both namespace imports where
/// `original_name == None` AND submodule imports like `use crate::iam;` or `from . import mod`
/// where `original_name == Some("iam")`!).
pub(crate) fn qualified_module_spec(imp: &FileImport, caller_file: &str) -> String {
    match &imp.original_name {
        None => imp.module_spec.clone(),
        Some(orig) => {
            if caller_file.ends_with(".rs") {
                format!("{}::{orig}", imp.module_spec.trim_end_matches("::"))
            } else if caller_file.ends_with(".py") {
                if imp.module_spec.ends_with('.') {
                    format!("{}{orig}", imp.module_spec)
                } else {
                    format!("{}.{orig}", imp.module_spec)
                }
            } else {
                imp.module_spec.clone()
            }
        }
    }
}

// =============================================================================
// 3. INTERNAL STRING & PATH HELPERS
// =============================================================================

fn split_as_alias(item: &str) -> (&str, &str) {
    if let Some((left, right)) = item.split_once(" as ") {
        (left.trim(), right.trim())
    } else {
        let t = item.trim();
        (t, t)
    }
}

fn is_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_alphabetic() || first == '_' || first == '$')
        && chars.all(|c| c.is_alphanumeric() || c == '_' || c == '$')
}

fn extract_quoted_str(s: &str) -> Option<&str> {
    let first = s.as_bytes().first().copied()?;
    if !matches!(first, b'"' | b'\'' | b'`') {
        return None;
    }
    let rest = &s[1..];
    let end = rest.find(first as char)?;
    Some(&rest[..end])
}

fn split_top_level_commas(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (idx, b) in s.bytes().enumerate() {
        match b {
            b'{' => depth += 1,
            b'}' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                let piece = s[start..idx].trim();
                if !piece.is_empty() {
                    parts.push(piece);
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    let tail = s[start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    parts
}

fn parent_dir(path: &str) -> &str {
    path.rsplit_once('/').map(|(d, _)| d).unwrap_or("")
}

fn normalize_rel_path(base_dir: &str, rel: &str) -> String {
    let mut stack: Vec<&str> = Vec::new();
    if !base_dir.is_empty() {
        for seg in base_dir.split('/') {
            if !seg.is_empty() && seg != "." {
                stack.push(seg);
            }
        }
    }
    for seg in rel.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            other => stack.push(other),
        }
    }
    stack.join("/")
}

fn find_rust_src_root(caller_file: &str) -> &str {
    if caller_file.starts_with("src/") {
        return "src";
    }
    if let Some(pos) = caller_file.rfind("/src/") {
        return &caller_file[..pos + 4];
    }
    ""
}

fn rust_parent_module_dir(caller_file: &str) -> &str {
    let dir = parent_dir(caller_file);
    let file_name = caller_file.rsplit('/').next().unwrap_or(caller_file);
    if matches!(file_name, "mod.rs" | "lib.rs" | "main.rs") {
        parent_dir(dir)
    } else {
        dir
    }
}

fn rust_self_module_dir(caller_file: &str) -> &str {
    let file_name = caller_file.rsplit('/').next().unwrap_or(caller_file);
    if matches!(file_name, "mod.rs" | "lib.rs" | "main.rs") {
        parent_dir(caller_file)
    } else {
        caller_file.strip_suffix(".rs").unwrap_or(caller_file)
    }
}

fn dedup_preserve_order<'a>(v: &mut Vec<&'a str>) {
    let mut seen: HashSet<&'a str, FxBuildHasher> = HashSet::with_hasher(FxBuildHasher);
    v.retain(|item| seen.insert(*item));
}
