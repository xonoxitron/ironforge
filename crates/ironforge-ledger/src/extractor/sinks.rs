//! Single-pass Aho-Corasick sink & opaque-escape matchers, fast-path callee extractor, and
//! async topic / ARN pattern helpers.

use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use ironforge_protocol::{SbmOpaqueEscape, SbmSink, SinkTier};
use regex::Regex;

use super::{static_regex, ExtractedSinkDetail, SinkCategory, SinkSensitivityTier};

const SINK_GROUP_IAM: u8 = 1 << 0;
const SINK_GROUP_EXEC: u8 = 1 << 1;
const SINK_GROUP_SECRET: u8 = 1 << 2;
const SINK_GROUP_LEDGER: u8 = 1 << 3;
const SINK_GROUP_RAW_SQL: u8 = 1 << 4;
const SINK_GROUP_EGRESS: u8 = 1 << 5;

struct SinkPatternSpec {
    pattern: &'static str,
    group: u8,
    case_sensitive: bool,
    word_boundary: bool,
}

const SINK_SPECS: &[SinkPatternSpec] = &[
    // Group 1: Tier-0 IAM / Cloud Policy Mutations
    SinkPatternSpec {
        pattern: "AssumeRole",
        group: SINK_GROUP_IAM,
        case_sensitive: true,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "assume_role",
        group: SINK_GROUP_IAM,
        case_sensitive: false,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "aws:iam:",
        group: SINK_GROUP_IAM,
        case_sensitive: false,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "create_policy",
        group: SINK_GROUP_IAM,
        case_sensitive: false,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "attach_role_policy",
        group: SINK_GROUP_IAM,
        case_sensitive: false,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "put_role_policy",
        group: SINK_GROUP_IAM,
        case_sensitive: false,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "create_access_key",
        group: SINK_GROUP_IAM,
        case_sensitive: false,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "grant_admin",
        group: SINK_GROUP_IAM,
        case_sensitive: false,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "clusterrolebinding",
        group: SINK_GROUP_IAM,
        case_sensitive: false,
        word_boundary: false,
    },
    // Group 2: Tier-0 Shell / Command Execution
    SinkPatternSpec {
        pattern: "subprocess.run",
        group: SINK_GROUP_EXEC,
        case_sensitive: false,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "subprocess.popen",
        group: SINK_GROUP_EXEC,
        case_sensitive: false,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "subprocess.call",
        group: SINK_GROUP_EXEC,
        case_sensitive: false,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "subprocess.check_output",
        group: SINK_GROUP_EXEC,
        case_sensitive: false,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "os.system(",
        group: SINK_GROUP_EXEC,
        case_sensitive: false,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "os.popen(",
        group: SINK_GROUP_EXEC,
        case_sensitive: false,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "child_process",
        group: SINK_GROUP_EXEC,
        case_sensitive: false,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "execsync(",
        group: SINK_GROUP_EXEC,
        case_sensitive: false,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "spawnsync(",
        group: SINK_GROUP_EXEC,
        case_sensitive: false,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "Command::new(",
        group: SINK_GROUP_EXEC,
        case_sensitive: true,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "exec.Command(",
        group: SINK_GROUP_EXEC,
        case_sensitive: true,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "runtime.getruntime().exec",
        group: SINK_GROUP_EXEC,
        case_sensitive: false,
        word_boundary: false,
    },
    // Group 3: Tier-0 Secrets / KMS / Vault / Env Secret Reads
    SinkPatternSpec {
        pattern: "get_secret_value",
        group: SINK_GROUP_SECRET,
        case_sensitive: false,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "GetSecretValue",
        group: SINK_GROUP_SECRET,
        case_sensitive: true,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "secretsmanager",
        group: SINK_GROUP_SECRET,
        case_sensitive: false,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "kms.decrypt",
        group: SINK_GROUP_SECRET,
        case_sensitive: false,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "vault.read",
        group: SINK_GROUP_SECRET,
        case_sensitive: false,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "os.environ[",
        group: SINK_GROUP_SECRET,
        case_sensitive: false,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "os.environ.get(",
        group: SINK_GROUP_SECRET,
        case_sensitive: false,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "os.getenv(",
        group: SINK_GROUP_SECRET,
        case_sensitive: false,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "process.env.",
        group: SINK_GROUP_SECRET,
        case_sensitive: false,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "std::env::var(",
        group: SINK_GROUP_SECRET,
        case_sensitive: true,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "os.Getenv(",
        group: SINK_GROUP_SECRET,
        case_sensitive: true,
        word_boundary: false,
    },
    // Group 4a: Tier-0 Billing / Ledger Writes
    SinkPatternSpec {
        pattern: "ledger.credit",
        group: SINK_GROUP_LEDGER,
        case_sensitive: false,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "ledger.debit",
        group: SINK_GROUP_LEDGER,
        case_sensitive: false,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "ledger.write",
        group: SINK_GROUP_LEDGER,
        case_sensitive: false,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "ledger.transfer",
        group: SINK_GROUP_LEDGER,
        case_sensitive: false,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "stripe.refund",
        group: SINK_GROUP_LEDGER,
        case_sensitive: false,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "stripe.transfers",
        group: SINK_GROUP_LEDGER,
        case_sensitive: false,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "issue_refund(",
        group: SINK_GROUP_LEDGER,
        case_sensitive: false,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "transfer_funds(",
        group: SINK_GROUP_LEDGER,
        case_sensitive: false,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "payout(",
        group: SINK_GROUP_LEDGER,
        case_sensitive: false,
        word_boundary: false,
    },
    // Group 4b: Raw SQL Queries
    SinkPatternSpec {
        pattern: "cursor.execute(",
        group: SINK_GROUP_RAW_SQL,
        case_sensitive: false,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "db.execute(",
        group: SINK_GROUP_RAW_SQL,
        case_sensitive: false,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "db.exec(",
        group: SINK_GROUP_RAW_SQL,
        case_sensitive: false,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "db.query(",
        group: SINK_GROUP_RAW_SQL,
        case_sensitive: false,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "raw_sql(",
        group: SINK_GROUP_RAW_SQL,
        case_sensitive: false,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "execute_raw(",
        group: SINK_GROUP_RAW_SQL,
        case_sensitive: false,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "sqlx::query",
        group: SINK_GROUP_RAW_SQL,
        case_sensitive: false,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "prisma.$queryraw",
        group: SINK_GROUP_RAW_SQL,
        case_sensitive: false,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "prisma.$executeraw",
        group: SINK_GROUP_RAW_SQL,
        case_sensitive: false,
        word_boundary: false,
    },
    // Group 5: External Network Egress
    SinkPatternSpec {
        pattern: "requests.get(",
        group: SINK_GROUP_EGRESS,
        case_sensitive: false,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "requests.post(",
        group: SINK_GROUP_EGRESS,
        case_sensitive: false,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "requests.put(",
        group: SINK_GROUP_EGRESS,
        case_sensitive: false,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "requests.request(",
        group: SINK_GROUP_EGRESS,
        case_sensitive: false,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "httpx.get(",
        group: SINK_GROUP_EGRESS,
        case_sensitive: false,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "httpx.post(",
        group: SINK_GROUP_EGRESS,
        case_sensitive: false,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "urllib.request",
        group: SINK_GROUP_EGRESS,
        case_sensitive: false,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "fetch(",
        group: SINK_GROUP_EGRESS,
        case_sensitive: false,
        word_boundary: true,
    },
    SinkPatternSpec {
        pattern: "axios.get(",
        group: SINK_GROUP_EGRESS,
        case_sensitive: false,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "axios.post(",
        group: SINK_GROUP_EGRESS,
        case_sensitive: false,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "reqwest::",
        group: SINK_GROUP_EGRESS,
        case_sensitive: false,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "http.Get(",
        group: SINK_GROUP_EGRESS,
        case_sensitive: true,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "http.Post(",
        group: SINK_GROUP_EGRESS,
        case_sensitive: true,
        word_boundary: false,
    },
    SinkPatternSpec {
        pattern: "curl ",
        group: SINK_GROUP_EGRESS,
        case_sensitive: false,
        word_boundary: true,
    },
];

fn sink_automaton() -> Option<&'static AhoCorasick> {
    static AC: OnceLock<Option<AhoCorasick>> = OnceLock::new();
    AC.get_or_init(|| {
        AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .match_kind(MatchKind::Standard)
            .build(SINK_SPECS.iter().map(|s| s.pattern))
            .ok()
    })
    .as_ref()
}

fn mutating_sql_automaton() -> Option<&'static AhoCorasick> {
    static AC: OnceLock<Option<AhoCorasick>> = OnceLock::new();
    AC.get_or_init(|| {
        AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .match_kind(MatchKind::Standard)
            .build([
                "insert into",
                "update ",
                "delete from",
                "drop table",
                "ledger",
                "accounts",
                "payments",
            ])
            .ok()
    })
    .as_ref()
}

const OPAQUE_ESCAPE_SPECS: &[(&str, &str)] = &[
    ("eval(", "eval"),
    ("exec(", "exec"),
    ("new Function(", "new_Function"),
    ("Function(", "Function"),
    ("getattr(", "getattr"),
    ("__import__(", "dynamic_import"),
    ("importlib.import_module(", "importlib"),
    ("reflect.ValueOf(", "go_reflect"),
    (".MethodByName(", "go_reflect_method"),
    ("vm.runInNewContext(", "node_vm"),
    ("libloading::Library", "rust_dlopen"),
];

fn opaque_escape_automaton() -> Option<&'static AhoCorasick> {
    static AC: OnceLock<Option<AhoCorasick>> = OnceLock::new();
    AC.get_or_init(|| {
        AhoCorasickBuilder::new()
            .match_kind(MatchKind::Standard)
            .build(OPAQUE_ESCAPE_SPECS.iter().map(|(pat, _)| *pat))
            .ok()
    })
    .as_ref()
}

#[inline]
fn is_word_boundary_before(haystack: &str, byte_idx: usize) -> bool {
    haystack
        .get(..byte_idx)
        .and_then(|before| before.chars().next_back())
        .is_none_or(|prev| !(prev.is_alphanumeric() || prev == '_'))
}

#[inline]
fn contains_ascii_ignore_case(haystack: &str, needle_lower: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle_lower.as_bytes();
    if n.is_empty() {
        return true;
    }
    if n.len() > h.len() {
        return false;
    }
    h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

/// Detects Tier-0 / Tier-1 / Tier-2 sinks on a single pre-sanitized code line using a single-pass
/// `AhoCorasick` automaton (zero allocations when no sink patterns match).
pub(crate) fn detect_line_sinks(
    code_no_strings: &str,
    code_no_comments: &str,
    raw_line: &str,
    rel: &str,
    line_no: u32,
) -> Vec<ExtractedSinkDetail> {
    let Some(ac) = sink_automaton() else {
        return Vec::new();
    };

    let mut groups: u8 = 0;
    for m in ac.find_overlapping_iter(code_no_strings) {
        let Some(spec) = SINK_SPECS.get(m.pattern().as_usize()) else {
            continue;
        };
        if (groups & spec.group) != 0 {
            continue;
        }
        if spec.case_sensitive && code_no_strings.get(m.start()..m.end()) != Some(spec.pattern) {
            continue;
        }
        if spec.word_boundary && !is_word_boundary_before(code_no_strings, m.start()) {
            continue;
        }
        groups |= spec.group;
    }

    if groups == 0 {
        return Vec::new();
    }

    let mut hits = Vec::new();

    // 1. Tier-0 IAM / Cloud Policy Mutations
    if (groups & SINK_GROUP_IAM) != 0 {
        let arn = extract_arn_from_text(code_no_comments).unwrap_or_default();
        let resource = if code_no_strings.contains("AssumeRole")
            || contains_ascii_ignore_case(code_no_strings, "assume_role")
        {
            "aws:iam:AssumeRole".to_string()
        } else if contains_ascii_ignore_case(code_no_strings, "attach_role_policy") {
            "aws:iam:AttachRolePolicy".to_string()
        } else if contains_ascii_ignore_case(code_no_strings, "put_role_policy") {
            "aws:iam:PutRolePolicy".to_string()
        } else if contains_ascii_ignore_case(code_no_strings, "create_policy") {
            "aws:iam:CreatePolicy".to_string()
        } else if contains_ascii_ignore_case(code_no_strings, "create_access_key") {
            "aws:iam:CreateAccessKey".to_string()
        } else {
            "aws:iam:PolicyMutation".to_string()
        };
        let sink_id = format!("sink::iam::{rel}::L{line_no}");
        hits.push(ExtractedSinkDetail {
            sink: SbmSink {
                id: sink_id,
                tier: SinkTier::Tier0Iam,
                resource,
                iac_arn: arn,
            },
            category: SinkCategory::IamPolicy,
            sensitivity: SinkSensitivityTier::Tier0,
            file: rel.to_string(),
            line: line_no,
            snippet: truncate_snippet(raw_line),
        });
    }

    // 2. Tier-0 Shell / Command Execution
    if (groups & SINK_GROUP_EXEC) != 0 {
        let resource = if contains_ascii_ignore_case(code_no_strings, "subprocess") {
            "shell:subprocess".to_string()
        } else if contains_ascii_ignore_case(code_no_strings, "os.system")
            || contains_ascii_ignore_case(code_no_strings, "os.popen")
        {
            "shell:os.system".to_string()
        } else if code_no_strings.contains("Command::new") {
            "shell:std::process::Command".to_string()
        } else if code_no_strings.contains("exec.Command") {
            "shell:os/exec.Command".to_string()
        } else {
            "shell:child_process".to_string()
        };
        let sink_id = format!("sink::exec::{rel}::L{line_no}");
        hits.push(ExtractedSinkDetail {
            sink: SbmSink {
                id: sink_id,
                tier: SinkTier::Tier0Exec,
                resource,
                iac_arn: String::new(),
            },
            category: SinkCategory::ShellExec,
            sensitivity: SinkSensitivityTier::Tier0,
            file: rel.to_string(),
            line: line_no,
            snippet: truncate_snippet(raw_line),
        });
    }

    // 3. Tier-0 Secrets / KMS / Vault / Env Secret Reads
    if (groups & SINK_GROUP_SECRET) != 0 {
        let resource = if contains_ascii_ignore_case(code_no_strings, "secretsmanager")
            || contains_ascii_ignore_case(code_no_strings, "secret_value")
        {
            "secret:aws:secretsmanager".to_string()
        } else if contains_ascii_ignore_case(code_no_strings, "kms") {
            "secret:aws:kms:Decrypt".to_string()
        } else if contains_ascii_ignore_case(code_no_strings, "vault") {
            "secret:vault:read".to_string()
        } else {
            "secret:env:read".to_string()
        };
        let sink_id = format!("sink::secret::{rel}::L{line_no}");
        hits.push(ExtractedSinkDetail {
            sink: SbmSink {
                id: sink_id,
                tier: SinkTier::Tier0Secret,
                resource,
                iac_arn: extract_arn_from_text(code_no_comments).unwrap_or_default(),
            },
            category: SinkCategory::SecretsAccess,
            sensitivity: SinkSensitivityTier::Tier0,
            file: rel.to_string(),
            line: line_no,
            snippet: truncate_snippet(raw_line),
        });
    }

    // 4. Tier-0 Billing / Ledger Writes & Raw SQL Queries
    let is_ledger_or_billing = (groups & SINK_GROUP_LEDGER) != 0;
    let is_raw_sql = (groups & SINK_GROUP_RAW_SQL) != 0;
    if is_ledger_or_billing || is_raw_sql {
        let is_mutating_sql = !is_ledger_or_billing
            && mutating_sql_automaton().is_some_and(|ac| ac.is_match(code_no_comments));

        let (tier, sensitivity, resource) = if is_ledger_or_billing || is_mutating_sql {
            (
                SinkTier::Tier0Billing,
                SinkSensitivityTier::Tier0,
                if is_ledger_or_billing {
                    "billing:ledger:mutate".to_string()
                } else {
                    "sql:raw_write".to_string()
                },
            )
        } else {
            (
                SinkTier::Tier1Standard,
                SinkSensitivityTier::Tier1,
                "sql:raw_query".to_string(),
            )
        };
        let sink_id = format!("sink::sql::{rel}::L{line_no}");
        hits.push(ExtractedSinkDetail {
            sink: SbmSink {
                id: sink_id,
                tier,
                resource,
                iac_arn: String::new(),
            },
            category: SinkCategory::SqlRawOrLedger,
            sensitivity,
            file: rel.to_string(),
            line: line_no,
            snippet: truncate_snippet(raw_line),
        });
    }

    // 5. Tier-1 / Tier-2 External Network Egress
    if (groups & SINK_GROUP_EGRESS) != 0 {
        let sink_id = format!("sink::egress::{rel}::L{line_no}");
        hits.push(ExtractedSinkDetail {
            sink: SbmSink {
                id: sink_id,
                tier: SinkTier::Tier1Standard,
                resource: "net:http:egress".to_string(),
                iac_arn: String::new(),
            },
            category: SinkCategory::ExternalEgress,
            sensitivity: SinkSensitivityTier::Tier1,
            file: rel.to_string(),
            line: line_no,
            snippet: truncate_snippet(raw_line),
        });
    }

    hits
}

/// Detects dynamic/opaque escape sites (`eval`, `exec`, `Function(`, `getattr`, `reflect`, etc.)
/// using a single-pass `AhoCorasick` automaton (zero allocations when no escape patterns match).
pub(crate) fn detect_line_opaque_escapes(
    code_no_strings: &str,
    raw_line: &str,
    rel: &str,
    line_no: u32,
) -> Vec<SbmOpaqueEscape> {
    let Some(ac) = opaque_escape_automaton() else {
        return Vec::new();
    };

    let mut matched = [false; 11];
    let mut any_hit = false;

    for m in ac.find_overlapping_iter(code_no_strings) {
        let pid = m.pattern().as_usize();
        if pid >= matched.len() || matched[pid] {
            continue;
        }
        let Some(&(needle, _)) = OPAQUE_ESCAPE_SPECS.get(pid) else {
            continue;
        };
        let start = m.start();
        let ok = match needle {
            s if s.starts_with('.') => true,
            "exec(" => {
                is_word_boundary_before(code_no_strings, start)
                    && code_no_strings
                        .get(..start)
                        .is_some_and(|before| !before.ends_with('.'))
            }
            "Function(" => {
                is_word_boundary_before(code_no_strings, start)
                    && code_no_strings
                        .get(..start)
                        .is_some_and(|before| !before.ends_with("new "))
            }
            _ => is_word_boundary_before(code_no_strings, start),
        };
        if ok {
            matched[pid] = true;
            any_hit = true;
        }
    }

    if !any_hit {
        return Vec::new();
    }

    let mut escapes = Vec::new();
    for (pid, &hit) in matched.iter().enumerate() {
        if hit {
            if let Some(&(_, tag)) = OPAQUE_ESCAPE_SPECS.get(pid) {
                let id = format!("escape::{rel}::L{line_no}::{tag}");
                escapes.push(SbmOpaqueEscape {
                    id,
                    file: rel.to_string(),
                    line: line_no,
                    expression: truncate_snippet(raw_line),
                    sink_hint: Some(tag.to_string()),
                });
            }
        }
    }

    escapes
}

const IGNORE_CALLEES: &[&str] = &[
    "if", "for", "while", "match", "switch", "return", "catch", "sizeof", "typeof", "fn", "def",
    "func", "function", "async", "await", "print", "println", "format", "vec", "Some", "Ok", "Err",
    "len", "str", "int", "dict", "list", "set", "range", "Depends", "Security",
];

fn re_call_site() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    static_regex(&RE, r#"\b([\p{L}_][\p{L}\p{N}_]*)\s*\("#)
}

/// Extracts callee identifiers from a sanitized code line using a `memchr` `(` prefilter and
/// direct backward ASCII identifier scan on ASCII lines (falling back to Unicode regex only on
/// non-ASCII lines).
pub(crate) fn extract_line_callees(
    line: &str,
    self_name: &str,
    line_no: u32,
    out: &mut Vec<(String, u32)>,
) {
    let bytes = line.as_bytes();
    if memchr::memchr(b'(', bytes).is_none() {
        return;
    }

    if line.is_ascii() {
        for paren_pos in memchr::memchr_iter(b'(', bytes) {
            let mut end = paren_pos;
            while end > 0 && matches!(bytes[end - 1], b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C) {
                end -= 1;
            }
            let mut start = end;
            while start > 0
                && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_')
            {
                start -= 1;
            }
            if start < end {
                let first = bytes[start];
                if first.is_ascii_alphabetic() || first == b'_' {
                    let name = &line[start..end];
                    if name != self_name && !IGNORE_CALLEES.contains(&name) {
                        out.push((name.to_string(), line_no));
                    }
                }
            }
        }
        return;
    }

    let Some(re) = re_call_site() else {
        return;
    };
    for caps in re.captures_iter(line) {
        if let Some(m) = caps.get(1) {
            let name = m.as_str();
            if name != self_name && !IGNORE_CALLEES.contains(&name) {
                out.push((name.to_string(), line_no));
            }
        }
    }
}

fn re_arn() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    static_regex(&RE, r#"arn:aws:[A-Za-z0-9_*:/-]+"#)
}

fn re_async_produce() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    static_regex(
        &RE,
        r#"(?:publish|send|produce|enqueue|xadd)\(\s*["']([^"']+)["']"#,
    )
}

fn re_async_consume() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    static_regex(
        &RE,
        r#"(?:subscribe|consume|consumer|on_message|listen)\(\s*["']([^"']+)["']"#,
    )
}

pub(crate) fn has_async_produce_verb(code_no_strings: &str) -> bool {
    code_no_strings.contains("publish(")
        || code_no_strings.contains("send(")
        || code_no_strings.contains("produce(")
        || code_no_strings.contains("enqueue(")
        || code_no_strings.contains("xadd(")
}

pub(crate) fn has_async_consume_verb(code_no_strings: &str) -> bool {
    code_no_strings.contains("subscribe(")
        || code_no_strings.contains("consume(")
        || code_no_strings.contains("consumer(")
        || code_no_strings.contains("on_message(")
        || code_no_strings.contains("listen(")
}

pub(crate) fn extract_async_produce_topics(line: &str, out: &mut Vec<String>) {
    if let Some(re) = re_async_produce() {
        for caps in re.captures_iter(line) {
            if let Some(m) = caps.get(1) {
                out.push(m.as_str().to_string());
            }
        }
    }
}

pub(crate) fn extract_async_consume_topics(line: &str, out: &mut Vec<String>) {
    if let Some(re) = re_async_consume() {
        for caps in re.captures_iter(line) {
            if let Some(m) = caps.get(1) {
                out.push(m.as_str().to_string());
            }
        }
    }
}

pub(crate) fn extract_arn_from_text(text: &str) -> Option<String> {
    if !text.contains("arn:aws:") {
        return None;
    }
    re_arn()
        .and_then(|re| re.find(text))
        .map(|m| m.as_str().to_string())
}

pub(crate) fn truncate_snippet(line: &str) -> String {
    let trimmed = line.trim();
    if trimmed.len() <= 160 {
        trimmed.to_string()
    } else {
        let mut end = 160;
        while end > 0 && !trimmed.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &trimmed[..end])
    }
}
