//! Single-pass Aho-Corasick sink & opaque-escape matchers (with direct resource dispatch),
//! fast-path callee + qualified-callee extractor, and async topic / ARN pattern helpers.

use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use ironforge_protocol::{SbmOpaqueEscape, SbmSink, SinkTier};
use regex::Regex;

use super::{static_regex, ExtractedSinkDetail, SinkCategory, SinkSensitivityTier};

const SINK_GROUP_IAM: u8 = 0;
const SINK_GROUP_EXEC: u8 = 1;
const SINK_GROUP_SECRET: u8 = 2;
const SINK_GROUP_LEDGER: u8 = 3;
const SINK_GROUP_RAW_SQL: u8 = 4;
const SINK_GROUP_EGRESS: u8 = 5;

const GROUP_BIT_IAM: u8 = 1 << SINK_GROUP_IAM;
const GROUP_BIT_EXEC: u8 = 1 << SINK_GROUP_EXEC;
const GROUP_BIT_SECRET: u8 = 1 << SINK_GROUP_SECRET;
const GROUP_BIT_LEDGER: u8 = 1 << SINK_GROUP_LEDGER;
const GROUP_BIT_RAW_SQL: u8 = 1 << SINK_GROUP_RAW_SQL;
const GROUP_BIT_EGRESS: u8 = 1 << SINK_GROUP_EGRESS;

struct SinkPatternSpec {
    pattern: &'static str,
    group_idx: u8,
    case_sensitive: bool,
    word_boundary: bool,
    reject_dot_prefix: bool,
    default_resource: &'static str,
    priority: u8,
}

const SINK_SPECS: &[SinkPatternSpec] = &[
    // Group 0: Tier-0 IAM / Cloud Policy Mutations
    SinkPatternSpec {
        pattern: "AssumeRole",
        group_idx: SINK_GROUP_IAM,
        case_sensitive: true,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "aws:iam:AssumeRole",
        priority: 6,
    },
    SinkPatternSpec {
        pattern: "assume_role",
        group_idx: SINK_GROUP_IAM,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "aws:iam:AssumeRole",
        priority: 6,
    },
    SinkPatternSpec {
        pattern: "attach_role_policy",
        group_idx: SINK_GROUP_IAM,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "aws:iam:AttachRolePolicy",
        priority: 5,
    },
    SinkPatternSpec {
        pattern: "put_role_policy",
        group_idx: SINK_GROUP_IAM,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "aws:iam:PutRolePolicy",
        priority: 4,
    },
    SinkPatternSpec {
        pattern: "create_policy",
        group_idx: SINK_GROUP_IAM,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "aws:iam:CreatePolicy",
        priority: 3,
    },
    SinkPatternSpec {
        pattern: "create_access_key",
        group_idx: SINK_GROUP_IAM,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "aws:iam:CreateAccessKey",
        priority: 2,
    },
    SinkPatternSpec {
        pattern: "aws:iam:",
        group_idx: SINK_GROUP_IAM,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "aws:iam:PolicyMutation",
        priority: 1,
    },
    SinkPatternSpec {
        pattern: "grant_admin",
        group_idx: SINK_GROUP_IAM,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "aws:iam:PolicyMutation",
        priority: 1,
    },
    SinkPatternSpec {
        pattern: "clusterrolebinding",
        group_idx: SINK_GROUP_IAM,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "aws:iam:PolicyMutation",
        priority: 1,
    },
    // Group 1: Tier-0 Shell / Command Execution (Python, JS/TS, Rust, Go, Java/Kotlin, C/C++)
    SinkPatternSpec {
        pattern: "subprocess.run",
        group_idx: SINK_GROUP_EXEC,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "shell:subprocess",
        priority: 6,
    },
    SinkPatternSpec {
        pattern: "subprocess.popen",
        group_idx: SINK_GROUP_EXEC,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "shell:subprocess",
        priority: 6,
    },
    SinkPatternSpec {
        pattern: "subprocess.call",
        group_idx: SINK_GROUP_EXEC,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "shell:subprocess",
        priority: 6,
    },
    SinkPatternSpec {
        pattern: "subprocess.check_output",
        group_idx: SINK_GROUP_EXEC,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "shell:subprocess",
        priority: 6,
    },
    SinkPatternSpec {
        pattern: "os.system(",
        group_idx: SINK_GROUP_EXEC,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "shell:os.system",
        priority: 5,
    },
    SinkPatternSpec {
        pattern: "os.popen(",
        group_idx: SINK_GROUP_EXEC,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "shell:os.system",
        priority: 5,
    },
    SinkPatternSpec {
        pattern: "Command::new(",
        group_idx: SINK_GROUP_EXEC,
        case_sensitive: true,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "shell:std::process::Command",
        priority: 4,
    },
    SinkPatternSpec {
        pattern: "exec.Command(",
        group_idx: SINK_GROUP_EXEC,
        case_sensitive: true,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "shell:os/exec.Command",
        priority: 3,
    },
    SinkPatternSpec {
        pattern: "ProcessBuilder(",
        group_idx: SINK_GROUP_EXEC,
        case_sensitive: true,
        word_boundary: true,
        reject_dot_prefix: false,
        default_resource: "shell:java.lang.ProcessBuilder",
        priority: 3,
    },
    SinkPatternSpec {
        pattern: "Runtime.getRuntime().exec",
        group_idx: SINK_GROUP_EXEC,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "shell:java.lang.Runtime.exec",
        priority: 3,
    },
    SinkPatternSpec {
        pattern: "InitialContext.lookup",
        group_idx: SINK_GROUP_EXEC,
        case_sensitive: true,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "java:jndi:InitialContext.lookup",
        priority: 3,
    },
    SinkPatternSpec {
        pattern: "child_process",
        group_idx: SINK_GROUP_EXEC,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "shell:child_process",
        priority: 2,
    },
    SinkPatternSpec {
        pattern: "execsync(",
        group_idx: SINK_GROUP_EXEC,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "shell:child_process",
        priority: 2,
    },
    SinkPatternSpec {
        pattern: "spawnsync(",
        group_idx: SINK_GROUP_EXEC,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "shell:child_process",
        priority: 2,
    },
    SinkPatternSpec {
        pattern: "system(",
        group_idx: SINK_GROUP_EXEC,
        case_sensitive: true,
        word_boundary: true,
        reject_dot_prefix: true,
        default_resource: "shell:c:system",
        priority: 1,
    },
    SinkPatternSpec {
        pattern: "popen(",
        group_idx: SINK_GROUP_EXEC,
        case_sensitive: true,
        word_boundary: true,
        reject_dot_prefix: true,
        default_resource: "shell:c:popen",
        priority: 1,
    },
    SinkPatternSpec {
        pattern: "execve(",
        group_idx: SINK_GROUP_EXEC,
        case_sensitive: true,
        word_boundary: true,
        reject_dot_prefix: true,
        default_resource: "shell:c:execve",
        priority: 1,
    },
    SinkPatternSpec {
        pattern: "execvp(",
        group_idx: SINK_GROUP_EXEC,
        case_sensitive: true,
        word_boundary: true,
        reject_dot_prefix: true,
        default_resource: "shell:c:execvp",
        priority: 1,
    },
    SinkPatternSpec {
        pattern: "execl(",
        group_idx: SINK_GROUP_EXEC,
        case_sensitive: true,
        word_boundary: true,
        reject_dot_prefix: true,
        default_resource: "shell:c:execl",
        priority: 1,
    },
    // Group 2: Tier-0 Secrets / KMS / Vault / Env Secret Reads
    SinkPatternSpec {
        pattern: "get_secret_value",
        group_idx: SINK_GROUP_SECRET,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "secret:aws:secretsmanager",
        priority: 4,
    },
    SinkPatternSpec {
        pattern: "GetSecretValue",
        group_idx: SINK_GROUP_SECRET,
        case_sensitive: true,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "secret:aws:secretsmanager",
        priority: 4,
    },
    SinkPatternSpec {
        pattern: "secretsmanager",
        group_idx: SINK_GROUP_SECRET,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "secret:aws:secretsmanager",
        priority: 4,
    },
    SinkPatternSpec {
        pattern: "kms.decrypt",
        group_idx: SINK_GROUP_SECRET,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "secret:aws:kms:Decrypt",
        priority: 3,
    },
    SinkPatternSpec {
        pattern: "vault.read",
        group_idx: SINK_GROUP_SECRET,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "secret:vault:read",
        priority: 2,
    },
    SinkPatternSpec {
        pattern: "os.environ[",
        group_idx: SINK_GROUP_SECRET,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "secret:env:read",
        priority: 1,
    },
    SinkPatternSpec {
        pattern: "os.environ.get(",
        group_idx: SINK_GROUP_SECRET,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "secret:env:read",
        priority: 1,
    },
    SinkPatternSpec {
        pattern: "os.getenv(",
        group_idx: SINK_GROUP_SECRET,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "secret:env:read",
        priority: 1,
    },
    SinkPatternSpec {
        pattern: "process.env.",
        group_idx: SINK_GROUP_SECRET,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "secret:env:read",
        priority: 1,
    },
    SinkPatternSpec {
        pattern: "std::env::var(",
        group_idx: SINK_GROUP_SECRET,
        case_sensitive: true,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "secret:env:read",
        priority: 1,
    },
    SinkPatternSpec {
        pattern: "os.Getenv(",
        group_idx: SINK_GROUP_SECRET,
        case_sensitive: true,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "secret:env:read",
        priority: 1,
    },
    SinkPatternSpec {
        pattern: "System.getenv(",
        group_idx: SINK_GROUP_SECRET,
        case_sensitive: true,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "secret:env:read",
        priority: 1,
    },
    SinkPatternSpec {
        pattern: "getenv(",
        group_idx: SINK_GROUP_SECRET,
        case_sensitive: true,
        word_boundary: true,
        reject_dot_prefix: true,
        default_resource: "secret:env:read",
        priority: 1,
    },
    // Group 3: Tier-0 Billing / Ledger Writes
    SinkPatternSpec {
        pattern: "ledger.credit",
        group_idx: SINK_GROUP_LEDGER,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "billing:ledger:mutate",
        priority: 1,
    },
    SinkPatternSpec {
        pattern: "ledger.debit",
        group_idx: SINK_GROUP_LEDGER,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "billing:ledger:mutate",
        priority: 1,
    },
    SinkPatternSpec {
        pattern: "ledger.write",
        group_idx: SINK_GROUP_LEDGER,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "billing:ledger:mutate",
        priority: 1,
    },
    SinkPatternSpec {
        pattern: "ledger.transfer",
        group_idx: SINK_GROUP_LEDGER,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "billing:ledger:mutate",
        priority: 1,
    },
    SinkPatternSpec {
        pattern: "stripe.refund",
        group_idx: SINK_GROUP_LEDGER,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "billing:ledger:mutate",
        priority: 1,
    },
    SinkPatternSpec {
        pattern: "stripe.transfers",
        group_idx: SINK_GROUP_LEDGER,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "billing:ledger:mutate",
        priority: 1,
    },
    SinkPatternSpec {
        pattern: "issue_refund(",
        group_idx: SINK_GROUP_LEDGER,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "billing:ledger:mutate",
        priority: 1,
    },
    SinkPatternSpec {
        pattern: "transfer_funds(",
        group_idx: SINK_GROUP_LEDGER,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "billing:ledger:mutate",
        priority: 1,
    },
    SinkPatternSpec {
        pattern: "payout(",
        group_idx: SINK_GROUP_LEDGER,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "billing:ledger:mutate",
        priority: 1,
    },
    // Group 4: Raw SQL Queries (Python, JS/TS, Rust, Go, Java/Kotlin JDBC)
    SinkPatternSpec {
        pattern: "cursor.execute(",
        group_idx: SINK_GROUP_RAW_SQL,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "sql:raw_query",
        priority: 1,
    },
    SinkPatternSpec {
        pattern: "db.execute(",
        group_idx: SINK_GROUP_RAW_SQL,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "sql:raw_query",
        priority: 1,
    },
    SinkPatternSpec {
        pattern: "db.exec(",
        group_idx: SINK_GROUP_RAW_SQL,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "sql:raw_query",
        priority: 1,
    },
    SinkPatternSpec {
        pattern: "db.query(",
        group_idx: SINK_GROUP_RAW_SQL,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "sql:raw_query",
        priority: 1,
    },
    SinkPatternSpec {
        pattern: "raw_sql(",
        group_idx: SINK_GROUP_RAW_SQL,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "sql:raw_query",
        priority: 1,
    },
    SinkPatternSpec {
        pattern: "execute_raw(",
        group_idx: SINK_GROUP_RAW_SQL,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "sql:raw_query",
        priority: 1,
    },
    SinkPatternSpec {
        pattern: "sqlx::query",
        group_idx: SINK_GROUP_RAW_SQL,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "sql:raw_query",
        priority: 1,
    },
    SinkPatternSpec {
        pattern: "prisma.$queryraw",
        group_idx: SINK_GROUP_RAW_SQL,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "sql:raw_query",
        priority: 1,
    },
    SinkPatternSpec {
        pattern: "prisma.$executeraw",
        group_idx: SINK_GROUP_RAW_SQL,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "sql:raw_query",
        priority: 1,
    },
    SinkPatternSpec {
        pattern: "createStatement(",
        group_idx: SINK_GROUP_RAW_SQL,
        case_sensitive: true,
        word_boundary: true,
        reject_dot_prefix: false,
        default_resource: "sql:raw_query",
        priority: 1,
    },
    SinkPatternSpec {
        pattern: "executeQuery(",
        group_idx: SINK_GROUP_RAW_SQL,
        case_sensitive: true,
        word_boundary: true,
        reject_dot_prefix: false,
        default_resource: "sql:raw_query",
        priority: 1,
    },
    SinkPatternSpec {
        pattern: "executeUpdate(",
        group_idx: SINK_GROUP_RAW_SQL,
        case_sensitive: true,
        word_boundary: true,
        reject_dot_prefix: false,
        default_resource: "sql:raw_write",
        priority: 2,
    },
    SinkPatternSpec {
        pattern: "jdbcTemplate.execute(",
        group_idx: SINK_GROUP_RAW_SQL,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "sql:raw_query",
        priority: 1,
    },
    // Group 5: External Network Egress
    SinkPatternSpec {
        pattern: "requests.get(",
        group_idx: SINK_GROUP_EGRESS,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "net:http:egress",
        priority: 1,
    },
    SinkPatternSpec {
        pattern: "requests.post(",
        group_idx: SINK_GROUP_EGRESS,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "net:http:egress",
        priority: 1,
    },
    SinkPatternSpec {
        pattern: "requests.put(",
        group_idx: SINK_GROUP_EGRESS,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "net:http:egress",
        priority: 1,
    },
    SinkPatternSpec {
        pattern: "requests.request(",
        group_idx: SINK_GROUP_EGRESS,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "net:http:egress",
        priority: 1,
    },
    SinkPatternSpec {
        pattern: "httpx.get(",
        group_idx: SINK_GROUP_EGRESS,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "net:http:egress",
        priority: 1,
    },
    SinkPatternSpec {
        pattern: "httpx.post(",
        group_idx: SINK_GROUP_EGRESS,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "net:http:egress",
        priority: 1,
    },
    SinkPatternSpec {
        pattern: "urllib.request",
        group_idx: SINK_GROUP_EGRESS,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "net:http:egress",
        priority: 1,
    },
    SinkPatternSpec {
        pattern: "fetch(",
        group_idx: SINK_GROUP_EGRESS,
        case_sensitive: false,
        word_boundary: true,
        reject_dot_prefix: false,
        default_resource: "net:http:egress",
        priority: 1,
    },
    SinkPatternSpec {
        pattern: "axios.get(",
        group_idx: SINK_GROUP_EGRESS,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "net:http:egress",
        priority: 1,
    },
    SinkPatternSpec {
        pattern: "axios.post(",
        group_idx: SINK_GROUP_EGRESS,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "net:http:egress",
        priority: 1,
    },
    SinkPatternSpec {
        pattern: "reqwest::",
        group_idx: SINK_GROUP_EGRESS,
        case_sensitive: false,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "net:http:egress",
        priority: 1,
    },
    SinkPatternSpec {
        pattern: "http.Get(",
        group_idx: SINK_GROUP_EGRESS,
        case_sensitive: true,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "net:http:egress",
        priority: 1,
    },
    SinkPatternSpec {
        pattern: "http.Post(",
        group_idx: SINK_GROUP_EGRESS,
        case_sensitive: true,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "net:http:egress",
        priority: 1,
    },
    SinkPatternSpec {
        pattern: "HttpClient.newHttpClient",
        group_idx: SINK_GROUP_EGRESS,
        case_sensitive: true,
        word_boundary: false,
        reject_dot_prefix: false,
        default_resource: "net:http:egress",
        priority: 1,
    },
    SinkPatternSpec {
        pattern: "curl ",
        group_idx: SINK_GROUP_EGRESS,
        case_sensitive: false,
        word_boundary: true,
        reject_dot_prefix: false,
        default_resource: "net:http:egress",
        priority: 1,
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
    ("dlopen(", "c_dlopen"),
    ("dlsym(", "c_dlsym"),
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
fn is_preceded_by_dot(haystack: &str, byte_idx: usize) -> bool {
    haystack
        .get(..byte_idx)
        .is_some_and(|before| before.ends_with('.'))
}

/// Detects Tier-0 / Tier-1 / Tier-2 sinks on a single pre-sanitized code line using a single-pass
/// `AhoCorasick` automaton with direct resource-tag dispatch (zero secondary rescans and zero
/// allocations when no sink patterns match).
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
    let mut group_res: [&'static str; 6] = [""; 6];
    let mut group_prio: [u8; 6] = [0; 6];

    for m in ac.find_overlapping_iter(code_no_strings) {
        let Some(spec) = SINK_SPECS.get(m.pattern().as_usize()) else {
            continue;
        };
        let g = spec.group_idx as usize;
        if spec.priority <= group_prio[g] {
            continue;
        }
        if spec.case_sensitive && code_no_strings.get(m.start()..m.end()) != Some(spec.pattern) {
            continue;
        }
        if spec.word_boundary && !is_word_boundary_before(code_no_strings, m.start()) {
            continue;
        }
        if spec.reject_dot_prefix && is_preceded_by_dot(code_no_strings, m.start()) {
            continue;
        }
        groups |= 1u8 << spec.group_idx;
        group_res[g] = spec.default_resource;
        group_prio[g] = spec.priority;
    }

    if groups == 0 {
        return Vec::new();
    }

    let mut hits = Vec::new();

    // 1. Tier-0 IAM / Cloud Policy Mutations
    if (groups & GROUP_BIT_IAM) != 0 {
        let arn = extract_arn_from_text(code_no_comments).unwrap_or_default();
        let sink_id = format!("sink::iam::{rel}::L{line_no}");
        hits.push(ExtractedSinkDetail {
            sink: SbmSink {
                id: sink_id,
                tier: SinkTier::Tier0Iam,
                resource: group_res[SINK_GROUP_IAM as usize].to_string(),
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
    if (groups & GROUP_BIT_EXEC) != 0 {
        let sink_id = format!("sink::exec::{rel}::L{line_no}");
        hits.push(ExtractedSinkDetail {
            sink: SbmSink {
                id: sink_id,
                tier: SinkTier::Tier0Exec,
                resource: group_res[SINK_GROUP_EXEC as usize].to_string(),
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
    if (groups & GROUP_BIT_SECRET) != 0 {
        let sink_id = format!("sink::secret::{rel}::L{line_no}");
        hits.push(ExtractedSinkDetail {
            sink: SbmSink {
                id: sink_id,
                tier: SinkTier::Tier0Secret,
                resource: group_res[SINK_GROUP_SECRET as usize].to_string(),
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
    let is_ledger_or_billing = (groups & GROUP_BIT_LEDGER) != 0;
    let is_raw_sql = (groups & GROUP_BIT_RAW_SQL) != 0;
    if is_ledger_or_billing || is_raw_sql {
        let is_mutating_sql = !is_ledger_or_billing
            && (group_res[SINK_GROUP_RAW_SQL as usize] == "sql:raw_write"
                || mutating_sql_automaton().is_some_and(|ac| ac.is_match(code_no_comments)));

        let (tier, sensitivity, resource) = if is_ledger_or_billing || is_mutating_sql {
            (
                SinkTier::Tier0Billing,
                SinkSensitivityTier::Tier0,
                if is_ledger_or_billing {
                    group_res[SINK_GROUP_LEDGER as usize].to_string()
                } else {
                    "sql:raw_write".to_string()
                },
            )
        } else {
            (
                SinkTier::Tier1Standard,
                SinkSensitivityTier::Tier1,
                group_res[SINK_GROUP_RAW_SQL as usize].to_string(),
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
    if (groups & GROUP_BIT_EGRESS) != 0 {
        let sink_id = format!("sink::egress::{rel}::L{line_no}");
        hits.push(ExtractedSinkDetail {
            sink: SbmSink {
                id: sink_id,
                tier: SinkTier::Tier1Standard,
                resource: group_res[SINK_GROUP_EGRESS as usize].to_string(),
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

/// Detects dynamic/opaque escape sites (`eval`, `exec`, `Function(`, `getattr`, `reflect`,
/// `dlopen`, `dlsym`, etc.) using a single-pass `AhoCorasick` automaton.
pub(crate) fn detect_line_opaque_escapes(
    code_no_strings: &str,
    raw_line: &str,
    rel: &str,
    line_no: u32,
) -> Vec<SbmOpaqueEscape> {
    let Some(ac) = opaque_escape_automaton() else {
        return Vec::new();
    };

    let mut matched = [false; OPAQUE_ESCAPE_SPECS.len()];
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
            "exec(" | "dlopen(" | "dlsym(" => {
                is_word_boundary_before(code_no_strings, start)
                    && !is_preceded_by_dot(code_no_strings, start)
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
    static_regex(
        &RE,
        r#"(?:(?:[\p{L}_][\p{L}\p{N}_]*(?:\.|::)){0,3})([\p{L}_][\p{L}\p{N}_]*)\s*\("#,
    )
}

/// Extracts callee identifiers (including qualified `alias.func` / `mod::func` targets for import
/// disambiguation) from a sanitized code line using a `memchr` `(` prefilter and direct backward
/// ASCII scan on ASCII lines.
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
            let mut leaf_start = end;
            while leaf_start > 0
                && (bytes[leaf_start - 1].is_ascii_alphanumeric() || bytes[leaf_start - 1] == b'_')
            {
                leaf_start -= 1;
            }
            if leaf_start >= end {
                continue;
            }
            let first = bytes[leaf_start];
            if !(first.is_ascii_alphabetic() || first == b'_') {
                continue;
            }
            let leaf_name = &line[leaf_start..end];
            if IGNORE_CALLEES.contains(&leaf_name) {
                continue;
            }

            // Walk backward over up to 3 `.` or `::` qualifier segments (e.g., `alias.func` or `iam::run`).
            let mut full_start = leaf_start;
            let mut segments = 0u8;
            while segments < 3 {
                let sep_len = if full_start >= 1 && bytes[full_start - 1] == b'.' {
                    1
                } else if full_start >= 2
                    && bytes[full_start - 1] == b':'
                    && bytes[full_start - 2] == b':'
                {
                    2
                } else {
                    break;
                };
                let seg_end = full_start - sep_len;
                let mut seg_start = seg_end;
                while seg_start > 0
                    && (bytes[seg_start - 1].is_ascii_alphanumeric()
                        || bytes[seg_start - 1] == b'_')
                {
                    seg_start -= 1;
                }
                if seg_start < seg_end
                    && (bytes[seg_start].is_ascii_alphabetic() || bytes[seg_start] == b'_')
                {
                    full_start = seg_start;
                    segments += 1;
                } else {
                    break;
                }
            }

            let callee = &line[full_start..end];
            if callee == self_name {
                continue;
            }
            out.push((callee.to_string(), line_no));
        }
        return;
    }

    let Some(re) = re_call_site() else {
        return;
    };
    for caps in re.captures_iter(line) {
        let Some(full_m) = caps.get(0) else {
            continue;
        };
        let Some(leaf_m) = caps.get(1) else {
            continue;
        };
        let leaf_name = leaf_m.as_str();
        if IGNORE_CALLEES.contains(&leaf_name) {
            continue;
        }
        let qualified = line[full_m.start()..leaf_m.end()].trim();
        if qualified == self_name {
            continue;
        }
        out.push((qualified.to_string(), line_no));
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
