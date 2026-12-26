//! Terraform HCL, OpenAPI / Swagger YAML & JSON, and Kubernetes manifest extractors.

use std::sync::OnceLock;

use ironforge_protocol::{SbmBarrier, SbmEntry, SbmSink, SinkTier};
use regex::Regex;

use super::sanitizer::{extract_brace_block_slice, sanitize_all_lines, split_lines_with_spans};
use super::sinks::extract_arn_from_text;
use super::{
    compute_barrier_ast_digest, compute_barrier_policy_digest, make_entry_id, sanitize_id,
    static_regex, ExtractedBarrierDetail, ExtractedSinkDetail, FileExtractor, PendingRoute,
    SinkCategory, SinkSensitivityTier, SourceLanguage, TRUST_ZONE_EXTERNAL_OR_MCP,
};

fn re_tf_block() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    static_regex(
        &RE,
        r#"^(resource|data)\s+"([A-Za-z0-9_]+)"\s+"([A-Za-z0-9_-]+)""#,
    )
}

pub(crate) fn scan_terraform(state: &mut FileExtractor, rel: &str, content: &str) {
    let view = split_lines_with_spans(content);
    let sanitized = sanitize_all_lines(&view.lines, SourceLanguage::Terraform);
    let mut i = 0;

    while i < view.lines.len() {
        let trimmed = sanitized[i].no_comments.trim();
        if sanitized[i].no_strings.trim().is_empty() {
            i += 1;
            continue;
        }
        if let Some(re) = re_tf_block() {
            if let Some(caps) = re.captures(trimmed) {
                let kind = caps.get(1).map(|m| m.as_str()).unwrap_or("resource");
                let res_type = caps.get(2).map(|m| m.as_str()).unwrap_or("");
                let res_name = caps.get(3).map(|m| m.as_str()).unwrap_or("");
                let line_no = (i + 1) as u32;
                let (block, end_idx) = extract_brace_block_slice(content, &view, i, false);

                if res_type.starts_with("aws_iam_") || res_type.contains("iam_policy") {
                    let has_wildcard = block.contains("\"*\"")
                        || block.contains("\"iam:*\"")
                        || block.contains("sts:AssumeRole")
                        || block.contains("AdministratorAccess");
                    let resource = format!("{kind}.{res_type}.{res_name}");
                    let iac_arn = extract_arn_from_text(&block)
                        .unwrap_or_else(|| format!("terraform://{rel}#{res_type}.{res_name}"));
                    let sink_id = format!("sink::iac::{rel}::{res_type}::{res_name}");
                    let tier = if has_wildcard || res_type.contains("policy") {
                        SinkTier::Tier0Iam
                    } else {
                        SinkTier::Tier1Standard
                    };
                    let sensitivity = if tier.is_tier0() {
                        SinkSensitivityTier::Tier0
                    } else {
                        SinkSensitivityTier::Tier1
                    };
                    state.add_sink(ExtractedSinkDetail {
                        sink: SbmSink {
                            id: sink_id,
                            tier,
                            resource,
                            iac_arn,
                        },
                        category: SinkCategory::IamPolicy,
                        sensitivity,
                        file: rel.to_string(),
                        line: line_no,
                        snippet: trimmed.to_string(),
                    });
                } else if res_type.contains("secretsmanager") || res_type.contains("kms_key") {
                    let sink_id = format!("sink::iac::{rel}::{res_type}::{res_name}");
                    state.add_sink(ExtractedSinkDetail {
                        sink: SbmSink {
                            id: sink_id,
                            tier: SinkTier::Tier0Secret,
                            resource: format!("{kind}.{res_type}.{res_name}"),
                            iac_arn: extract_arn_from_text(&block).unwrap_or_else(|| {
                                format!("terraform://{rel}#{res_type}.{res_name}")
                            }),
                        },
                        category: SinkCategory::SecretsAccess,
                        sensitivity: SinkSensitivityTier::Tier0,
                        file: rel.to_string(),
                        line: line_no,
                        snippet: trimmed.to_string(),
                    });
                }

                i = end_idx.max(i + 1);
                continue;
            }
        }
        i += 1;
    }
}

pub(crate) fn scan_openapi_yaml(state: &mut FileExtractor, rel: &str, content: &str) {
    if let Ok(val) = serde_yaml_ng::from_str::<serde_json::Value>(content) {
        extract_openapi_value(state, rel, &val);
    }
}

pub(crate) fn scan_openapi_json(state: &mut FileExtractor, rel: &str, content: &str) {
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(content) {
        extract_openapi_value(state, rel, &val);
    }
}

fn extract_openapi_value(state: &mut FileExtractor, rel: &str, root: &serde_json::Value) {
    let root_security = root.get("security");
    let schemes_str = root
        .get("components")
        .and_then(|c| c.get("securitySchemes"))
        .map(|v| v.to_string());

    let Some(paths) = root.get("paths").and_then(|p| p.as_object()) else {
        return;
    };

    for (path, path_item) in paths {
        let Some(ops) = path_item.as_object() else {
            continue;
        };
        for (method, op_val) in ops {
            let m_lower = method.to_ascii_lowercase();
            if !matches!(
                m_lower.as_str(),
                "get" | "post" | "put" | "delete" | "patch" | "options" | "head"
            ) {
                continue;
            }
            let route = format!("{} {path}", method.to_ascii_uppercase());
            let entry_id = make_entry_id(rel, &route);
            let op_security = op_val.get("security").or(root_security);
            let mut barriers = Vec::new();

            // In OpenAPI 3.x, `security: []`, `security: [{}]`, or `security: [{ bearerAuth: [] }, {}]`
            // permit anonymous/unauthenticated access; only treat as guarded when non-empty AND
            // every security requirement object requires at least one scheme.
            if let Some(sec_arr) = op_security.and_then(|v| v.as_array()) {
                let requires_auth = !sec_arr.is_empty()
                    && sec_arr
                        .iter()
                        .all(|req| req.as_object().is_some_and(|m| !m.is_empty()));
                if requires_auth {
                    let barrier_name = format!("openapi_sec_{m_lower}_{}", sanitize_id(path));
                    let barrier_id = format!("barrier::{rel}::{barrier_name}");
                    let sec_text = op_security.map(|v| v.to_string()).unwrap_or_default();
                    state.add_barrier(ExtractedBarrierDetail {
                        barrier: SbmBarrier {
                            id: barrier_id,
                            kind: "OPENAPI_SECURITY".to_string(),
                            ast_digest: compute_barrier_ast_digest(&sec_text),
                            policy_digest: compute_barrier_policy_digest(schemes_str.as_deref()),
                        },
                        name: barrier_name.clone(),
                        file: rel.to_string(),
                        line: 1,
                        raw_body: sec_text,
                    });
                    barriers.push(barrier_name);
                }
            }

            let op_id = op_val
                .get("operationId")
                .and_then(|v| v.as_str())
                .map(str::to_string);

            state.pending_routes.push(PendingRoute {
                entry: SbmEntry {
                    id: entry_id,
                    trust_zone: TRUST_ZONE_EXTERNAL_OR_MCP.to_string(),
                    route,
                    file: rel.to_string(),
                },
                handler_name: op_id,
                handler_node_id: None,
                barrier_names: barriers,
                file: rel.to_string(),
            });
        }
    }
}

pub(crate) fn scan_k8s_yaml(state: &mut FileExtractor, rel: &str, content: &str) {
    use serde::Deserialize as _;
    for (doc_idx, doc) in serde_yaml_ng::Deserializer::from_str(content).enumerate() {
        let Ok(val) = serde_json::Value::deserialize(doc) else {
            continue;
        };
        let kind = val.get("kind").and_then(|v| v.as_str()).unwrap_or("");
        let name = val
            .get("metadata")
            .and_then(|m| m.get("name"))
            .and_then(|n| n.as_str())
            .unwrap_or("unnamed");
        let ns = val
            .get("metadata")
            .and_then(|m| m.get("namespace"))
            .and_then(|n| n.as_str())
            .unwrap_or("default");

        match kind {
            "ClusterRoleBinding" | "RoleBinding" => {
                let role_name = val
                    .get("roleRef")
                    .and_then(|r| r.get("name"))
                    .and_then(|n| n.as_str())
                    .unwrap_or("");
                let sink_id = format!("sink::k8s::{rel}::{kind}::{name}::{doc_idx}");
                state.add_sink(ExtractedSinkDetail {
                    sink: SbmSink {
                        id: sink_id,
                        tier: SinkTier::Tier0Iam,
                        resource: format!("k8s:{kind}:{role_name}"),
                        iac_arn: format!("k8s://{ns}/{kind}/{name}"),
                    },
                    category: SinkCategory::IamPolicy,
                    sensitivity: SinkSensitivityTier::Tier0,
                    file: rel.to_string(),
                    line: 1,
                    snippet: format!("{kind} `{name}` -> roleRef `{role_name}`"),
                });
            }
            "ClusterRole" | "Role" => {
                if k8s_role_grants_wildcard_or_secrets(&val) {
                    let sink_id = format!("sink::k8s::{rel}::{kind}::{name}::{doc_idx}");
                    state.add_sink(ExtractedSinkDetail {
                        sink: SbmSink {
                            id: sink_id,
                            tier: SinkTier::Tier0Iam,
                            resource: format!("k8s:{kind}:{name}"),
                            iac_arn: format!("k8s://{ns}/{kind}/{name}"),
                        },
                        category: SinkCategory::IamPolicy,
                        sensitivity: SinkSensitivityTier::Tier0,
                        file: rel.to_string(),
                        line: 1,
                        snippet: format!("{kind} `{name}` grants wildcard or secrets access"),
                    });
                }
            }
            "Deployment" | "Pod" | "DaemonSet" | "StatefulSet" | "Job" | "CronJob" => {
                if json_has_true_bool_key(
                    &val,
                    &["privileged", "hostPID", "allowPrivilegeEscalation"],
                ) {
                    let sink_id =
                        format!("sink::k8s::{rel}::{kind}::{name}::{doc_idx}::privileged");
                    state.add_sink(ExtractedSinkDetail {
                        sink: SbmSink {
                            id: sink_id,
                            tier: SinkTier::Tier0Exec,
                            resource: format!("k8s:{kind}:privileged"),
                            iac_arn: format!("k8s://{ns}/{kind}/{name}"),
                        },
                        category: SinkCategory::ShellExec,
                        sensitivity: SinkSensitivityTier::Tier0,
                        file: rel.to_string(),
                        line: 1,
                        snippet: format!("{kind} `{name}` enables privileged/hostPID execution"),
                    });
                }
            }
            "Ingress" => {
                if let Some(rules) = val
                    .get("spec")
                    .and_then(|s| s.get("rules"))
                    .and_then(|r| r.as_array())
                {
                    for rule in rules {
                        let host = rule.get("host").and_then(|h| h.as_str()).unwrap_or("*");
                        if let Some(paths) = rule
                            .get("http")
                            .and_then(|h| h.get("paths"))
                            .and_then(|p| p.as_array())
                        {
                            for p in paths {
                                let path = p.get("path").and_then(|v| v.as_str()).unwrap_or("/");
                                let route = format!("INGRESS {host}{path}");
                                let entry_id = make_entry_id(rel, &route);
                                state.pending_routes.push(PendingRoute {
                                    entry: SbmEntry {
                                        id: entry_id,
                                        trust_zone: TRUST_ZONE_EXTERNAL_OR_MCP.to_string(),
                                        route,
                                        file: rel.to_string(),
                                    },
                                    handler_name: None,
                                    handler_node_id: None,
                                    barrier_names: Vec::new(),
                                    file: rel.to_string(),
                                });
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

fn k8s_role_grants_wildcard_or_secrets(val: &serde_json::Value) -> bool {
    let Some(rules) = val.get("rules").and_then(|r| r.as_array()) else {
        return false;
    };
    for rule in rules {
        for field in ["verbs", "resources", "apiGroups"] {
            if let Some(arr) = rule.get(field).and_then(|v| v.as_array()) {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        if s == "*" || s.eq_ignore_ascii_case("secrets") {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

fn json_has_true_bool_key(val: &serde_json::Value, keys: &[&str]) -> bool {
    match val {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                if keys.contains(&k.as_str()) && v.as_bool() == Some(true) {
                    return true;
                }
                if json_has_true_bool_key(v, keys) {
                    return true;
                }
            }
            false
        }
        serde_json::Value::Array(arr) => arr.iter().any(|v| json_has_true_bool_key(v, keys)),
        _ => false,
    }
}

pub(crate) fn looks_like_openapi(rel: &str, content: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    lower.contains("openapi")
        || lower.contains("swagger")
        || ((content.contains("openapi:") || content.contains("\"openapi\""))
            && (content.contains("paths:") || content.contains("\"paths\"")))
}

pub(crate) fn looks_like_k8s(content: &str) -> bool {
    content.contains("apiVersion:") && content.contains("kind:")
}
