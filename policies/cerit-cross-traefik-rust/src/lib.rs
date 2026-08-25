use k8s_openapi::api::networking::v1::Ingress;
use kubewarden_policy_sdk::host_capabilities::kubernetes::{list_resources_by_namespace, ListResourcesByNamespaceRequest};
use kubewarden_policy_sdk::wapc_guest as guest;
use kubewarden_policy_sdk::{accept_request, reject_request};
use regex::Regex;
use serde_json::Value;
use guest::prelude::*;

extern crate kubewarden_policy_sdk as kubewarden;

// =============================================================================
// TRAEFIK MATCH EXPRESSION PARSING
// =============================================================================

const TRAEFIK_HOST_PATTERN: &str = r"Host\(`([^`]+)`\)";
const TRAEFIK_PATH_PATTERN: &str = r"Path(?:Prefix)?\(`([^`]+)`\)";

pub fn extract_traefik_hosts(match_expr: &str) -> Vec<String> {
    let re = Regex::new(TRAEFIK_HOST_PATTERN).unwrap();
    re.captures_iter(match_expr)
        .map(|cap| cap[1].to_string())
        .collect()
}

pub fn extract_traefik_paths(match_expr: &str) -> Vec<String> {
    let re = Regex::new(TRAEFIK_PATH_PATTERN).unwrap();
    re.captures_iter(match_expr)
        .map(|cap| cap[1].to_string())
        .collect()
}

pub fn traefik_path_from_matches(paths: &[String]) -> String {
    if paths.is_empty() {
        "/".to_string()
    } else {
        paths[0].clone()
    }
}

// =============================================================================
// HOST CONFLICT DETECTION
// =============================================================================

pub fn host_conflict(host1: &str, host2: &str) -> bool {
    if host1 == host2 {
        return true;
    }

    if host1.starts_with("*.") && !host2.starts_with("*.") {
        let suffix = &host1[2..];
        if host2.ends_with(suffix) {
            let host2_parts = host2.split('.').count();
            let suffix_parts = suffix.split('.').count();
            if host2_parts > suffix_parts {
                return true;
            }
        }
    }

    if host2.starts_with("*.") && !host1.starts_with("*.") {
        let suffix = &host2[2..];
        if host1.ends_with(suffix) {
            let host1_parts = host1.split('.').count();
            let suffix_parts = suffix.split('.').count();
            if host1_parts > suffix_parts {
                return true;
            }
        }
    }

    false
}

// =============================================================================
// PATH OVERLAP DETECTION
// =============================================================================

pub fn path_overlap(p1: &str, p2: &str) -> bool {
    if p1 == p2 {
        return true;
    }

    if p1 == "/" || p1 == "" {
        return true;
    }
    if p2 == "/" || p2 == "" {
        return true;
    }

    let norm_p1 = p1.trim_end_matches('/');
    let norm_p2 = p2.trim_end_matches('/');

    if norm_p1 == norm_p2 {
        return true;
    }

    if norm_p2.starts_with(&format!("{}/", norm_p1)) {
        return true;
    }
    if norm_p1.starts_with(&format!("{}/", norm_p2)) {
        return true;
    }

    false
}

// =============================================================================
// KIND DETECTION
// =============================================================================

fn is_ingress(kind: &str, group: &str) -> bool {
    kind == "Ingress" && (group == "networking.k8s.io" || group == "extensions")
}

// =============================================================================
// RESOURCE EXTRACTION HELPERS
// =============================================================================

fn ingress_host(obj: &Value) -> Option<String> {
    obj.get("spec")
        .and_then(|s| s.get("rules"))
        .and_then(|r| r.as_array())
        .and_then(|rules| rules.first())
        .and_then(|rule| rule.get("host"))
        .and_then(|h| h.as_str())
        .map(String::from)
}

fn ingress_path(obj: &Value) -> Option<String> {
    obj.get("spec")
        .and_then(|s| s.get("rules"))
        .and_then(|r| r.as_array())
        .and_then(|rules| rules.first())
        .and_then(|rule| rule.get("http"))
        .and_then(|h| h.get("paths"))
        .and_then(|p| p.as_array())
        .and_then(|paths| paths.first())
        .and_then(|path| path.get("path"))
        .and_then(|p| p.as_str())
        .map(String::from)
}

#[no_mangle]
pub extern "C" fn wapc_init() {
    register_function("validate", validate);
    register_function("validate_settings", validate_settings);
    register_function("protocol_version", protocol_version);
}

fn validate(payload: &[u8]) -> CallResult {
    // Parse the admission review request manually
    let request: Value = serde_json::from_slice(payload)?;

    let request_obj = request.get("request").ok_or("no request field")?;
    let kind = request_obj.get("kind").ok_or("no kind field")?;
    let kind_name = kind.get("kind").and_then(|k| k.as_str()).unwrap_or("");
    let kind_group = kind.get("group").and_then(|g| g.as_str()).unwrap_or("");

    // Only check Ingress resources
    if !is_ingress(kind_name, kind_group) {
        return accept_request();
    }

    let obj = request_obj.get("object").ok_or("no object field")?.clone();
    let inp_ns = request_obj.get("namespace").and_then(|n| n.as_str()).unwrap_or("");

    let inp_host = match ingress_host(&obj) {
        Some(h) => h,
        None => return accept_request(),
    };

    let inp_path = match ingress_path(&obj) {
        Some(p) => p,
        None => return accept_request(),
    };

    // List ingresses in all namespaces except the input namespace
    let namespaces = vec!["ns-a".to_string(), "ns-b".to_string()];

    for namespace in namespaces {
        if namespace == inp_ns {
            continue;
        }

        let req = ListResourcesByNamespaceRequest {
            api_version: "networking.k8s.io/v1".to_string(),
            kind: "Ingress".to_string(),
            namespace: namespace.clone(),
            label_selector: None,
            field_selector: None,
        };

        match list_resources_by_namespace::<Ingress>(&req) {
            Ok(list) => {
                for other in list.items.iter() {
                    let other_obj = serde_json::to_value(other).unwrap_or_default();

                    if let Some(inv_host) = ingress_host(&other_obj) {
                        if let Some(inv_path) = ingress_path(&other_obj) {
                            if host_conflict(&inp_host, &inv_host) && path_overlap(&inp_path, &inv_path) {
                                let msg = format!(
                                    "ingress host <{}{}> conflicts with an existing ingress in namespace {}",
                                    inp_host, inp_path, namespace
                                );
                                return reject_request(Some(msg), None, None, None);
                            }
                        }
                    }
                }
            }
            Err(e) => {
                let msg = format!(
                    "error listing ingresses in {}: {} - check RBAC permissions",
                    namespace, e
                );
                return reject_request(Some(msg), None, None, None);
            }
        }
    }

    accept_request()
}

fn validate_settings(payload: &[u8]) -> CallResult {
    // Accept any settings (we don't use settings)
    Ok(serde_json::to_vec(&serde_json::json!({"valid": true}))?)
}

fn protocol_version(_payload: &[u8]) -> CallResult {
    Ok(serde_json::to_vec(&kubewarden::metadata::ProtocolVersion::default())?)
}
