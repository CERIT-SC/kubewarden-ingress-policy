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

fn is_gateway(kind: &str, group: &str, version: &str) -> bool {
    kind == "Gateway" && group == "gateway.networking.k8s.io" && version == "v1"
}

fn is_httproute(kind: &str, group: &str, version: &str) -> bool {
    kind == "HTTPRoute" && group == "gateway.networking.k8s.io" && version == "v1"
}

fn is_traefik_ingressroute(kind: &str, group: &str, version: &str) -> bool {
    kind == "IngressRoute" && group == "traefik.io" && version == "v1alpha1"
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

fn gateway_hostname(obj: &Value) -> Option<String> {
    obj.get("spec")
        .and_then(|s| s.get("listeners"))
        .and_then(|l| l.as_array())
        .and_then(|listeners| listeners.first())
        .and_then(|listener| listener.get("hostname"))
        .and_then(|h| h.as_str())
        .map(String::from)
}

fn httproute_hostname(obj: &Value) -> Option<String> {
    obj.get("spec")
        .and_then(|s| s.get("hostnames"))
        .and_then(|h| h.as_array())
        .and_then(|hosts| hosts.first())
        .and_then(|h| h.as_str())
        .map(String::from)
}

fn httproute_path(obj: &Value) -> Option<String> {
    obj.get("spec")
        .and_then(|s| s.get("rules"))
        .and_then(|r| r.as_array())
        .and_then(|rules| rules.first())
        .and_then(|rule| rule.get("matches"))
        .and_then(|m| m.as_array())
        .and_then(|matches| matches.first())
        .and_then(|m| m.get("path"))
        .and_then(|p| p.get("value"))
        .and_then(|v| v.as_str())
        .map(String::from)
}

fn ingressroute_host_path(obj: &Value) -> Option<(String, String)> {
    let spec = obj.get("spec")?.get("routes")?.as_array()?;
    for route in spec {
        let match_expr = route.get("match")?.as_str()?;
        let hosts = extract_traefik_hosts(match_expr);
        let paths = extract_traefik_paths(match_expr);
        if !hosts.is_empty() {
            let host = hosts[0].clone();
            let path = traefik_path_from_matches(&paths);
            return Some((host, path));
        }
    }
    None
}

#[no_mangle]
pub extern "C" fn wapc_init() {
    register_function("validate", validate);
    register_function("validate_settings", validate_settings);
    register_function("protocol_version", protocol_version);
}

fn validate(payload: &[u8]) -> CallResult {
    let request: Value = serde_json::from_slice(payload)?;
    let request_obj = request.get("request").ok_or("no request field")?;
    let kind = request_obj.get("kind").ok_or("no kind field")?;
    let kind_name = kind.get("kind").and_then(|k| k.as_str()).unwrap_or("");
    let kind_group = kind.get("group").and_then(|g| g.as_str()).unwrap_or("");
    let kind_version = kind.get("version").and_then(|v| v.as_str()).unwrap_or("");

    let obj = request_obj.get("object").ok_or("no object field")?.clone();
    let inp_ns = request_obj.get("namespace").and_then(|n| n.as_str()).unwrap_or("");

    // Get input host and path based on resource type
    let (inp_host, inp_path) = if is_ingress(kind_name, kind_group) {
        let host = match ingress_host(&obj) {
            Some(h) => h,
            None => return accept_request(),
        };
        let path = match ingress_path(&obj) {
            Some(p) => p,
            None => return accept_request(),
        };
        (host, path)
    } else if is_gateway(kind_name, kind_group, kind_version) {
        let host = match gateway_hostname(&obj) {
            Some(h) => h,
            None => return accept_request(),
        };
        (host, "/".to_string())
    } else if is_httproute(kind_name, kind_group, kind_version) {
        let host = match httproute_hostname(&obj) {
            Some(h) => h,
            None => return accept_request(),
        };
        let path = match httproute_path(&obj) {
            Some(p) => p,
            None => return accept_request(),
        };
        (host, path)
    } else if is_traefik_ingressroute(kind_name, kind_group, kind_version) {
        let (host, path) = match ingressroute_host_path(&obj) {
            Some(t) => t,
            None => return accept_request(),
        };
        (host, path)
    } else {
        return accept_request();
    };

    // List of namespaces to check (excluding input namespace)
    let namespaces = vec!["ns-a".to_string(), "ns-b".to_string()];

    // Check against Ingresses
    for namespace in &namespaces {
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
                                    "{} host <{}{}> conflicts with an existing ingress in namespace {}",
                                    kind_name, inp_host, inp_path, namespace
                                );
                                return reject_request(Some(msg), None, None, None);
                            }
                        }
                    }
                }
            }
            Err(e) => {
                return reject_request(Some(format!("error listing ingresses in {}: {}", namespace, e)), None, None, None);
            }
        }
    }

    // For Gateway, HTTPRoute, and IngressRoute, we need to use raw JSON deserialization
    // since k8s-openapi doesn't have types for these without additional features

    // Check against Gateways
    for namespace in &namespaces {
        if namespace == inp_ns {
            continue;
        }
        let req = ListResourcesByNamespaceRequest {
            api_version: "gateway.networking.k8s.io/v1".to_string(),
            kind: "Gateway".to_string(),
            namespace: namespace.clone(),
            label_selector: None,
            field_selector: None,
        };
        // Use raw JSON - the API returns a List structure with items array
        let result = serde_json::to_vec(&req).map_err(|e| e.to_string())?;
        let response_raw = guest::host_call("kubewarden", "kubernetes", "list_resources_by_namespace", &result)
            .map_err(|e| format!("waPC call failed: {}", e))?;

        if let Ok(list_value) = serde_json::from_slice::<Value>(&response_raw) {
            if let Some(items) = list_value.get("items").and_then(|i| i.as_array()) {
                for other in items {
                    if let Some(inv_host) = gateway_hostname(other) {
                        if host_conflict(&inp_host, &inv_host) {
                            let msg = format!(
                                "{} host <{}{}> conflicts with a gateway listener hostname <{}> in namespace {}",
                                kind_name, inp_host, inp_path, inv_host, namespace
                            );
                            return reject_request(Some(msg), None, None, None);
                        }
                    }
                }
            }
        }
    }

    // Check against HTTPRoutes
    for namespace in &namespaces {
        if namespace == inp_ns {
            continue;
        }
        let req = ListResourcesByNamespaceRequest {
            api_version: "gateway.networking.k8s.io/v1".to_string(),
            kind: "HTTPRoute".to_string(),
            namespace: namespace.clone(),
            label_selector: None,
            field_selector: None,
        };
        let result = serde_json::to_vec(&req).map_err(|e| e.to_string())?;
        let response_raw = guest::host_call("kubewarden", "kubernetes", "list_resources_by_namespace", &result)
            .map_err(|e| format!("waPC call failed: {}", e))?;

        if let Ok(list_value) = serde_json::from_slice::<Value>(&response_raw) {
            if let Some(items) = list_value.get("items").and_then(|i| i.as_array()) {
                for other in items {
                    if let Some(inv_host) = httproute_hostname(other) {
                        if let Some(inv_path) = httproute_path(other) {
                            if host_conflict(&inp_host, &inv_host) && path_overlap(&inp_path, &inv_path) {
                                let msg = format!(
                                    "{} host <{}{}> conflicts with an httproute host <{}> in namespace {}",
                                    kind_name, inp_host, inp_path, inv_host, namespace
                                );
                                return reject_request(Some(msg), None, None, None);
                            }
                        }
                    }
                }
            }
        }
    }

    // Check against IngressRoutes
    for namespace in &namespaces {
        if namespace == inp_ns {
            continue;
        }
        let req = ListResourcesByNamespaceRequest {
            api_version: "traefik.io/v1alpha1".to_string(),
            kind: "IngressRoute".to_string(),
            namespace: namespace.clone(),
            label_selector: None,
            field_selector: None,
        };
        let result = serde_json::to_vec(&req).map_err(|e| e.to_string())?;
        let response_raw = guest::host_call("kubewarden", "kubernetes", "list_resources_by_namespace", &result)
            .map_err(|e| format!("waPC call failed: {}", e))?;

        if let Ok(list_value) = serde_json::from_slice::<Value>(&response_raw) {
            if let Some(items) = list_value.get("items").and_then(|i| i.as_array()) {
                for other in items {
                    if let Some((inv_host, inv_path)) = ingressroute_host_path(other) {
                        if host_conflict(&inp_host, &inv_host) && path_overlap(&inp_path, &inv_path) {
                            let msg = format!(
                                "{} host <{}{}> conflicts with an ingressroute host <{}> in namespace {}",
                                kind_name, inp_host, inp_path, inv_host, namespace
                            );
                            return reject_request(Some(msg), None, None, None);
                        }
                    }
                }
            }
        }
    }

    accept_request()
}

fn validate_settings(payload: &[u8]) -> CallResult {
    Ok(serde_json::to_vec(&serde_json::json!({"valid": true}))?)
}

fn protocol_version(_payload: &[u8]) -> CallResult {
    Ok(serde_json::to_vec(&kubewarden::metadata::ProtocolVersion::default())?)
}
