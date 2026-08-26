use guest::prelude::*;
use k8s_openapi::api::core::v1::Namespace;
use k8s_openapi::List;
use kubewarden_policy_sdk::host_capabilities::kubernetes::{
    list_all_resources, ListAllResourcesRequest, ListResourcesByNamespaceRequest,
};
use kubewarden_policy_sdk::wapc_guest as guest;
use kubewarden_policy_sdk::{accept_request, logging, reject_request};
use lazy_static::lazy_static;
use regex::Regex;
use serde_json::Value;
use slog::{debug, info, Logger};

extern crate kubewarden_policy_sdk as kubewarden;

lazy_static! {
    static ref LOG_DRAIN: Logger = Logger::root(
        logging::KubewardenDrain::new(),
        slog::o!("policy" => "cerit-cross-traefik")
    );
}

const TRAEFIK_HOST_PATTERN: &str = r"Host\(`([^`]+)`\)";
const TRAEFIK_PATH_PATTERN: &str = r"Path(?:Prefix)?\(`([^`]+)`\)";

fn extract_traefik_hosts(match_expr: &str) -> Vec<String> {
    let re = Regex::new(TRAEFIK_HOST_PATTERN).unwrap();
    re.captures_iter(match_expr)
        .map(|cap| cap[1].to_string())
        .collect()
}

fn extract_traefik_paths(match_expr: &str) -> Vec<String> {
    let re = Regex::new(TRAEFIK_PATH_PATTERN).unwrap();
    re.captures_iter(match_expr)
        .map(|cap| cap[1].to_string())
        .collect()
}

fn traefik_path_from_matches(paths: &[String]) -> String {
    paths.first().cloned().unwrap_or_else(|| "/".to_string())
}

fn host_conflict(host1: &str, host2: &str) -> bool {
    if host1 == host2 {
        return true;
    }
    if host1.starts_with("*.") && !host2.starts_with("*.") {
        let suffix = &host1[2..];
        if host2.ends_with(suffix) && host2.split('.').count() > suffix.split('.').count() {
            return true;
        }
    }
    if host2.starts_with("*.") && !host1.starts_with("*.") {
        let suffix = &host2[2..];
        if host1.ends_with(suffix) && host1.split('.').count() > suffix.split('.').count() {
            return true;
        }
    }
    false
}

fn path_overlap(p1: &str, p2: &str) -> bool {
    if p1 == p2 || p1 == "/" || p1 == "" || p2 == "/" || p2 == "" {
        return true;
    }
    let (n1, n2) = (p1.trim_end_matches('/'), p2.trim_end_matches('/'));
    if n1 == n2 {
        return true;
    }
    n2.starts_with(&format!("{}/", n1)) || n1.starts_with(&format!("{}/", n2))
}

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

fn ingress_host(obj: &Value) -> Option<String> {
    obj.get("spec")?.get("rules")?.as_array()?.first()?
        .get("host")?.as_str().map(String::from)
}

fn ingress_path(obj: &Value) -> Option<String> {
    obj.get("spec")?.get("rules")?.as_array()?.first()?
        .get("http")?.get("paths")?.as_array()?.first()?
        .get("path")?.as_str().map(String::from)
}

fn gateway_hostname(obj: &Value) -> Option<String> {
    obj.get("spec")?.get("listeners")?.as_array()?.first()?
        .get("hostname")?.as_str().map(String::from)
}

fn httproute_hostname(obj: &Value) -> Option<String> {
    obj.get("spec")?.get("hostnames")?.as_array()?.first()?
        .as_str().map(String::from)
}

fn httproute_path(obj: &Value) -> Option<String> {
    obj.get("spec")?.get("rules")?.as_array()?.first()?
        .get("matches")?.as_array()?.first()?
        .get("path")?.get("value")?.as_str().map(String::from)
}

fn ingressroute_host_path(obj: &Value) -> Option<(String, String)> {
    for route in obj.get("spec")?.get("routes")?.as_array()? {
        let m = route.get("match")?.as_str()?;
        let hosts = extract_traefik_hosts(m);
        if !hosts.is_empty() {
            return Some((
                hosts[0].clone(),
                traefik_path_from_matches(&extract_traefik_paths(m)),
            ));
        }
    }
    None
}

fn list_resources_raw(
    api_version: &str,
    kind: &str,
    namespace: &str,
) -> Result<Vec<Value>, String> {
    let req = ListResourcesByNamespaceRequest {
        api_version: api_version.to_string(),
        kind: kind.to_string(),
        namespace: namespace.to_string(),
        label_selector: None,
        field_selector: None,
    };
    let resp = guest::host_call(
        "kubewarden",
        "kubernetes",
        "list_resources_by_namespace",
        &serde_json::to_vec(&req).map_err(|e| e.to_string())?,
    )
    .map_err(|e| format!("waPC call failed: {}", e))?;
    let v: Value = serde_json::from_slice(&resp).map_err(|e| e.to_string())?;
    Ok(v.get("items")
        .and_then(|i| i.as_array())
        .map(|a| a.to_vec())
        .unwrap_or_default())
}

/// Check conflicts against resources in other namespaces
/// Returns Some(error_message) if conflict found, None otherwise
fn check_against_resources<F, G>(
    namespaces: &[String],
    inp_ns: &str,
    inp_host: &str,
    inp_path: &str,
    api_version: &str,
    kind: &str,
    inv_host_fn: F,
    inv_path_fn: G,
    has_path: bool,
) -> Option<String>
where
    F: Fn(&Value) -> Option<String>,
    G: Fn(&Value) -> Option<String>,
{
    for ns in namespaces {
        if ns == inp_ns {
            continue;
        }
        let items = list_resources_raw(api_version, kind, ns).ok()?;
        for item in items {
            let inv_host = inv_host_fn(&item)?;
            if !host_conflict(inp_host, &inv_host) {
                continue;
            }
            if has_path {
                let inv_path = inv_path_fn(&item)?;
                if path_overlap(inp_path, &inv_path) {
                    return Some(format!(
                        "conflicts with {} {}{} in namespace {}",
                        kind.to_lowercase(),
                        inv_host,
                        inv_path,
                        ns
                    ));
                }
            } else if path_overlap(inp_path, "/") {
                return Some(format!(
                    "conflicts with {} {} in namespace {}",
                    kind.to_lowercase(),
                    inv_host,
                    ns
                ));
            }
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

fn get_namespaces_to_check(current_namespace: &str) -> Result<Vec<String>, String> {
    debug!(LOG_DRAIN, "Listing all namespaces"; "excluding" => current_namespace);
    let namespaces: List<Namespace> = list_all_resources(&ListAllResourcesRequest {
        api_version: "v1".to_string(),
        kind: "Namespace".to_string(),
        label_selector: None,
        field_selector: None,
    })
    .map_err(|e| format!("failed to list namespaces: {}", e))?;

    let ns_list: Vec<String> = namespaces
        .items
        .iter()
        .filter(|ns| {
            ns.metadata
                .name
                .as_ref()
                .map_or(false, |n| n != current_namespace)
        })
        .filter_map(|ns| ns.metadata.name.clone())
        .collect();
    debug!(LOG_DRAIN, "Found namespaces to check"; "count" => ns_list.len());
    Ok(ns_list)
}

fn validate(payload: &[u8]) -> CallResult {
    debug!(LOG_DRAIN, "Validate called");
    let request: Value = serde_json::from_slice(payload)?;
    let req = request.get("request").ok_or("no request field")?;
    let kind = req.get("kind").ok_or("no kind field")?;
    let kind_name = kind.get("kind").and_then(|k| k.as_str()).unwrap_or("");
    let kind_group = kind.get("group").and_then(|g| g.as_str()).unwrap_or("");
    let kind_version = kind.get("version").and_then(|v| v.as_str()).unwrap_or("");

    let obj = req.get("object").ok_or("no object field")?.clone();
    let inp_ns = req.get("namespace").and_then(|n| n.as_str()).unwrap_or("");

    debug!(LOG_DRAIN, "Processing resource"; "kind" => kind_name, "namespace" => inp_ns);

    let (inp_host, inp_path) = if is_ingress(kind_name, kind_group) {
        let host = ingress_host(&obj).ok_or("no host in ingress")?;
        let path = ingress_path(&obj).ok_or("no path in ingress")?;
        (host, path)
    } else if is_gateway(kind_name, kind_group, kind_version) {
        let host = gateway_hostname(&obj).ok_or("no hostname in gateway")?;
        (host, "/".to_string())
    } else if is_httproute(kind_name, kind_group, kind_version) {
        let host = httproute_hostname(&obj).ok_or("no hostname in httproute")?;
        let path = httproute_path(&obj).ok_or("no path in httproute")?;
        (host, path)
    } else if is_traefik_ingressroute(kind_name, kind_group, kind_version) {
        ingressroute_host_path(&obj).ok_or("no host/path in ingressroute")?
    } else {
        return accept_request();
    };

    let namespaces = get_namespaces_to_check(inp_ns)?;

    // Check against all resource types
    debug!(LOG_DRAIN, "Checking against Ingress resources");
    if let Some(msg) = check_against_resources(
        &namespaces,
        &inp_ns,
        &inp_host,
        &inp_path,
        "networking.k8s.io/v1",
        "Ingress",
        ingress_host,
        ingress_path,
        true,
    ) {
        info!(LOG_DRAIN, "Conflict detected"; "kind" => kind_name, "host" => format!("{}{}", inp_host, inp_path), "message" => &msg);
        return reject_request(
            Some(format!(
                "{} host <{}{}> {}",
                kind_name, inp_host, inp_path, msg
            )),
            None,
            None,
            None,
        );
    }
    debug!(LOG_DRAIN, "Checking against Gateway resources");
    if let Some(msg) = check_against_resources(
        &namespaces,
        &inp_ns,
        &inp_host,
        &inp_path,
        "gateway.networking.k8s.io/v1",
        "Gateway",
        gateway_hostname,
        |_| None,
        false,
    ) {
        info!(LOG_DRAIN, "Conflict detected"; "kind" => kind_name, "host" => inp_host.clone(), "message" => &msg);
        return reject_request(
            Some(format!(
                "{} host <{}{}> {}",
                kind_name, inp_host, inp_path, msg
            )),
            None,
            None,
            None,
        );
    }
    debug!(LOG_DRAIN, "Checking against HTTPRoute resources");
    if let Some(msg) = check_against_resources(
        &namespaces,
        &inp_ns,
        &inp_host,
        &inp_path,
        "gateway.networking.k8s.io/v1",
        "HTTPRoute",
        httproute_hostname,
        httproute_path,
        true,
    ) {
        info!(LOG_DRAIN, "Conflict detected"; "kind" => kind_name, "host" => inp_host.clone(), "message" => &msg);
        return reject_request(
            Some(format!(
                "{} host <{}{}> {}",
                kind_name, inp_host, inp_path, msg
            )),
            None,
            None,
            None,
        );
    }
    debug!(LOG_DRAIN, "Checking against IngressRoute resources");
    if let Some(msg) = check_against_resources(
        &namespaces,
        &inp_ns,
        &inp_host,
        &inp_path,
        "traefik.io/v1alpha1",
        "IngressRoute",
        |o| ingressroute_host_path(o).map(|(h, _)| h),
        |o| ingressroute_host_path(o).map(|(_, p)| p),
        true,
    ) {
        info!(LOG_DRAIN, "Conflict detected"; "kind" => kind_name, "host" => format!("{}{}", inp_host, inp_path), "message" => &msg);
        return reject_request(
            Some(format!(
                "{} host <{}{}> {}",
                kind_name, inp_host, inp_path, msg
            )),
            None,
            None,
            None,
        );
    }

    info!(LOG_DRAIN, "No conflicts found, accepting"; "kind" => kind_name, "host" => inp_host, "namespace" => inp_ns);
    accept_request()
}

fn validate_settings(_payload: &[u8]) -> CallResult {
    Ok(serde_json::to_vec(&serde_json::json!({"valid": true}))?)
}

fn protocol_version(_payload: &[u8]) -> CallResult {
    Ok(serde_json::to_vec(
        &kubewarden::metadata::ProtocolVersion::default(),
    )?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_host_conflict_exact_match() {
        assert!(host_conflict("app.example.com", "app.example.com"));
    }

    #[test]
    fn test_host_conflict_wildcard_vs_specific() {
        assert!(host_conflict("*.example.com", "app.example.com"));
        assert!(host_conflict("app.example.com", "*.example.com"));
    }

    #[test]
    fn test_host_conflict_wildcard_vs_base() {
        assert!(!host_conflict("*.example.com", "example.com"));
        assert!(!host_conflict("example.com", "*.example.com"));
    }

    #[test]
    fn test_host_conflict_different_subdomains() {
        assert!(!host_conflict("app.example.com", "other.example.com"));
        assert!(!host_conflict("sub.app.example.com", "app.example.com"));
    }

    #[test]
    fn test_path_overlap_exact_match() {
        assert!(path_overlap("/api", "/api"));
        assert!(path_overlap("/", "/"));
    }

    #[test]
    fn test_path_overlap_root() {
        assert!(path_overlap("/", "/api"));
        assert!(path_overlap("/api", "/"));
    }

    #[test]
    fn test_path_overlap_prefix() {
        assert!(path_overlap("/a", "/a/b"));
        assert!(path_overlap("/a/b", "/a"));
    }

    #[test]
    fn test_path_overlap_no_overlap() {
        assert!(!path_overlap("/a", "/b"));
        assert!(!path_overlap("/api", "/web"));
    }

    #[test]
    fn test_extract_traefik_hosts() {
        assert_eq!(
            extract_traefik_hosts(r"Host(`app.example.com`) && PathPrefix(`/api`)"),
            vec!["app.example.com"]
        );
    }

    #[test]
    fn test_extract_traefik_paths() {
        assert_eq!(
            extract_traefik_paths(r"Host(`app.example.com`) && PathPrefix(`/api`)"),
            vec!["/api"]
        );
    }
}
