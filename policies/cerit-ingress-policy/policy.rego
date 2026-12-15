package policy

import rego.v1

# =============================================================================
# KIND DETECTION
# =============================================================================

input_is_ingress := true if {
	input.review.kind.kind == "Ingress"
	regex.match("^(extensions|networking.k8s.io)$", input.review.kind.group)
}

input_is_gateway := true if {
	input.review.kind.group == "gateway.networking.k8s.io"
	input.review.kind.version == "v1"
	input.review.kind.kind == "Gateway"
}

input_is_httproute := true if {
	input.review.kind.group == "gateway.networking.k8s.io"
	input.review.kind.version == "v1"
	input.review.kind.kind == "HTTPRoute"
}

input_is_traefik_ingressroute := true if {
	input.review.kind.group == "traefik.io"
	input.review.kind.version == "v1alpha1"
	input.review.kind.kind == "IngressRoute"
}

# =============================================================================
# TRAEFIK MATCH EXPRESSION PARSING
# =============================================================================

# Extract all hosts from Traefik match expressions
# Pattern: Host(`value`)
traefik_host_pattern := "Host\\(`([^`]+)`\\)"

input_traefik_hosts[host] if {
	input_is_traefik_ingressroute
	route := input.review.object.spec.routes[_]
	matches := regex.find_all_string_submatch_n(traefik_host_pattern, route.match, -1)
	host := matches[_][1]
}

# =============================================================================
# HELPER FUNCTIONS
# =============================================================================

# Host conflict detection with wildcard and multi-level subdomain support
host_conflict(host1, host2) := true if {
	host1 == host2
} else := true if {
	startswith(host1, "*.")
	not startswith(host2, "*.")
	endswith(host2, trim_prefix(host1, "*."))
	count(split(host2, ".")) > count(split(trim_prefix(host1, "*."), "."))
} else := true if {
	startswith(host2, "*.")
	not startswith(host1, "*.")
	endswith(host1, trim_prefix(host2, "*."))
	count(split(host1, ".")) > count(split(trim_prefix(host2, "*."), "."))
} else := false

# Skip same namespace (allow conflicts within namespace)
skip_same_namespace(ns1, review) if {
	review.object.metadata.namespace == ns1
}

# Rancher groups namespaces into projects; it maintains this label on every
# namespace object (value: "<cluster-id>:<project-id>")
rancher_project_label := "field.cattle.io/projectId"

# Skip also namespaces belonging to the same Rancher project (review.namespace
# is compared, the namespace in the object metadata can be empty on "kubectl -n")
skip_same_namespace(ns1, review) if {
	proj := data.inventory.cluster["v1"].Namespace[ns1].metadata.labels[rancher_project_label]
	proj == data.inventory.cluster["v1"].Namespace[review.namespace].metadata.labels[rancher_project_label]
}

# =============================================================================
# VIOLATION RULES - Matcher whitelist (regex matchers are not allowed)
# Conflict detection can only reason about literal hosts, so IngressRoute match
# expressions may use a fixed whitelist of functions only and HTTPRoute must not
# use a RegularExpression path match.
# =============================================================================

allowed_traefik_functions := {"Host", "Path", "PathPrefix"}

# Match all rule function names, e.g. Host, PathPrefix, HostRegexp, ...
traefik_func_pattern := "([A-Za-z][A-Za-z0-9]*)\\("

violation contains {"msg": msg} if {
	input_is_traefik_ingressroute
	route := input.review.object.spec.routes[_]
	matches := regex.find_all_string_submatch_n(traefik_func_pattern, route.match, -1)
	fname := matches[_][1]
	not allowed_traefik_functions[fname]
	msg := sprintf("ingressroute match function <%v> is not allowed, only Host, Path and PathPrefix may be used", [fname])
}

violation contains {"msg": msg} if {
	input_is_httproute
	input.review.object.spec.rules[_].matches[_].path.type == "RegularExpression"
	msg := "httproute path match type <RegularExpression> is not allowed, only Exact and PathPrefix may be used"
}

# =============================================================================
# VIOLATION RULES - Standard kinds (Ingress, Gateway, HTTPRoute)
# =============================================================================

# Ingress vs Ingress
violation contains {"msg": msg} if {
	input_is_ingress
	inp_host := input.review.object.spec.rules[_].host
	other := data.inventory.namespace[ns][api_version].Ingress[name]
	regex.match("^(extensions|networking.k8s.io)/.+$", api_version)
	inv_host := other.spec.rules[_].host
	host_conflict(inp_host, inv_host)
	not skip_same_namespace(ns, input.review)
	msg := sprintf("ingress host <%v> conflicts with an existing ingress", [inp_host])
}

# Ingress vs Gateway
violation contains {"msg": msg} if {
	input_is_ingress
	inp_host := input.review.object.spec.rules[_].host
	gw := data.inventory.namespace[ns]["gateway.networking.k8s.io/v1"].Gateway[name]
	inv_host := gw.spec.listeners[_].hostname
	host_conflict(inp_host, inv_host)
	not skip_same_namespace(ns, input.review)
	msg := sprintf("ingress host <%v> conflicts with a gateway listener hostname <%v>", [inp_host, inv_host])
}

# Ingress vs HTTPRoute
violation contains {"msg": msg} if {
	input_is_ingress
	inp_host := input.review.object.spec.rules[_].host
	hr := data.inventory.namespace[ns]["gateway.networking.k8s.io/v1"].HTTPRoute[name]
	inv_host := hr.spec.hostnames[_]
	host_conflict(inp_host, inv_host)
	not skip_same_namespace(ns, input.review)
	msg := sprintf("ingress host <%v> conflicts with an httproute host <%v>", [inp_host, inv_host])
}

# Gateway vs Ingress
violation contains {"msg": msg} if {
	input_is_gateway
	inp_host := input.review.object.spec.listeners[_].hostname
	other := data.inventory.namespace[ns][api_version].Ingress[name]
	regex.match("^(extensions|networking.k8s.io)/.+$", api_version)
	inv_host := other.spec.rules[_].host
	host_conflict(inp_host, inv_host)
	not skip_same_namespace(ns, input.review)
	msg := sprintf("gateway listener hostname <%v> conflicts with an existing ingress host <%v>", [inp_host, inv_host])
}

# Gateway vs Gateway
violation contains {"msg": msg} if {
	input_is_gateway
	inp_host := input.review.object.spec.listeners[_].hostname
	gw := data.inventory.namespace[ns]["gateway.networking.k8s.io/v1"].Gateway[name]
	inv_host := gw.spec.listeners[_].hostname
	host_conflict(inp_host, inv_host)
	not skip_same_namespace(ns, input.review)
	msg := sprintf("gateway listener hostname <%v> conflicts with an existing gateway listener hostname <%v>", [inp_host, inv_host])
}

# Gateway vs HTTPRoute
violation contains {"msg": msg} if {
	input_is_gateway
	inp_host := input.review.object.spec.listeners[_].hostname
	hr := data.inventory.namespace[ns]["gateway.networking.k8s.io/v1"].HTTPRoute[name]
	inv_host := hr.spec.hostnames[_]
	host_conflict(inp_host, inv_host)
	not skip_same_namespace(ns, input.review)
	msg := sprintf("gateway listener hostname <%v> conflicts with an existing httproute host <%v>", [inp_host, inv_host])
}

# HTTPRoute vs Ingress
violation contains {"msg": msg} if {
	input_is_httproute
	inp_host := input.review.object.spec.hostnames[_]
	other := data.inventory.namespace[ns][api_version].Ingress[name]
	regex.match("^(extensions|networking.k8s.io)/.+$", api_version)
	inv_host := other.spec.rules[_].host
	host_conflict(inp_host, inv_host)
	not skip_same_namespace(ns, input.review)
	msg := sprintf("httproute host <%v> conflicts with an existing ingress host <%v>", [inp_host, inv_host])
}

# HTTPRoute vs Gateway
violation contains {"msg": msg} if {
	input_is_httproute
	inp_host := input.review.object.spec.hostnames[_]
	gw := data.inventory.namespace[ns]["gateway.networking.k8s.io/v1"].Gateway[name]
	inv_host := gw.spec.listeners[_].hostname
	host_conflict(inp_host, inv_host)
	not skip_same_namespace(ns, input.review)
	msg := sprintf("httproute host <%v> conflicts with an existing gateway listener hostname <%v>", [inp_host, inv_host])
}

# HTTPRoute vs HTTPRoute
violation contains {"msg": msg} if {
	input_is_httproute
	inp_host := input.review.object.spec.hostnames[_]
	hr := data.inventory.namespace[ns]["gateway.networking.k8s.io/v1"].HTTPRoute[name]
	inv_host := hr.spec.hostnames[_]
	host_conflict(inp_host, inv_host)
	not skip_same_namespace(ns, input.review)
	msg := sprintf("httproute host <%v> conflicts with an existing httproute host <%v>", [inp_host, inv_host])
}

# =============================================================================
# VIOLATION RULES - IngressRoute as input
# =============================================================================

# IngressRoute vs Ingress
violation contains {"msg": msg} if {
	input_is_traefik_ingressroute
	route := input.review.object.spec.routes[_]
	matches := regex.find_all_string_submatch_n(traefik_host_pattern, route.match, -1)
	inp_host := matches[_][1]
	other := data.inventory.namespace[ns]["networking.k8s.io/v1"].Ingress[name]
	inv_host := other.spec.rules[_].host
	host_conflict(inp_host, inv_host)
	not skip_same_namespace(ns, input.review)
	msg := sprintf("ingressroute host <%v> conflicts with an existing ingress", [inp_host])
}

# IngressRoute vs Gateway
violation contains {"msg": msg} if {
	input_is_traefik_ingressroute
	route := input.review.object.spec.routes[_]
	matches := regex.find_all_string_submatch_n(traefik_host_pattern, route.match, -1)
	inp_host := matches[_][1]
	gw := data.inventory.namespace[ns]["gateway.networking.k8s.io/v1"].Gateway[name]
	inv_host := gw.spec.listeners[_].hostname
	host_conflict(inp_host, inv_host)
	not skip_same_namespace(ns, input.review)
	msg := sprintf("ingressroute host <%v> conflicts with a gateway", [inp_host])
}

# IngressRoute vs HTTPRoute
violation contains {"msg": msg} if {
	input_is_traefik_ingressroute
	route := input.review.object.spec.routes[_]
	matches := regex.find_all_string_submatch_n(traefik_host_pattern, route.match, -1)
	inp_host := matches[_][1]
	other := data.inventory.namespace[ns]["gateway.networking.k8s.io/v1"].HTTPRoute[name]
	inv_host := other.spec.hostnames[_]
	host_conflict(inp_host, inv_host)
	not skip_same_namespace(ns, input.review)
	msg := sprintf("ingressroute host <%v> conflicts with an existing httproute", [inp_host])
}

# IngressRoute vs IngressRoute
violation contains {"msg": msg} if {
	input_is_traefik_ingressroute
	route := input.review.object.spec.routes[_]
	matches := regex.find_all_string_submatch_n(traefik_host_pattern, route.match, -1)
	inp_host := matches[_][1]
	other := data.inventory.namespace[ns]["traefik.io/v1alpha1"].IngressRoute[name]
	inv_match := other.spec.routes[_].match
	inv_matches := regex.find_all_string_submatch_n(traefik_host_pattern, inv_match, -1)
	inv_host := inv_matches[_][1]
	host_conflict(inp_host, inv_host)
	not skip_same_namespace(ns, input.review)
	msg := sprintf("ingressroute host <%v> conflicts with an existing ingressroute", [inp_host])
}

# =============================================================================
# VIOLATION RULES - Other kinds vs IngressRoute (reverse direction)
# =============================================================================

# Ingress vs IngressRoute
violation contains {"msg": msg} if {
	input_is_ingress
	inp_host := input.review.object.spec.rules[_].host
	other := data.inventory.namespace[ns]["traefik.io/v1alpha1"].IngressRoute[name]
	inv_match := other.spec.routes[_].match
	inv_matches := regex.find_all_string_submatch_n(traefik_host_pattern, inv_match, -1)
	inv_host := inv_matches[_][1]
	host_conflict(inp_host, inv_host)
	not skip_same_namespace(ns, input.review)
	msg := sprintf("ingress host <%v> conflicts with an existing ingressroute", [inp_host])
}

# Gateway vs IngressRoute
violation contains {"msg": msg} if {
	input_is_gateway
	inp_host := input.review.object.spec.listeners[_].hostname
	other := data.inventory.namespace[ns]["traefik.io/v1alpha1"].IngressRoute[name]
	inv_match := other.spec.routes[_].match
	inv_matches := regex.find_all_string_submatch_n(traefik_host_pattern, inv_match, -1)
	inv_host := inv_matches[_][1]
	host_conflict(inp_host, inv_host)
	not skip_same_namespace(ns, input.review)
	msg := sprintf("gateway host <%v> conflicts with an existing ingressroute", [inp_host])
}

# HTTPRoute vs IngressRoute
violation contains {"msg": msg} if {
	input_is_httproute
	inp_host := input.review.object.spec.hostnames[_]
	other := data.inventory.namespace[ns]["traefik.io/v1alpha1"].IngressRoute[name]
	inv_match := other.spec.routes[_].match
	inv_matches := regex.find_all_string_submatch_n(traefik_host_pattern, inv_match, -1)
	inv_host := inv_matches[_][1]
	host_conflict(inp_host, inv_host)
	not skip_same_namespace(ns, input.review)
	msg := sprintf("httproute host <%v> conflicts with an existing ingressroute", [inp_host])
}
