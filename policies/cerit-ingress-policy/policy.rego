package policy

import rego.v1

# =============================================================================
# KIND DETECTION
# Kinds are identified by group + kind only - while a CRD serves several
# versions (upgrade windows, Gateway API v1beta1 next to v1) every one of them
# is a valid way to write the same object, and pinning a version here would
# silently stop reviewing the kind as soon as a new version is served.
# Unserved versions never reach admission, so the API server is the gate for
# which versions this can ever see.
# =============================================================================

input_is_ingress := true if {
	input.review.kind.kind == "Ingress"
	regex.match("^(extensions|networking.k8s.io)$", input.review.kind.group)
}

input_is_gateway := true if {
	input.review.kind.group == "gateway.networking.k8s.io"
	input.review.kind.kind == "Gateway"
}

input_is_httproute := true if {
	input.review.kind.group == "gateway.networking.k8s.io"
	input.review.kind.kind == "HTTPRoute"
}

input_is_traefik_ingressroute := true if {
	input.review.kind.group == "traefik.io"
	input.review.kind.kind == "IngressRoute"
}

# =============================================================================
# TRAEFIK MATCH EXPRESSION PARSING
# =============================================================================

# Extract all hosts from a Traefik match expression
# Pattern: Host(`value`), whitespace around the quoted value is valid Traefik
# tree syntax and must not hide a host claim from the policy
traefik_host_pattern := "Host\\(\\s*`([^`]+)`\\s*\\)"

# Single extraction point for both the reviewed object and the inventory;
# hostnames are case-insensitive and Traefik match strings are not
# API-validated, so every extracted host is normalized to lowercase here
traefik_hosts(match_expr) := [lower(m[1]) |
	m := regex.find_all_string_submatch_n(traefik_host_pattern, match_expr, -1)[_]
]

# =============================================================================
# HELPER FUNCTIONS
# =============================================================================

# Host conflict detection with wildcard and multi-level subdomain support.
# Hostnames are case-insensitive and the FQDN form "app.example.com." names
# the same domain as "app.example.com" - hosts extracted from Traefik match
# strings are already lowercased, the normalization here also covers inventory
# hosts that were stored by older (less strict) API validation. The trailing
# dot can only arrive through a match string, the structured host fields of
# the other kinds are API-validated and reject it.
normalize_host(host) := trim_suffix(lower(host), ".")

host_conflict(host1, host2) := true if {
	hosts_overlap(normalize_host(host1), normalize_host(host2))
	not delegated_conflict(normalize_host(host1), normalize_host(host2))
} else := false

# A platform wildcard such as *.dyn.cloud.example.com is a hand-out entrypoint,
# not an exclusive claim: the settings may delegate such a domain to users
# (delegated_wildcards: ["dyn.cloud.example.com"]). A conflicting pair is then
# skipped when ONE side is exactly "*.<delegated>" and the two hosts differ -
# delegation hands out subdomains, never the wildcard itself, so the identical
# pair (*.<d> vs *.<d>) stays a conflict, and so do user-vs-user claims inside
# the delegated domain (neither side is the delegated wildcard there). Both
# directions matter: users add subdomains under the running wildcard, and the
# platform re-creates its wildcard over the already handed-out subdomains.
# Missing settings leave the set empty - the deny-everything default is intact.
delegated_wildcard_domains := [normalize_host(d) | d := input.parameters.delegated_wildcards[_]]

is_delegated_wildcard(host) if {
	d := delegated_wildcard_domains[_]
	host == concat("", ["*.", d])
}

delegated_conflict(inp, inv) if {
	is_delegated_wildcard(inp)
	inp != inv
	not one_char_subdomain(inv)
}

delegated_conflict(inp, inv) if {
	is_delegated_wildcard(inv)
	inp != inv
	not one_char_subdomain(inp)
}

# Traefik derives a router's default priority from the length of its rule - a
# one-character host (a.dyn.cloud.example.com) is exactly as long as the
# delegated wildcard (*.dyn.cloud.example.com) and would TIE with it. Such a
# host is never handed out: the exemption does not apply to it, so it keeps
# conflicting with the wildcard in both directions (a live one-char subdomain
# blocks the platform from re-creating its entrypoint until it is removed).
# Longer claims (ab.dyn..., a.b.dyn..., *.a.dyn...) out-rank the wildcard and
# stay delegated.
one_char_subdomain(host) if {
	d := delegated_wildcard_domains[_]
	suffix := concat("", [".", d])
	endswith(host, suffix)
	count(trim_suffix(host, suffix)) == 1
}

# The wildcard "*.<suffix>" nests into the wildcard "*.<other>" when its own
# suffix lives inside the other's domain: "*.sub.example.com" nests into
# "*.example.com". The label boundary is inherent - the inner suffix must end
# with "." + outer suffix, so disjoint branches ("*.foo.example.com" vs
# "*.bar.example.com") and lookalikes ("*.example.com" vs "*.notexample.com")
# do not nest, and identical suffixes nest into nothing (equality already
# covers the pair).
wildcard_nests(inner, outer) if {
	endswith(trim_prefix(inner, "*."), concat("", [".", trim_prefix(outer, "*.")]))
}

# Both arguments are normalized: lowercase, no trailing dot (see host_conflict)
hosts_overlap(h1, h2) if {
	h1 == h2
} else if {
	startswith(h1, "*.")
	not startswith(h2, "*.")
	suffix := trim_prefix(h1, "*.")
	# a label boundary is required: "*.example.com" does not cover "xnotexample.com"
	endswith(h2, concat("", [".", suffix]))
	count(split(h2, ".")) > count(split(suffix, "."))
} else if {
	startswith(h2, "*.")
	not startswith(h1, "*.")
	suffix := trim_prefix(h2, "*.")
	endswith(h1, concat("", [".", suffix]))
	count(split(h1, ".")) > count(split(suffix, "."))
} else if {
	# nested wildcards: "*.<inner>" claims a whole branch of the domain
	# "*.<outer>" was given for - the same multi-level overlap the literal
	# case above denies, so it is denied the same way
	startswith(h1, "*.")
	startswith(h2, "*.")
	wildcard_nests(h2, h1)
} else if {
	startswith(h1, "*.")
	startswith(h2, "*.")
	wildcard_nests(h1, h2)
}

# Skip same namespace (allow conflicts within namespace). Either location may
# be the only populated one: review.namespace is authoritative (the metadata
# namespace can be empty on "kubectl -n"), the metadata one covers requests
# without the top-level field.
skip_same_namespace(ns1, review) if {
	review.namespace == ns1
}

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

# The whitelist above leaves only Host, Path and PathPrefix, so a Host( call
# whose argument the extractor cannot read (e.g. Host("x"), Host(``)) would
# silently claim no host - reject it instead (fail closed).
violation contains {"msg": msg} if {
	input_is_traefik_ingressroute
	route := input.review.object.spec.routes[_]
	regex.match("Host\\(", route.match)
	count(traefik_hosts(route.match)) == 0
	msg := sprintf("ingressroute match <%v> uses a Host() matcher whose host cannot be extracted", [route.match])
}

# Traefik v3 syntax added the double wildcard: Host(`**.example.com`) matches ONE
# OR MORE labels below the domain. The policy denies the multi-level overlap
# even for plain hosts (see hosts_overlap) and the other kinds cannot spell
# the form at all (their host fields are API-validated, single-label "*" only)
# - so the capability is denied outright rather than reasoned about. A
# capability violation like the whitelist above: unconditional, the
# namespace and Rancher project skips do not apply.
violation contains {"msg": msg} if {
	input_is_traefik_ingressroute
	route := input.review.object.spec.routes[_]
	dw_host := traefik_hosts(route.match)[_]
	startswith(dw_host, "**")
	msg := sprintf("ingressroute host <%v> uses the double wildcard '**', multi-label wildcard claims are not allowed", [dw_host])
}

# A bare "*" inside Host() is documented as a catch-all matching EVERY
# request, not a subdomain wildcard: it extracts as a host claim (so the
# host-required rule passes) and overlaps with nothing (so the conflict rules
# pass) - it squats every yet-unclaimed domain of the cluster. Denied in the
# same capability family as the double wildcard above: unconditional.
violation contains {"msg": msg} if {
	input_is_traefik_ingressroute
	route := input.review.object.spec.routes[_]
	traefik_hosts(route.match)[_] == "*"
	msg := "ingressroute host <*> is a catch-all serving every domain, a real host claim is required"
}

violation contains {"msg": msg} if {
	input_is_httproute
	input.review.object.spec.rules[_].matches[_].path.type == "RegularExpression"
	msg := "httproute path match type <RegularExpression> is not allowed, only Exact and PathPrefix may be used"
}

# =============================================================================
# VIOLATION RULES - Traefik router rule annotations (Ingress)
# The Traefik Ingress provider replaces the whole host-derived router rule
# with the value of these annotations, so the hosts they name never appear
# in spec.rules[].host and stay invisible to the conflict detection. The
# v2 (traefik.ingress.kubernetes.io) and v3 (traefik.io) prefixes and the
# legacy matchrule spelling are all covered; presence alone is denied, an
# empty rule routes everything too. Custom rules belong into an
# IngressRoute, which the policy reads in full.
# =============================================================================

traefik_router_rule_annotation := "^(traefik\\.ingress\\.kubernetes\\.io|traefik\\.io)/router\\.(rule|matchrule)$"

violation contains {"msg": msg} if {
	input_is_ingress
	some anno_name
	input.review.object.metadata.annotations[anno_name]
	regex.match(traefik_router_rule_annotation, anno_name)
	msg := sprintf("ingress annotation <%v> is not allowed, it replaces the Traefik routing rule with hosts invisible to the policy, use an ingressroute for custom rules", [anno_name])
}

# =============================================================================
# VIOLATION RULES - Host claim required (catch-all protection)
# Every rule/listener/route of a reviewed resource must name a host -
# multiple host claims per resource are fine, an empty one never is. A
# hostless sub-object serves every yet-unclaimed domain while staying
# invisible to the conflict detection below, so this is denied
# unconditionally: namespace and Rancher project skips do not apply. An
# empty or missing list claims nothing either.
# =============================================================================

ingress_claims_hosts if {
	count(input.review.object.spec.rules) > 0
	every rule in input.review.object.spec.rules {
		rule.host
	}
}

gateway_claims_hosts if {
	count(input.review.object.spec.listeners) > 0
	every listener in input.review.object.spec.listeners {
		listener.hostname
	}
}

httproute_claims_hosts if {
	count(input.review.object.spec.hostnames) > 0
	every hostname in input.review.object.spec.hostnames {
		hostname
	}
}

# uses the same Host() extraction as the conflict rules (a match the
# extractor cannot read claims nothing and is rejected here as well)
traefik_claims_hosts if {
	count(input.review.object.spec.routes) > 0
	every route in input.review.object.spec.routes {
		count(traefik_hosts(route.match)) > 0
	}
}

violation contains {"msg": msg} if {
	input_is_ingress
	not ingress_claims_hosts
	msg := "ingress must declare a host in every rule (hostless rules serve every domain)"
}

violation contains {"msg": msg} if {
	input_is_gateway
	not gateway_claims_hosts
	msg := "gateway must declare a hostname on every listener (hostless listeners serve every domain)"
}

violation contains {"msg": msg} if {
	input_is_httproute
	not httproute_claims_hosts
	msg := "httproute must declare spec.hostnames (without them the routes apply to every domain)"
}

violation contains {"msg": msg} if {
	input_is_traefik_ingressroute
	not traefik_claims_hosts
	msg := "ingressroute match expression must contain a Host() matcher in every route (hostless routes serve every domain)"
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
	gw := data.inventory.namespace[ns][api_version].Gateway[name]
	regex.match("^gateway\\.networking\\.k8s\\.io/.+$", api_version)
	inv_host := gw.spec.listeners[_].hostname
	host_conflict(inp_host, inv_host)
	not skip_same_namespace(ns, input.review)
	msg := sprintf("ingress host <%v> conflicts with a gateway listener hostname <%v>", [inp_host, inv_host])
}

# Ingress vs HTTPRoute
violation contains {"msg": msg} if {
	input_is_ingress
	inp_host := input.review.object.spec.rules[_].host
	hr := data.inventory.namespace[ns][api_version].HTTPRoute[name]
	regex.match("^gateway\\.networking\\.k8s\\.io/.+$", api_version)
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
	gw := data.inventory.namespace[ns][api_version].Gateway[name]
	regex.match("^gateway\\.networking\\.k8s\\.io/.+$", api_version)
	inv_host := gw.spec.listeners[_].hostname
	host_conflict(inp_host, inv_host)
	not skip_same_namespace(ns, input.review)
	msg := sprintf("gateway listener hostname <%v> conflicts with an existing gateway listener hostname <%v>", [inp_host, inv_host])
}

# Gateway vs HTTPRoute
violation contains {"msg": msg} if {
	input_is_gateway
	inp_host := input.review.object.spec.listeners[_].hostname
	hr := data.inventory.namespace[ns][api_version].HTTPRoute[name]
	regex.match("^gateway\\.networking\\.k8s\\.io/.+$", api_version)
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
	gw := data.inventory.namespace[ns][api_version].Gateway[name]
	regex.match("^gateway\\.networking\\.k8s\\.io/.+$", api_version)
	inv_host := gw.spec.listeners[_].hostname
	host_conflict(inp_host, inv_host)
	not skip_same_namespace(ns, input.review)
	msg := sprintf("httproute host <%v> conflicts with an existing gateway listener hostname <%v>", [inp_host, inv_host])
}

# HTTPRoute vs HTTPRoute
violation contains {"msg": msg} if {
	input_is_httproute
	inp_host := input.review.object.spec.hostnames[_]
	hr := data.inventory.namespace[ns][api_version].HTTPRoute[name]
	regex.match("^gateway\\.networking\\.k8s\\.io/.+$", api_version)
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
	inp_host := traefik_hosts(route.match)[_]
	other := data.inventory.namespace[ns][api_version].Ingress[name]
	regex.match("^(extensions|networking.k8s.io)/.+$", api_version)
	inv_host := other.spec.rules[_].host
	host_conflict(inp_host, inv_host)
	not skip_same_namespace(ns, input.review)
	msg := sprintf("ingressroute host <%v> conflicts with an existing ingress", [inp_host])
}

# IngressRoute vs Gateway
violation contains {"msg": msg} if {
	input_is_traefik_ingressroute
	route := input.review.object.spec.routes[_]
	inp_host := traefik_hosts(route.match)[_]
	gw := data.inventory.namespace[ns][api_version].Gateway[name]
	regex.match("^gateway\\.networking\\.k8s\\.io/.+$", api_version)
	inv_host := gw.spec.listeners[_].hostname
	host_conflict(inp_host, inv_host)
	not skip_same_namespace(ns, input.review)
	msg := sprintf("ingressroute host <%v> conflicts with a gateway", [inp_host])
}

# IngressRoute vs HTTPRoute
violation contains {"msg": msg} if {
	input_is_traefik_ingressroute
	route := input.review.object.spec.routes[_]
	inp_host := traefik_hosts(route.match)[_]
	other := data.inventory.namespace[ns][api_version].HTTPRoute[name]
	regex.match("^gateway\\.networking\\.k8s\\.io/.+$", api_version)
	inv_host := other.spec.hostnames[_]
	host_conflict(inp_host, inv_host)
	not skip_same_namespace(ns, input.review)
	msg := sprintf("ingressroute host <%v> conflicts with an existing httproute", [inp_host])
}

# IngressRoute vs IngressRoute
violation contains {"msg": msg} if {
	input_is_traefik_ingressroute
	route := input.review.object.spec.routes[_]
	inp_host := traefik_hosts(route.match)[_]
	other := data.inventory.namespace[ns][api_version].IngressRoute[name]
	regex.match("^traefik\\.io/.+$", api_version)
	inv_host := traefik_hosts(other.spec.routes[_].match)[_]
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
	other := data.inventory.namespace[ns][api_version].IngressRoute[name]
	regex.match("^traefik\\.io/.+$", api_version)
	inv_host := traefik_hosts(other.spec.routes[_].match)[_]
	host_conflict(inp_host, inv_host)
	not skip_same_namespace(ns, input.review)
	msg := sprintf("ingress host <%v> conflicts with an existing ingressroute", [inp_host])
}

# Gateway vs IngressRoute
violation contains {"msg": msg} if {
	input_is_gateway
	inp_host := input.review.object.spec.listeners[_].hostname
	other := data.inventory.namespace[ns][api_version].IngressRoute[name]
	regex.match("^traefik\\.io/.+$", api_version)
	inv_host := traefik_hosts(other.spec.routes[_].match)[_]
	host_conflict(inp_host, inv_host)
	not skip_same_namespace(ns, input.review)
	msg := sprintf("gateway host <%v> conflicts with an existing ingressroute", [inp_host])
}

# HTTPRoute vs IngressRoute
violation contains {"msg": msg} if {
	input_is_httproute
	inp_host := input.review.object.spec.hostnames[_]
	other := data.inventory.namespace[ns][api_version].IngressRoute[name]
	regex.match("^traefik\\.io/.+$", api_version)
	inv_host := traefik_hosts(other.spec.routes[_].match)[_]
	host_conflict(inp_host, inv_host)
	not skip_same_namespace(ns, input.review)
	msg := sprintf("httproute host <%v> conflicts with an existing ingressroute", [inp_host])
}
