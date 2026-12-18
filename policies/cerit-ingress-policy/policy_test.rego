package policy

import rego.v1

# =============================================================================
# SECTION 1: INVENTORIES (Existing resources in tenant-a namespace)
# =============================================================================

# --- Ingress inventories ---
inventory_ingress := {
	"namespace": {"tenant-a": {"networking.k8s.io/v1": {"Ingress": {"ing-existing": {
		"metadata": {"name": "ing-existing", "namespace": "tenant-a"},
		"spec": {"rules": [{"host": "app.example.com", "http": {"paths": [{"path": "/"}]}}]},
	}}}}},
}

inventory_ingress_wildcard := {
	"namespace": {"tenant-a": {"networking.k8s.io/v1": {"Ingress": {"ing-wc": {
		"metadata": {"name": "ing-wc", "namespace": "tenant-a"},
		"spec": {"rules": [{"host": "*.example.com", "http": {"paths": [{"path": "/"}]}}]},
	}}}}},
}

inventory_ingress_base := {
	"namespace": {"tenant-a": {"networking.k8s.io/v1": {"Ingress": {"ing-base": {
		"metadata": {"name": "ing-base", "namespace": "tenant-a"},
		"spec": {"rules": [{"host": "example.com", "http": {"paths": [{"path": "/"}]}}]},
	}}}}},
}

inventory_ingress_subdomain := {
	"namespace": {"tenant-a": {"networking.k8s.io/v1": {"Ingress": {"ing-sub": {
		"metadata": {"name": "ing-sub", "namespace": "tenant-a"},
		"spec": {"rules": [{"host": "sub.app.example.com", "http": {"paths": [{"path": "/"}]}}]},
	}}}}},
}

inventory_ingress_foo_subdomain := {
	"namespace": {"tenant-a": {"networking.k8s.io/v1": {"Ingress": {"ing-foo-sub": {
		"metadata": {"name": "ing-foo-sub", "namespace": "tenant-a"},
		"spec": {"rules": [{"host": "app.foo.example.com", "http": {"paths": [{"path": "/"}]}}]},
	}}}}},
}

inventory_ingress_foo_wildcard := {
	"namespace": {"tenant-a": {"networking.k8s.io/v1": {"Ingress": {"ing-foo-wc": {
		"metadata": {"name": "ing-foo-wc", "namespace": "tenant-a"},
		"spec": {"rules": [{"host": "*.foo.example.com", "http": {"paths": [{"path": "/"}]}}]},
	}}}}},
}

inventory_ingress_api := {
	"namespace": {"tenant-a": {"networking.k8s.io/v1": {"Ingress": {"ing-api": {
		"metadata": {"name": "ing-api", "namespace": "tenant-a"},
		"spec": {"rules": [{"host": "app.example.com", "http": {"paths": [{"path": "/api"}]}}]},
	}}}}},
}

inventory_ingress_a := {
	"namespace": {"tenant-a": {"networking.k8s.io/v1": {"Ingress": {"ing-a": {
		"metadata": {"name": "ing-a", "namespace": "tenant-a"},
		"spec": {"rules": [{"host": "app.example.com", "http": {"paths": [{"path": "/a"}]}}]},
	}}}}},
}

inventory_ingress_a_slash := {
	"namespace": {"tenant-a": {"networking.k8s.io/v1": {"Ingress": {"ing-a-slash": {
		"metadata": {"name": "ing-a-slash", "namespace": "tenant-a"},
		"spec": {"rules": [{"host": "app.example.com", "http": {"paths": [{"path": "/a/"}]}}]},
	}}}}},
}

inventory_ingress_ab := {
	"namespace": {"tenant-a": {"networking.k8s.io/v1": {"Ingress": {"ing-ab": {
		"metadata": {"name": "ing-ab", "namespace": "tenant-a"},
		"spec": {"rules": [{"host": "app.example.com", "http": {"paths": [{"path": "/a/b"}]}}]},
	}}}}},
}

inventory_ingress_ab_slash := {
	"namespace": {"tenant-a": {"networking.k8s.io/v1": {"Ingress": {"ing-ab-slash": {
		"metadata": {"name": "ing-ab-slash", "namespace": "tenant-a"},
		"spec": {"rules": [{"host": "app.example.com", "http": {"paths": [{"path": "/a/b/"}]}}]},
	}}}}},
}

inventory_ingress_b := {
	"namespace": {"tenant-a": {"networking.k8s.io/v1": {"Ingress": {"ing-b": {
		"metadata": {"name": "ing-b", "namespace": "tenant-a"},
		"spec": {"rules": [{"host": "app.example.com", "http": {"paths": [{"path": "/b"}]}}]},
	}}}}},
}

inventory_ingress_other := {
	"namespace": {"tenant-a": {"networking.k8s.io/v1": {"Ingress": {"ing-other": {
		"metadata": {"name": "ing-other", "namespace": "tenant-a"},
		"spec": {"rules": [{"host": "other.example.com", "http": {"paths": [{"path": "/"}]}}]},
	}}}}},
}

# --- Gateway inventories ---
inventory_gateway := {
	"namespace": {"tenant-a": {"gateway.networking.k8s.io/v1": {"Gateway": {"gw-existing": {
		"metadata": {"name": "gw-existing", "namespace": "tenant-a"},
		"spec": {"listeners": [{"hostname": "app.example.com"}]},
	}}}}},
}

inventory_gateway_wildcard := {
	"namespace": {"tenant-a": {"gateway.networking.k8s.io/v1": {"Gateway": {"gw-wc": {
		"metadata": {"name": "gw-wc", "namespace": "tenant-a"},
		"spec": {"listeners": [{"hostname": "*.example.com"}]},
	}}}}},
}

inventory_gateway_foo_wildcard := {
	"namespace": {"tenant-a": {"gateway.networking.k8s.io/v1": {"Gateway": {"gw-foo-wc": {
		"metadata": {"name": "gw-foo-wc", "namespace": "tenant-a"},
		"spec": {"listeners": [{"hostname": "*.foo.example.com"}]},
	}}}}},
}

inventory_gateway_other := {
	"namespace": {"tenant-a": {"gateway.networking.k8s.io/v1": {"Gateway": {"gw-other": {
		"metadata": {"name": "gw-other", "namespace": "tenant-a"},
		"spec": {"listeners": [{"hostname": "other.example.com"}]},
	}}}}},
}

# --- HTTPRoute inventories ---
inventory_httproute := {
	"namespace": {"tenant-a": {"gateway.networking.k8s.io/v1": {"HTTPRoute": {"hr-existing": {
		"metadata": {"name": "hr-existing", "namespace": "tenant-a"},
		"spec": {"hostnames": ["app.example.com"], "rules": [{"matches": [{"path": {"value": "/"}}]}]},
	}}}}},
}

inventory_httproute_wildcard := {
	"namespace": {"tenant-a": {"gateway.networking.k8s.io/v1": {"HTTPRoute": {"hr-wc": {
		"metadata": {"name": "hr-wc", "namespace": "tenant-a"},
		"spec": {"hostnames": ["*.example.com"], "rules": [{"matches": [{"path": {"value": "/"}}]}]},
	}}}}},
}

inventory_httproute_foo_wildcard := {
	"namespace": {"tenant-a": {"gateway.networking.k8s.io/v1": {"HTTPRoute": {"hr-foo-wc": {
		"metadata": {"name": "hr-foo-wc", "namespace": "tenant-a"},
		"spec": {"hostnames": ["*.foo.example.com"], "rules": [{"matches": [{"path": {"value": "/"}}]}]},
	}}}}},
}

inventory_httproute_foo_subdomain := {
	"namespace": {"tenant-a": {"gateway.networking.k8s.io/v1": {"HTTPRoute": {"hr-foo-sub": {
		"metadata": {"name": "hr-foo-sub", "namespace": "tenant-a"},
		"spec": {"hostnames": ["app.foo.example.com"], "rules": [{"matches": [{"path": {"value": "/"}}]}]},
	}}}}},
}

inventory_httproute_api := {
	"namespace": {"tenant-a": {"gateway.networking.k8s.io/v1": {"HTTPRoute": {"hr-api": {
		"metadata": {"name": "hr-api", "namespace": "tenant-a"},
		"spec": {"hostnames": ["app.example.com"], "rules": [{"matches": [{"path": {"value": "/api"}}]}]},
	}}}}},
}

inventory_httproute_b := {
	"namespace": {"tenant-a": {"gateway.networking.k8s.io/v1": {"HTTPRoute": {"hr-b": {
		"metadata": {"name": "hr-b", "namespace": "tenant-a"},
		"spec": {"hostnames": ["app.example.com"], "rules": [{"matches": [{"path": {"value": "/b"}}]}]},
	}}}}},
}

inventory_httproute_other := {
	"namespace": {"tenant-a": {"gateway.networking.k8s.io/v1": {"HTTPRoute": {"hr-other": {
		"metadata": {"name": "hr-other", "namespace": "tenant-a"},
		"spec": {"hostnames": ["other.example.com"], "rules": [{"matches": [{"path": {"value": "/api"}}]}]},
	}}}}},
}

# --- IngressRoute (Traefik) inventories ---
inventory_traefik := {
	"namespace": {"tenant-a": {"traefik.io/v1alpha1": {"IngressRoute": {"ir-existing": {
		"metadata": {"name": "ir-existing", "namespace": "tenant-a"},
		"spec": {"routes": [{"match": "Host(`app.example.com`)"}]},
	}}}}},
}

inventory_traefik_wildcard := {
	"namespace": {"tenant-a": {"traefik.io/v1alpha1": {"IngressRoute": {"ir-wc": {
		"metadata": {"name": "ir-wc", "namespace": "tenant-a"},
		"spec": {"routes": [{"match": "Host(`*.example.com`)"}]},
	}}}}},
}

inventory_traefik_foo_wildcard := {
	"namespace": {"tenant-a": {"traefik.io/v1alpha1": {"IngressRoute": {"ir-foo-wc": {
		"metadata": {"name": "ir-foo-wc", "namespace": "tenant-a"},
		"spec": {"routes": [{"match": "Host(`*.foo.example.com`)"}]},
	}}}}},
}

inventory_traefik_foo_subdomain := {
	"namespace": {"tenant-a": {"traefik.io/v1alpha1": {"IngressRoute": {"ir-foo-sub": {
		"metadata": {"name": "ir-foo-sub", "namespace": "tenant-a"},
		"spec": {"routes": [{"match": "Host(`app.foo.example.com`)"}]},
	}}}}},
}

inventory_traefik_web := {
	"namespace": {"tenant-a": {"traefik.io/v1alpha1": {"IngressRoute": {"ir-web": {
		"metadata": {"name": "ir-web", "namespace": "tenant-a"},
		"spec": {"routes": [{"match": "Host(`app.example.com`) && PathPrefix(`/web`)"}]},
	}}}}},
}

inventory_traefik_other := {
	"namespace": {"tenant-a": {"traefik.io/v1alpha1": {"IngressRoute": {"ir-other": {
		"metadata": {"name": "ir-other", "namespace": "tenant-a"},
		"spec": {"routes": [{"match": "Host(`other.example.com`)"}]},
	}}}}},
}

# =============================================================================
# SECTION 2: INPUTS (Incoming review objects to be validated)
# =============================================================================

# --- Ingress inputs ---
review_ingress := {
	"review": {
		"kind": {"group": "networking.k8s.io", "version": "v1", "kind": "Ingress"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"rules": [{"host": "app.example.com", "http": {"paths": [{"path": "/"}]}}]},
		},
	},
}

review_ingress_wildcard := {
	"review": {
		"kind": {"group": "networking.k8s.io", "version": "v1", "kind": "Ingress"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"rules": [{"host": "*.example.com", "http": {"paths": [{"path": "/"}]}}]},
		},
	},
}

review_ingress_base := {
	"review": {
		"kind": {"group": "networking.k8s.io", "version": "v1", "kind": "Ingress"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"rules": [{"host": "example.com", "http": {"paths": [{"path": "/"}]}}]},
		},
	},
}

review_ingress_multi_sub := {
	"review": {
		"kind": {"group": "networking.k8s.io", "version": "v1", "kind": "Ingress"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"rules": [{"host": "sub.app.example.com", "http": {"paths": [{"path": "/"}]}}]},
		},
	},
}

review_ingress_foo_wildcard := {
	"review": {
		"kind": {"group": "networking.k8s.io", "version": "v1", "kind": "Ingress"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"rules": [{"host": "*.foo.example.com", "http": {"paths": [{"path": "/"}]}}]},
		},
	},
}

review_ingress_foo_subdomain := {
	"review": {
		"kind": {"group": "networking.k8s.io", "version": "v1", "kind": "Ingress"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"rules": [{"host": "app.foo.example.com", "http": {"paths": [{"path": "/"}]}}]},
		},
	},
}

review_ingress_a := {
	"review": {
		"kind": {"group": "networking.k8s.io", "version": "v1", "kind": "Ingress"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"rules": [{"host": "app.example.com", "http": {"paths": [{"path": "/a"}]}}]},
		},
	},
}

review_ingress_a_slash := {
	"review": {
		"kind": {"group": "networking.k8s.io", "version": "v1", "kind": "Ingress"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"rules": [{"host": "app.example.com", "http": {"paths": [{"path": "/a/"}]}}]},
		},
	},
}

review_ingress_ab := {
	"review": {
		"kind": {"group": "networking.k8s.io", "version": "v1", "kind": "Ingress"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"rules": [{"host": "app.example.com", "http": {"paths": [{"path": "/a/b"}]}}]},
		},
	},
}

review_ingress_ab_slash := {
	"review": {
		"kind": {"group": "networking.k8s.io", "version": "v1", "kind": "Ingress"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"rules": [{"host": "app.example.com", "http": {"paths": [{"path": "/a/b/"}]}}]},
		},
	},
}

review_ingress_b := {
	"review": {
		"kind": {"group": "networking.k8s.io", "version": "v1", "kind": "Ingress"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"rules": [{"host": "app.example.com", "http": {"paths": [{"path": "/b"}]}}]},
		},
	},
}

review_ingress_api := {
	"review": {
		"kind": {"group": "networking.k8s.io", "version": "v1", "kind": "Ingress"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"rules": [{"host": "app.example.com", "http": {"paths": [{"path": "/api"}]}}]},
		},
	},
}

review_ingress_other := {
	"review": {
		"kind": {"group": "networking.k8s.io", "version": "v1", "kind": "Ingress"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"rules": [{"host": "other.example.com", "http": {"paths": [{"path": "/"}]}}]},
		},
	},
}

# --- Gateway inputs ---
review_gateway := {
	"review": {
		"kind": {"group": "gateway.networking.k8s.io", "version": "v1", "kind": "Gateway"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"listeners": [{"hostname": "app.example.com"}]},
		},
	},
}

review_gateway_wildcard := {
	"review": {
		"kind": {"group": "gateway.networking.k8s.io", "version": "v1", "kind": "Gateway"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"listeners": [{"hostname": "*.example.com"}]},
		},
	},
}

review_gateway_foo_wildcard := {
	"review": {
		"kind": {"group": "gateway.networking.k8s.io", "version": "v1", "kind": "Gateway"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"listeners": [{"hostname": "*.foo.example.com"}]},
		},
	},
}

review_gateway_other := {
	"review": {
		"kind": {"group": "gateway.networking.k8s.io", "version": "v1", "kind": "Gateway"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"listeners": [{"hostname": "other.example.com"}]},
		},
	},
}

# --- HTTPRoute inputs ---
review_httproute := {
	"review": {
		"kind": {"group": "gateway.networking.k8s.io", "version": "v1", "kind": "HTTPRoute"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"hostnames": ["app.example.com"], "rules": [{"matches": [{"path": {"value": "/"}}]}]},
		},
	},
}

review_httproute_wildcard := {
	"review": {
		"kind": {"group": "gateway.networking.k8s.io", "version": "v1", "kind": "HTTPRoute"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"hostnames": ["*.example.com"], "rules": [{"matches": [{"path": {"value": "/"}}]}]},
		},
	},
}

review_httproute_foo_wildcard := {
	"review": {
		"kind": {"group": "gateway.networking.k8s.io", "version": "v1", "kind": "HTTPRoute"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"hostnames": ["*.foo.example.com"], "rules": [{"matches": [{"path": {"value": "/"}}]}]},
		},
	},
}

review_httproute_foo_subdomain := {
	"review": {
		"kind": {"group": "gateway.networking.k8s.io", "version": "v1", "kind": "HTTPRoute"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"hostnames": ["app.foo.example.com"], "rules": [{"matches": [{"path": {"value": "/"}}]}]},
		},
	},
}

review_httproute_api := {
	"review": {
		"kind": {"group": "gateway.networking.k8s.io", "version": "v1", "kind": "HTTPRoute"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"hostnames": ["app.example.com"], "rules": [{"matches": [{"path": {"value": "/api"}}]}]},
		},
	},
}

review_httproute_b := {
	"review": {
		"kind": {"group": "gateway.networking.k8s.io", "version": "v1", "kind": "HTTPRoute"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"hostnames": ["app.example.com"], "rules": [{"matches": [{"path": {"value": "/b"}}]}]},
		},
	},
}

review_httproute_other := {
	"review": {
		"kind": {"group": "gateway.networking.k8s.io", "version": "v1", "kind": "HTTPRoute"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"hostnames": ["other.example.com"], "rules": [{"matches": [{"path": {"value": "/api"}}]}]},
		},
	},
}

# --- IngressRoute (Traefik) inputs ---
review_traefik_simple := {
	"review": {
		"kind": {"group": "traefik.io", "version": "v1alpha1", "kind": "IngressRoute"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"routes": [{"match": "Host(`app.example.com`)"}]},
		},
	},
}

review_traefik_wildcard := {
	"review": {
		"kind": {"group": "traefik.io", "version": "v1alpha1", "kind": "IngressRoute"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"routes": [{"match": "Host(`*.example.com`)"}]},
		},
	},
}

review_traefik_base := {
	"review": {
		"kind": {"group": "traefik.io", "version": "v1alpha1", "kind": "IngressRoute"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"routes": [{"match": "Host(`example.com`)"}]},
		},
	},
}

review_traefik_multi_sub := {
	"review": {
		"kind": {"group": "traefik.io", "version": "v1alpha1", "kind": "IngressRoute"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"routes": [{"match": "Host(`sub.app.example.com`)"}]},
		},
	},
}

review_traefik_foo_wildcard := {
	"review": {
		"kind": {"group": "traefik.io", "version": "v1alpha1", "kind": "IngressRoute"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"routes": [{"match": "Host(`*.foo.example.com`)"}]},
		},
	},
}

review_traefik_foo_subdomain := {
	"review": {
		"kind": {"group": "traefik.io", "version": "v1alpha1", "kind": "IngressRoute"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"routes": [{"match": "Host(`app.foo.example.com`)"}]},
		},
	},
}

review_traefik_web := {
	"review": {
		"kind": {"group": "traefik.io", "version": "v1alpha1", "kind": "IngressRoute"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"routes": [{"match": "Host(`app.example.com`) && PathPrefix(`/web`)"}]},
		},
	},
}

review_traefik_diff_host := {
	"review": {
		"kind": {"group": "traefik.io", "version": "v1alpha1", "kind": "IngressRoute"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"routes": [{"match": "Host(`other.example.com`)"}]},
		},
	},
}

review_gateway_other := {
	"review": {
		"kind": {"group": "gateway.networking.k8s.io", "version": "v1", "kind": "Gateway"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"listeners": [{"hostname": "other.example.com"}]},
		},
	},
}

review_httproute_other := {
	"review": {
		"kind": {"group": "gateway.networking.k8s.io", "version": "v1", "kind": "HTTPRoute"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"hostnames": ["other.example.com"], "rules": [{"matches": [{"path": {"value": "/api"}}]}]},
		},
	},
}

# =============================================================================
# SECTION 3: SAME-NAMESPACE INPUTS (Resources in tenant-a namespace)
# =============================================================================

review_ingress_same_ns := {
	"review": {
		"kind": {"group": "networking.k8s.io", "version": "v1", "kind": "Ingress"},
		"object": {
			"metadata": {"namespace": "tenant-a", "name": "test-new"},
			"spec": {"rules": [{"host": "app.example.com", "http": {"paths": [{"path": "/"}]}}]},
		},
	},
}

review_ingress_wildcard_same_ns := {
	"review": {
		"kind": {"group": "networking.k8s.io", "version": "v1", "kind": "Ingress"},
		"object": {
			"metadata": {"namespace": "tenant-a", "name": "test-new"},
			"spec": {"rules": [{"host": "*.example.com", "http": {"paths": [{"path": "/"}]}}]},
		},
	},
}

review_ingress_a_same_ns := {
	"review": {
		"kind": {"group": "networking.k8s.io", "version": "v1", "kind": "Ingress"},
		"object": {
			"metadata": {"namespace": "tenant-a", "name": "test-new"},
			"spec": {"rules": [{"host": "app.example.com", "http": {"paths": [{"path": "/a"}]}}]},
		},
	},
}

review_ingress_a_slash_same_ns := {
	"review": {
		"kind": {"group": "networking.k8s.io", "version": "v1", "kind": "Ingress"},
		"object": {
			"metadata": {"namespace": "tenant-a", "name": "test-new"},
			"spec": {"rules": [{"host": "app.example.com", "http": {"paths": [{"path": "/a/"}]}}]},
		},
	},
}

review_ingress_ab_same_ns := {
	"review": {
		"kind": {"group": "networking.k8s.io", "version": "v1", "kind": "Ingress"},
		"object": {
			"metadata": {"namespace": "tenant-a", "name": "test-new"},
			"spec": {"rules": [{"host": "app.example.com", "http": {"paths": [{"path": "/a/b"}]}}]},
		},
	},
}

review_ingress_ab_slash_same_ns := {
	"review": {
		"kind": {"group": "networking.k8s.io", "version": "v1", "kind": "Ingress"},
		"object": {
			"metadata": {"namespace": "tenant-a", "name": "test-new"},
			"spec": {"rules": [{"host": "app.example.com", "http": {"paths": [{"path": "/a/b/"}]}}]},
		},
	},
}

review_gateway_same_ns := {
	"review": {
		"kind": {"group": "gateway.networking.k8s.io", "version": "v1", "kind": "Gateway"},
		"object": {
			"metadata": {"namespace": "tenant-a", "name": "test-new"},
			"spec": {"listeners": [{"hostname": "app.example.com"}]},
		},
	},
}

review_gateway_wildcard_same_ns := {
	"review": {
		"kind": {"group": "gateway.networking.k8s.io", "version": "v1", "kind": "Gateway"},
		"object": {
			"metadata": {"namespace": "tenant-a", "name": "test-new"},
			"spec": {"listeners": [{"hostname": "*.example.com"}]},
		},
	},
}

review_httproute_same_ns := {
	"review": {
		"kind": {"group": "gateway.networking.k8s.io", "version": "v1", "kind": "HTTPRoute"},
		"object": {
			"metadata": {"namespace": "tenant-a", "name": "test-new"},
			"spec": {"hostnames": ["app.example.com"], "rules": [{"matches": [{"path": {"value": "/"}}]}]},
		},
	},
}

review_httproute_wildcard_same_ns := {
	"review": {
		"kind": {"group": "gateway.networking.k8s.io", "version": "v1", "kind": "HTTPRoute"},
		"object": {
			"metadata": {"namespace": "tenant-a", "name": "test-new"},
			"spec": {"hostnames": ["*.example.com"], "rules": [{"matches": [{"path": {"value": "/"}}]}]},
		},
	},
}

review_traefik_same_ns := {
	"review": {
		"kind": {"group": "traefik.io", "version": "v1alpha1", "kind": "IngressRoute"},
		"object": {
			"metadata": {"namespace": "tenant-a", "name": "test-new"},
			"spec": {"routes": [{"match": "Host(`app.example.com`)"}]},
		},
	},
}

review_traefik_wildcard_same_ns := {
	"review": {
		"kind": {"group": "traefik.io", "version": "v1alpha1", "kind": "IngressRoute"},
		"object": {
			"metadata": {"namespace": "tenant-a", "name": "test-new"},
			"spec": {"routes": [{"match": "Host(`*.example.com`)"}]},
		},
	},
}

# =============================================================================
# SECTION 4: TESTS - DENY CASES (Cross-namespace conflicts)
# =============================================================================

# --- Same host tests ---
test_ingress_vs_ingress_same_host_rejected if {
	res := violation with input as review_ingress with data.inventory as inventory_ingress
	count(res) == 1
}

test_gateway_vs_gateway_same_host_rejected if {
	res := violation with input as review_gateway with data.inventory as inventory_gateway
	count(res) == 1
}

test_httproute_vs_httproute_same_host_rejected if {
	res := violation with input as review_httproute with data.inventory as inventory_httproute
	count(res) == 1
}

test_traefik_vs_traefik_same_host_rejected if {
	res := violation with input as review_traefik_simple with data.inventory as inventory_traefik
	count(res) == 1
}

# --- Wildcard same tests ---
test_ingress_wildcard_vs_ingress_wildcard_rejected if {
	res := violation with input as review_ingress_wildcard with data.inventory as inventory_ingress_wildcard
	count(res) == 1
}

test_gateway_wildcard_vs_gateway_wildcard_rejected if {
	res := violation with input as review_gateway_wildcard with data.inventory as inventory_gateway_wildcard
	count(res) == 1
}

# --- Wildcard overlap tests (wildcard vs specific host) ---
test_ingress_wildcard_vs_ingress_overlap_rejected if {
	res := violation with input as review_ingress_wildcard with data.inventory as inventory_ingress
	count(res) == 1
}

test_ingress_vs_ingress_wildcard_overlap_rejected if {
	res := violation with input as review_ingress with data.inventory as inventory_ingress_wildcard
	count(res) == 1
}

test_gateway_wildcard_vs_gateway_overlap_rejected if {
	res := violation with input as review_gateway_wildcard with data.inventory as inventory_gateway
	count(res) == 1
}

test_gateway_vs_gateway_wildcard_overlap_rejected if {
	res := violation with input as review_gateway with data.inventory as inventory_gateway_wildcard
	count(res) == 1
}

test_httproute_wildcard_vs_httproute_overlap_rejected if {
	res := violation with input as review_httproute_wildcard with data.inventory as inventory_httproute
	count(res) == 1
}

test_httproute_vs_httproute_wildcard_overlap_rejected if {
	res := violation with input as review_httproute with data.inventory as inventory_httproute_wildcard
	count(res) == 1
}

test_traefik_wildcard_vs_traefik_overlap_rejected if {
	res := violation with input as review_traefik_wildcard with data.inventory as inventory_traefik
	count(res) == 1
}

test_traefik_vs_traefik_wildcard_overlap_rejected if {
	res := violation with input as review_traefik_simple with data.inventory as inventory_traefik_wildcard
	count(res) == 1
}

# --- Multi-level subdomain vs wildcard tests ---
test_ingress_multi_sub_vs_ingress_wildcard_rejected if {
	res := violation with input as review_ingress_multi_sub with data.inventory as inventory_ingress_wildcard
	count(res) == 1
}

test_ingress_wildcard_vs_ingress_multi_sub_rejected if {
	res := violation with input as review_ingress_wildcard with data.inventory as inventory_ingress_subdomain
	count(res) == 1
}

test_gateway_wildcard_vs_gateway_multi_sub_rejected if {
	res := violation with input as review_gateway_wildcard with data.inventory as inventory_gateway
	count(res) == 1
}

test_httproute_wildcard_vs_httproute_multi_sub_rejected if {
	res := violation with input as review_httproute_wildcard with data.inventory as inventory_httproute
	count(res) == 1
}

test_traefik_wildcard_vs_traefik_multi_sub_rejected if {
	res := violation with input as review_traefik_wildcard with data.inventory as inventory_traefik
	count(res) == 1
}

# --- Different wildcard subdomains (should these conflict?) ---
# *.foo.example.com vs app.foo.example.com
test_ingress_foo_wildcard_vs_ingress_foo_subdomain_rejected if {
	res := violation with input as review_ingress_foo_wildcard with data.inventory as inventory_ingress_foo_subdomain
	count(res) == 1
}

test_ingress_foo_subdomain_vs_ingress_foo_wildcard_rejected if {
	res := violation with input as review_ingress_foo_subdomain with data.inventory as inventory_ingress_foo_wildcard
	count(res) == 1
}

# =============================================================================
# SECTION 5: TESTS - SAME HOST DENY CASES (Cross-namespace, paths not evaluated)
# =============================================================================

# Root path / vs /a
test_ingress_root_vs_a_rejected if {
	res := violation with input as review_ingress with data.inventory as inventory_ingress_a
	count(res) == 1
}

# Root path / vs /a/
test_ingress_root_vs_a_slash_rejected if {
	res := violation with input as review_ingress with data.inventory as inventory_ingress_a_slash
	count(res) == 1
}

# Root path / vs /a/b
test_ingress_root_vs_ab_rejected if {
	res := violation with input as review_ingress with data.inventory as inventory_ingress_ab
	count(res) == 1
}

# Root path / vs /a/b/
test_ingress_root_vs_ab_slash_rejected if {
	res := violation with input as review_ingress with data.inventory as inventory_ingress_ab_slash
	count(res) == 1
}

# Prefix /a vs /a/b
test_ingress_a_vs_ab_rejected if {
	res := violation with input as review_ingress_a with data.inventory as inventory_ingress_ab
	count(res) == 1
}

# Prefix /a vs /a/b/
test_ingress_a_vs_ab_slash_rejected if {
	res := violation with input as review_ingress_a with data.inventory as inventory_ingress_ab_slash
	count(res) == 1
}

# Reverse: /a vs /
test_ingress_a_vs_root_rejected if {
	res := violation with input as review_ingress_a with data.inventory as inventory_ingress
	count(res) == 1
}

# Reverse: /a/ vs /
test_ingress_a_slash_vs_root_rejected if {
	res := violation with input as review_ingress_a_slash with data.inventory as inventory_ingress
	count(res) == 1
}

# Reverse: /a/b vs /
test_ingress_ab_vs_root_rejected if {
	res := violation with input as review_ingress_ab with data.inventory as inventory_ingress
	count(res) == 1
}

# Reverse: /a/b/ vs /
test_ingress_ab_slash_vs_root_rejected if {
	res := violation with input as review_ingress_ab_slash with data.inventory as inventory_ingress
	count(res) == 1
}

# Reverse: /a/b vs /a
test_ingress_ab_vs_a_rejected if {
	res := violation with input as review_ingress_ab with data.inventory as inventory_ingress_a
	count(res) == 1
}

# Reverse: /a/b/ vs /a
test_ingress_ab_slash_vs_a_rejected if {
	res := violation with input as review_ingress_ab_slash with data.inventory as inventory_ingress_a
	count(res) == 1
}

# =============================================================================
# SECTION 6: TESTS - ALLOW CASES (Cross-namespace, no conflict)
# =============================================================================

# --- Wildcard vs base domain (no conflict) ---
test_ingress_wildcard_vs_base_allowed if {
	res := violation with input as review_ingress_wildcard with data.inventory as inventory_ingress_base
	count(res) == 0
}

test_ingress_base_vs_wildcard_allowed if {
	res := violation with input as review_ingress_base with data.inventory as inventory_ingress_wildcard
	count(res) == 0
}

# --- Different wildcard subdomains ---
test_ingress_foo_wildcard_vs_bar_wildcard_allowed if {
	res := violation with input as review_ingress_foo_wildcard with data.inventory as {"namespace": {"tenant-a": {"networking.k8s.io/v1": {"Ingress": {"ing-other-wc": {
		"metadata": {"name": "ing-other-wc", "namespace": "tenant-a"},
		"spec": {"rules": [{"host": "*.other.example.com", "http": {"paths": [{"path": "/"}]}}]},
	}}}}}}
	count(res) == 0
}

# --- Different subdomains (same-host-sub and same-host-sub-r) ---
test_ingress_subdomain_vs_different_subdomain_allowed if {
	res := violation with input as review_ingress with data.inventory as inventory_ingress_subdomain
	count(res) == 0
}

test_ingress_different_subdomain_vs_subdomain_allowed if {
	res := violation with input as review_ingress_multi_sub with data.inventory as inventory_ingress
	count(res) == 0
}

# --- Same host, different paths - REJECTED (paths are not evaluated) ---
test_ingress_a_vs_b_same_host_rejected if {
	res := violation with input as review_ingress_a with data.inventory as inventory_ingress_b
	count(res) == 1
}

test_ingress_a_vs_api_same_host_rejected if {
	res := violation with input as review_ingress_a with data.inventory as inventory_ingress_api
	count(res) == 1
}

# --- Different hosts ---
test_ingress_vs_ingress_other_host_allowed if {
	res := violation with input as review_ingress with data.inventory as inventory_ingress_other
	count(res) == 0
}

# Different hosts, same path - should be allowed (matches test.sh: diff-host-same-path)
test_ingress_vs_ingress_diff_host_same_path_allowed if {
	res := violation with input as review_ingress_api with data.inventory as inventory_ingress_other
	count(res) == 0
}

# =============================================================================
# SECTION 7: TESTS - SAME NAMESPACE (All conflicts allowed)
# =============================================================================

# --- Same host, same namespace ---
test_ingress_same_ns_vs_ingress_allowed if {
	res := violation with input as review_ingress_same_ns with data.inventory as inventory_ingress
	count(res) == 0
}

test_ingress_wildcard_same_ns_vs_ingress_wildcard_allowed if {
	res := violation with input as review_ingress_wildcard_same_ns with data.inventory as inventory_ingress_wildcard
	count(res) == 0
}

# --- Wildcard overlap, same namespace ---
test_ingress_wildcard_same_ns_vs_ingress_allowed if {
	res := violation with input as review_ingress_wildcard_same_ns with data.inventory as inventory_ingress
	count(res) == 0
}

test_ingress_same_ns_vs_ingress_wildcard_allowed if {
	res := violation with input as review_ingress_same_ns with data.inventory as inventory_ingress_wildcard
	count(res) == 0
}

# --- Path overlap, same namespace ---
test_ingress_same_ns_vs_ingress_a_allowed if {
	res := violation with input as review_ingress_same_ns with data.inventory as inventory_ingress_a
	count(res) == 0
}

test_ingress_a_same_ns_vs_ingress_root_allowed if {
	res := violation with input as review_ingress_a_same_ns with data.inventory as inventory_ingress
	count(res) == 0
}

test_ingress_a_same_ns_vs_ingress_ab_allowed if {
	res := violation with input as review_ingress_a_same_ns with data.inventory as inventory_ingress_ab
	count(res) == 0
}

test_ingress_ab_same_ns_vs_ingress_a_allowed if {
	res := violation with input as review_ingress_ab_same_ns with data.inventory as inventory_ingress_a
	count(res) == 0
}

# --- Gateway same namespace ---
test_gateway_same_ns_vs_gateway_allowed if {
	res := violation with input as review_gateway_same_ns with data.inventory as inventory_gateway
	count(res) == 0
}

test_gateway_wildcard_same_ns_vs_gateway_wildcard_allowed if {
	res := violation with input as review_gateway_wildcard_same_ns with data.inventory as inventory_gateway_wildcard
	count(res) == 0
}

# --- HTTPRoute same namespace ---
test_httproute_same_ns_vs_httproute_allowed if {
	res := violation with input as review_httproute_same_ns with data.inventory as inventory_httproute
	count(res) == 0
}

test_httproute_wildcard_same_ns_vs_httproute_wildcard_allowed if {
	res := violation with input as review_httproute_wildcard_same_ns with data.inventory as inventory_httproute_wildcard
	count(res) == 0
}

# --- Traefik same namespace ---
test_traefik_same_ns_vs_traefik_allowed if {
	res := violation with input as review_traefik_same_ns with data.inventory as inventory_traefik
	count(res) == 0
}

test_traefik_wildcard_same_ns_vs_traefik_wildcard_allowed if {
	res := violation with input as review_traefik_wildcard_same_ns with data.inventory as inventory_traefik_wildcard
	count(res) == 0
}

# =============================================================================
# SECTION 8: TESTS - CROSS-KIND CONFLICTS
# =============================================================================

# --- Traefik vs other kinds ---
test_traefik_vs_ingress_rejected if {
	res := violation with input as review_traefik_simple with data.inventory as inventory_ingress
	count(res) == 1
}

test_traefik_vs_gateway_rejected if {
	res := violation with input as review_traefik_simple with data.inventory as inventory_gateway
	count(res) == 1
}

test_traefik_vs_httproute_rejected if {
	res := violation with input as review_traefik_simple with data.inventory as inventory_httproute
	count(res) == 1
}

test_traefik_vs_ingress_wildcard_rejected if {
	res := violation with input as review_traefik_simple with data.inventory as inventory_ingress_wildcard
	count(res) == 1
}

test_traefik_vs_gateway_wildcard_rejected if {
	res := violation with input as review_traefik_simple with data.inventory as inventory_gateway_wildcard
	count(res) == 1
}

test_traefik_vs_httproute_wildcard_rejected if {
	res := violation with input as review_traefik_simple with data.inventory as inventory_httproute_wildcard
	count(res) == 1
}

test_traefik_multi_sub_vs_ingress_wildcard_rejected if {
	res := violation with input as review_traefik_multi_sub with data.inventory as inventory_ingress_wildcard
	count(res) == 1
}

test_traefik_multi_sub_vs_gateway_wildcard_rejected if {
	res := violation with input as review_traefik_multi_sub with data.inventory as inventory_gateway_wildcard
	count(res) == 1
}

test_traefik_multi_sub_vs_httproute_wildcard_rejected if {
	res := violation with input as review_traefik_multi_sub with data.inventory as inventory_httproute_wildcard
	count(res) == 1
}

# --- Ingress vs Traefik ---
test_ingress_vs_traefik_rejected if {
	res := violation with input as review_ingress with data.inventory as inventory_traefik
	count(res) == 1
}

test_ingress_wildcard_vs_traefik_rejected if {
	res := violation with input as review_ingress_wildcard with data.inventory as inventory_traefik
	count(res) == 1
}

# --- Gateway vs Traefik ---
test_gateway_vs_traefik_rejected if {
	res := violation with input as review_gateway with data.inventory as inventory_traefik
	count(res) == 1
}

test_gateway_wildcard_vs_traefik_rejected if {
	res := violation with input as review_gateway_wildcard with data.inventory as inventory_traefik
	count(res) == 1
}

# --- HTTPRoute vs Traefik ---
test_httproute_vs_traefik_rejected if {
	res := violation with input as review_httproute with data.inventory as inventory_traefik
	count(res) == 1
}

test_httproute_wildcard_vs_traefik_rejected if {
	res := violation with input as review_httproute_wildcard with data.inventory as inventory_traefik
	count(res) == 1
}

# --- Cross-kind different hosts (allowed) ---
test_traefik_vs_ingress_diff_host_allowed if {
	res := violation with input as review_traefik_simple with data.inventory as inventory_ingress_other
	count(res) == 0
}

test_ingress_vs_traefik_diff_host_allowed if {
	res := violation with input as review_ingress_other with data.inventory as inventory_traefik
	count(res) == 0
}

test_gateway_vs_traefik_diff_host_allowed if {
	res := violation with input as review_gateway_other with data.inventory as inventory_traefik
	count(res) == 0
}

test_httproute_vs_traefik_diff_host_allowed if {
	res := violation with input as review_httproute_other with data.inventory as inventory_traefik
	count(res) == 0
}

# --- Same host, Traefik PathPrefix vs no path restriction - rejected, paths are ignored ---
test_traefik_web_vs_traefik_same_host_rejected if {
	res := violation with input as review_traefik_web with data.inventory as inventory_traefik
	count(res) == 1
}

# HTTPRoute vs Traefik with different hosts - should be allowed
test_httproute_vs_traefik_diff_host_allowed if {
	res := violation with input as review_httproute_api with data.inventory as inventory_traefik_other
	count(res) == 0
}

# =============================================================================
# SECTION 9: TESTS - MATCHER WHITELIST (regex matchers always rejected)
# =============================================================================

review_traefik_hostregexp := {
	"review": {
		"kind": {"group": "traefik.io", "version": "v1alpha1", "kind": "IngressRoute"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"routes": [{"match": "HostRegexp(`{sub:[a-z-]+}.example.com`)"}]},
		},
	},
}

review_traefik_pathregexp := {
	"review": {
		"kind": {"group": "traefik.io", "version": "v1alpha1", "kind": "IngressRoute"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"routes": [{"match": "Host(`app.example.com`) && PathRegexp(`/[a-z]+`)"}]},
		},
	},
}

review_httproute_regex_path := {
	"review": {
		"kind": {"group": "gateway.networking.k8s.io", "version": "v1", "kind": "HTTPRoute"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {
				"hostnames": ["app.example.com"],
				"rules": [{"matches": [{"path": {"type": "RegularExpression", "value": "/[a-z]+"}}]}],
			},
		},
	},
}

# --- Regex matchers rejected even with empty inventory ---
# HostRegexp alone violates twice: not whitelisted AND claims no host
test_traefik_hostregexp_rejected if {
	res := violation with input as review_traefik_hostregexp with data.inventory as {}
	count(res) == 2
}

test_traefik_pathregexp_rejected if {
	res := violation with input as review_traefik_pathregexp with data.inventory as {}
	count(res) == 1
}

test_httproute_regex_path_rejected if {
	res := violation with input as review_httproute_regex_path with data.inventory as {}
	count(res) == 1
}

# --- Whitelisted matchers are not affected ---
test_traefik_literal_matchers_allowed if {
	res := violation with input as review_traefik_web with data.inventory as {}
	count(res) == 0
}

test_httproute_plain_path_allowed if {
	res := violation with input as review_httproute with data.inventory as {}
	count(res) == 0
}

# =============================================================================
# SECTION 10: TESTS - RANCHER PROJECT GROUPING (cross-namespace, same project)
# =============================================================================

# --- Inventories with cluster-scoped Namespace objects (project labels) ---
# The existing ingress lives in tenant-b, both namespaces share one project
inventory_project_same := {
	"namespace": {"tenant-b": {"networking.k8s.io/v1": {"Ingress": {"ing-proj-b": {
		"metadata": {"name": "ing-proj-b", "namespace": "tenant-b"},
		"spec": {"rules": [{"host": "app.example.com", "http": {"paths": [{"path": "/"}]}}]},
	}}}}},
	"cluster": {"v1": {"Namespace": {
		"tenant-a": {"metadata": {"name": "tenant-a", "labels": {"field.cattle.io/projectId": "c-m-xxx:p-aaa"}}},
		"tenant-b": {"metadata": {"name": "tenant-b", "labels": {"field.cattle.io/projectId": "c-m-xxx:p-aaa"}}},
	}}},
}

# The same, but tenant-b belongs to a different project
inventory_project_different := {
	"namespace": {"tenant-b": {"networking.k8s.io/v1": {"Ingress": {"ing-proj-b": {
		"metadata": {"name": "ing-proj-b", "namespace": "tenant-b"},
		"spec": {"rules": [{"host": "app.example.com", "http": {"paths": [{"path": "/"}]}}]},
	}}}}},
	"cluster": {"v1": {"Namespace": {
		"tenant-a": {"metadata": {"name": "tenant-a", "labels": {"field.cattle.io/projectId": "c-m-xxx:p-aaa"}}},
		"tenant-b": {"metadata": {"name": "tenant-b", "labels": {"field.cattle.io/projectId": "c-m-xxx:p-bbb"}}},
	}}},
}

# The existing namespace is not managed by Rancher (no projectId label)
inventory_project_unlabeled := {
	"namespace": {"tenant-b": {"networking.k8s.io/v1": {"Ingress": {"ing-proj-b": {
		"metadata": {"name": "ing-proj-b", "namespace": "tenant-b"},
		"spec": {"rules": [{"host": "app.example.com", "http": {"paths": [{"path": "/"}]}}]},
	}}}}},
	"cluster": {"v1": {"Namespace": {
		"tenant-a": {"metadata": {"name": "tenant-a", "labels": {"field.cattle.io/projectId": "c-m-xxx:p-aaa"}}},
		"tenant-b": {"metadata": {"name": "tenant-b"}},
	}}},
}

# The incoming namespace is not managed by Rancher (no projectId label)
inventory_project_input_unlabeled := {
	"namespace": {"tenant-b": {"networking.k8s.io/v1": {"Ingress": {"ing-proj-b": {
		"metadata": {"name": "ing-proj-b", "namespace": "tenant-b"},
		"spec": {"rules": [{"host": "app.example.com", "http": {"paths": [{"path": "/"}]}}]},
	}}}}},
	"cluster": {"v1": {"Namespace": {
		"tenant-a": {"metadata": {"name": "tenant-a"}},
		"tenant-b": {"metadata": {"name": "tenant-b", "labels": {"field.cattle.io/projectId": "c-m-xxx:p-aaa"}}},
	}}},
}

# --- Inputs from tenant-a ---
review_ingress_project_a := {
	"review": {
		"namespace": "tenant-a",
		"kind": {"group": "networking.k8s.io", "version": "v1", "kind": "Ingress"},
		"object": {
			"metadata": {"namespace": "tenant-a", "name": "test-new"},
			"spec": {"rules": [{"host": "app.example.com", "http": {"paths": [{"path": "/"}]}}]},
		},
	},
}

# As sent by "kubectl apply -n tenant-a" - namespace is only in the review field
review_ingress_project_a_bare := {
	"review": {
		"namespace": "tenant-a",
		"kind": {"group": "networking.k8s.io", "version": "v1", "kind": "Ingress"},
		"object": {
			"metadata": {"name": "test-new"},
			"spec": {"rules": [{"host": "app.example.com", "http": {"paths": [{"path": "/"}]}}]},
		},
	},
}

review_traefik_project_a := {
	"review": {
		"namespace": "tenant-a",
		"kind": {"group": "traefik.io", "version": "v1alpha1", "kind": "IngressRoute"},
		"object": {
			"metadata": {"namespace": "tenant-a", "name": "test-new"},
			"spec": {"routes": [{"match": "Host(`app.example.com`)"}]},
		},
	},
}

# --- Same project: cross-namespace conflict allowed ---
test_ingress_cross_ns_same_project_allowed if {
	res := violation with input as review_ingress_project_a with data.inventory as inventory_project_same
	count(res) == 0
}

test_traefik_cross_ns_same_project_allowed if {
	res := violation with input as review_traefik_project_a with data.inventory as inventory_project_same
	count(res) == 0
}

# Object metadata carry no namespace (kubectl -n), matched via review.namespace
test_ingress_bare_object_ns_same_project_allowed if {
	res := violation with input as review_ingress_project_a_bare with data.inventory as inventory_project_same
	count(res) == 0
}

# --- Different projects: denied as any other cross-namespace conflict ---
test_ingress_cross_ns_diff_project_rejected if {
	res := violation with input as review_ingress_project_a with data.inventory as inventory_project_different
	count(res) == 1
}

# --- Missing project label: fail closed (own group, cross-ns denied) ---
test_ingress_cross_ns_unlabeled_ns_rejected if {
	res := violation with input as review_ingress_project_a with data.inventory as inventory_project_unlabeled
	count(res) == 1
}

test_ingress_cross_ns_input_unlabeled_rejected if {
	res := violation with input as review_ingress_project_a with data.inventory as inventory_project_input_unlabeled
	count(res) == 1
}

# =============================================================================
# SECTION 11: TESTS - HOST CLAIM NORMALIZATION (host case, matcher whitespace,
# trailing dot)
# Hostnames are case-insensitive and Traefik match strings may carry
# whitespace; only the match string escapes the API server's lowercase
# validation, so hosts extracted from it must be normalized on both sides.
# =============================================================================

# --- Inputs with non-normalized Traefik match expressions ---
review_traefik_mixed_case := {
	"review": {
		"kind": {"group": "traefik.io", "version": "v1alpha1", "kind": "IngressRoute"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"routes": [{"match": "Host(`App.Example.com`)"}]},
		},
	},
}

review_traefik_upper := {
	"review": {
		"kind": {"group": "traefik.io", "version": "v1alpha1", "kind": "IngressRoute"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"routes": [{"match": "Host(`APP.EXAMPLE.COM`)"}]},
		},
	},
}

# whitespace around the quoted host is valid Traefik tree syntax
review_traefik_spaced := {
	"review": {
		"kind": {"group": "traefik.io", "version": "v1alpha1", "kind": "IngressRoute"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"routes": [{"match": "Host( `app.example.com` )"}]},
		},
	},
}

# Host() the extractor cannot read (the whitelist passes it) - must not
# silently claim no host
review_traefik_unparsable := {
	"review": {
		"kind": {"group": "traefik.io", "version": "v1alpha1", "kind": "IngressRoute"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"routes": [{"match": "Host(\"app.example.com\")"}]},
		},
	},
}

review_traefik_empty_host := {
	"review": {
		"kind": {"group": "traefik.io", "version": "v1alpha1", "kind": "IngressRoute"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"routes": [{"match": "Host(``)"}]},
		},
	},
}

# --- Inventory with non-normalized hosts ---
inventory_traefik_upper := {
	"namespace": {"tenant-a": {"traefik.io/v1alpha1": {"IngressRoute": {"ir-upper": {
		"metadata": {"name": "ir-upper", "namespace": "tenant-a"},
		"spec": {"routes": [{"match": "Host(`APP.EXAMPLE.COM`)"}]},
	}}}}},
}

inventory_traefik_spaced := {
	"namespace": {"tenant-a": {"traefik.io/v1alpha1": {"IngressRoute": {"ir-spaced": {
		"metadata": {"name": "ir-spaced", "namespace": "tenant-a"},
		"spec": {"routes": [{"match": "Host( `app.example.com` )"}]},
	}}}}},
}

# ends with "example.com" but NOT on a label boundary
inventory_ingress_partial_suffix := {
	"namespace": {"tenant-a": {"networking.k8s.io/v1": {"Ingress": {"ing-notexample": {
		"metadata": {"name": "ing-notexample", "namespace": "tenant-a"},
		"spec": {"rules": [{"host": "foo.notexample.com", "http": {"paths": [{"path": "/"}]}}]},
	}}}}},
}

# --- Mixed-case / spaced claims collide with every kind, from either side ---
test_traefik_mixed_case_vs_ingress_rejected if {
	res := violation with input as review_traefik_mixed_case with data.inventory as inventory_ingress
	count(res) == 1
}

test_traefik_upper_vs_gateway_rejected if {
	res := violation with input as review_traefik_upper with data.inventory as inventory_gateway
	count(res) == 1
}

test_traefik_mixed_case_vs_httproute_rejected if {
	res := violation with input as review_traefik_mixed_case with data.inventory as inventory_httproute
	count(res) == 1
}

test_traefik_mixed_case_vs_traefik_rejected if {
	res := violation with input as review_traefik_mixed_case with data.inventory as inventory_traefik
	count(res) == 1
}

test_traefik_spaced_vs_ingress_rejected if {
	res := violation with input as review_traefik_spaced with data.inventory as inventory_ingress
	count(res) == 1
}

test_ingress_vs_traefik_upper_inventory_rejected if {
	res := violation with input as review_ingress with data.inventory as inventory_traefik_upper
	count(res) == 1
}

test_ingress_vs_traefik_spaced_inventory_rejected if {
	res := violation with input as review_ingress with data.inventory as inventory_traefik_spaced
	count(res) == 1
}

# --- Unparsable Host() claims fail closed even without any conflict ---
# twice each: unparsable claim AND no host claim at all
test_traefik_unparsable_host_rejected if {
	res := violation with input as review_traefik_unparsable with data.inventory as {}
	count(res) == 2
}

test_traefik_empty_host_rejected if {
	res := violation with input as review_traefik_empty_host with data.inventory as {}
	count(res) == 2
}

# --- Wildcard must respect the label boundary ---
test_ingress_wildcard_vs_partial_suffix_allowed if {
	res := violation with input as review_ingress_wildcard with data.inventory as inventory_ingress_partial_suffix
	count(res) == 0
}

# --- Trailing dot (FQDN form): same domain, only carryable by a match string ---
review_traefik_trailing_dot := {
	"review": {
		"kind": {"group": "traefik.io", "version": "v1alpha1", "kind": "IngressRoute"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"routes": [{"match": "Host(`app.example.com.`)"}]},
		},
	},
}

review_traefik_wildcard_dot := {
	"review": {
		"kind": {"group": "traefik.io", "version": "v1alpha1", "kind": "IngressRoute"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"routes": [{"match": "Host(`*.example.com.`)"}]},
		},
	},
}

# dotted but a different domain - the dot strip must not fake a conflict
review_traefik_dot_other := {
	"review": {
		"kind": {"group": "traefik.io", "version": "v1alpha1", "kind": "IngressRoute"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"routes": [{"match": "Host(`notexample.com.`)"}]},
		},
	},
}

inventory_traefik_dot := {
	"namespace": {"tenant-a": {"traefik.io/v1alpha1": {"IngressRoute": {"ir-dot": {
		"metadata": {"name": "ir-dot", "namespace": "tenant-a"},
		"spec": {"routes": [{"match": "Host(`app.example.com.`)"}]},
	}}}}},
}

# dotted claim collides with every kind and with a dotted inventory,
# wildcard in FQDN form collides through the suffix branch too
test_traefik_trailing_dot_vs_ingress_rejected if {
	res := violation with input as review_traefik_trailing_dot with data.inventory as inventory_ingress
	count(res) == 1
}

test_traefik_trailing_dot_vs_gateway_rejected if {
	res := violation with input as review_traefik_trailing_dot with data.inventory as inventory_gateway
	count(res) == 1
}

test_traefik_trailing_dot_vs_httproute_rejected if {
	res := violation with input as review_traefik_trailing_dot with data.inventory as inventory_httproute
	count(res) == 1
}

test_traefik_trailing_dot_vs_traefik_dot_rejected if {
	res := violation with input as review_traefik_trailing_dot with data.inventory as inventory_traefik_dot
	count(res) == 1
}

test_ingress_vs_traefik_dot_inventory_rejected if {
	res := violation with input as review_ingress with data.inventory as inventory_traefik_dot
	count(res) == 1
}

test_traefik_wildcard_dot_vs_ingress_rejected if {
	res := violation with input as review_traefik_wildcard_dot with data.inventory as inventory_ingress
	count(res) == 1
}

test_traefik_dot_other_host_vs_base_allowed if {
	res := violation with input as review_traefik_dot_other with data.inventory as inventory_ingress_base
	count(res) == 0
}

# =============================================================================
# SECTION 12: TESTS - HOST CLAIM REQUIRED (catch-all protection)
# Hostless sub-objects serve every domain while staying invisible to the
# conflict detection - denied for every kind regardless of namespace/Rancher
# project. Multiple host claims per resource stay allowed.
# =============================================================================

# --- Ingress ---
review_ingress_no_host := {
	"review": {
		"kind": {"group": "networking.k8s.io", "version": "v1", "kind": "Ingress"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"rules": [{"http": {"paths": [{"path": "/"}]}}]},
		},
	},
}

review_ingress_mixed_host := {
	"review": {
		"kind": {"group": "networking.k8s.io", "version": "v1", "kind": "Ingress"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"rules": [
				{"host": "app.example.com", "http": {"paths": [{"path": "/"}]}},
				{"http": {"paths": [{"path": "/"}]}},
			]},
		},
	},
}

review_ingress_empty_rules := {
	"review": {
		"kind": {"group": "networking.k8s.io", "version": "v1", "kind": "Ingress"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"rules": []},
		},
	},
}

review_ingress_two_hosts := {
	"review": {
		"kind": {"group": "networking.k8s.io", "version": "v1", "kind": "Ingress"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"rules": [
				{"host": "app.example.com", "http": {"paths": [{"path": "/"}]}},
				{"host": "web.example.com", "http": {"paths": [{"path": "/"}]}},
			]},
		},
	},
}

# --- Gateway ---
review_gateway_no_host := {
	"review": {
		"kind": {"group": "gateway.networking.k8s.io", "version": "v1", "kind": "Gateway"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"gatewayClassName": "nginx", "listeners": [
				{"name": "http", "port": 80, "protocol": "HTTP"},
			]},
		},
	},
}

review_gateway_mixed_hosts := {
	"review": {
		"kind": {"group": "gateway.networking.k8s.io", "version": "v1", "kind": "Gateway"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"gatewayClassName": "nginx", "listeners": [
				{"name": "http", "port": 80, "protocol": "HTTP", "hostname": "app.example.com"},
				{"name": "wild", "port": 8080, "protocol": "HTTP"},
			]},
		},
	},
}

review_gateway_empty_listeners := {
	"review": {
		"kind": {"group": "gateway.networking.k8s.io", "version": "v1", "kind": "Gateway"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"gatewayClassName": "nginx", "listeners": []},
		},
	},
}

# --- HTTPRoute ---
review_httproute_no_hostnames := {
	"review": {
		"kind": {"group": "gateway.networking.k8s.io", "version": "v1", "kind": "HTTPRoute"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"rules": [{"matches": [{"path": {"type": "PathPrefix", "value": "/"}}]}]},
		},
	},
}

review_httproute_empty_hostnames := {
	"review": {
		"kind": {"group": "gateway.networking.k8s.io", "version": "v1", "kind": "HTTPRoute"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {
				"hostnames": [],
				"rules": [{"matches": [{"path": {"type": "PathPrefix", "value": "/"}}]}],
			},
		},
	},
}

# --- IngressRoute ---
review_traefik_no_host := {
	"review": {
		"kind": {"group": "traefik.io", "version": "v1alpha1", "kind": "IngressRoute"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"routes": [{"match": "PathPrefix(`/`)"}]},
		},
	},
}

review_traefik_mixed_hosts := {
	"review": {
		"kind": {"group": "traefik.io", "version": "v1alpha1", "kind": "IngressRoute"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"routes": [
				{"match": "Host(`app.example.com`)"},
				{"match": "PathPrefix(`/`)"},
			]},
		},
	},
}

review_traefik_empty_routes := {
	"review": {
		"kind": {"group": "traefik.io", "version": "v1alpha1", "kind": "IngressRoute"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"routes": []},
		},
	},
}

# --- Hostless INVENTORY objects (created before the policy rollout) ---
# Option A denies hostless INPUT; such objects must still conflict with
# nothing (that would be option B - "no host claims everything")
inventory_ingress_hostless := {
	"namespace": {"tenant-a": {"networking.k8s.io/v1": {"Ingress": {"ing-hostless": {
		"metadata": {"name": "ing-hostless", "namespace": "tenant-a"},
		"spec": {"rules": [{"http": {"paths": [{"path": "/"}]}}]},
	}}}}},
}

inventory_traefik_hostless := {
	"namespace": {"tenant-a": {"traefik.io/v1alpha1": {"IngressRoute": {"ir-hostless": {
		"metadata": {"name": "ir-hostless", "namespace": "tenant-a"},
		"spec": {"routes": [{"match": "PathPrefix(`/`)"}]},
	}}}}},
}

# --- Denied for every kind, empty list included ---
test_ingress_no_host_rejected if {
	res := violation with input as review_ingress_no_host with data.inventory as {}
	count(res) == 1
}

test_ingress_mixed_host_rejected if {
	res := violation with input as review_ingress_mixed_host with data.inventory as {}
	count(res) == 1
}

test_ingress_empty_rules_rejected if {
	res := violation with input as review_ingress_empty_rules with data.inventory as {}
	count(res) == 1
}

test_gateway_no_host_rejected if {
	res := violation with input as review_gateway_no_host with data.inventory as {}
	count(res) == 1
}

test_gateway_mixed_hosts_rejected if {
	res := violation with input as review_gateway_mixed_hosts with data.inventory as {}
	count(res) == 1
}

test_gateway_empty_listeners_rejected if {
	res := violation with input as review_gateway_empty_listeners with data.inventory as {}
	count(res) == 1
}

test_httproute_no_hostnames_rejected if {
	res := violation with input as review_httproute_no_hostnames with data.inventory as {}
	count(res) == 1
}

test_httproute_empty_hostnames_rejected if {
	res := violation with input as review_httproute_empty_hostnames with data.inventory as {}
	count(res) == 1
}

test_traefik_no_host_rejected if {
	res := violation with input as review_traefik_no_host with data.inventory as {}
	count(res) == 1
}

test_traefik_mixed_hosts_rejected if {
	res := violation with input as review_traefik_mixed_hosts with data.inventory as {}
	count(res) == 1
}

test_traefik_empty_routes_rejected if {
	res := violation with input as review_traefik_empty_routes with data.inventory as {}
	count(res) == 1
}

# --- Denied regardless of Rancher project ---
test_ingress_no_host_rejected_in_project if {
	res := violation with input as review_ingress_no_host with data.inventory as inventory_project_same
	count(res) == 1
}

# --- Multiple host claims stay allowed ---
test_ingress_multi_host_allowed if {
	res := violation with input as review_ingress_two_hosts with data.inventory as {}
	count(res) == 0
}

# --- Hostless inventory objects conflict with nothing (A, not B) ---
test_ingress_vs_hostless_inventory_allowed if {
	res := violation with input as review_ingress with data.inventory as inventory_ingress_hostless
	count(res) == 0
}

test_traefik_vs_hostless_inventory_allowed if {
	res := violation with input as review_traefik_simple with data.inventory as inventory_traefik_hostless
	count(res) == 0
}

# =============================================================================
# SECTION 13: TESTS - TRAEFIK ROUTER RULE ANNOTATIONS (Ingress)
# router.rule/matchrule annotations replace the whole host-derived Traefik
# routing rule; the hosts they name are invisible to spec.rules[].host, so
# the annotations are denied outright (v2 + v3 prefix, legacy spelling, any
# value including empty). Annotations that carry no rule stay allowed.
# =============================================================================

review_ingress_router_rule(v2_prefix, key, value) := {
	"review": {
		"kind": {"group": "networking.k8s.io", "version": "v1", "kind": "Ingress"},
		"object": {
			"metadata": {
				"namespace": "default", "name": "test",
				"annotations": {concat("", [v2_prefix, key]): value},
			},
			"spec": {"rules": [{"host": "app.example.com", "http": {"paths": [{"path": "/"}]}}]},
		},
	},
}

review_ingress_router_rule_annotation := review_ingress_router_rule("traefik.ingress.kubernetes.io/", "router.rule", "Host(`anno.example.com`)")

review_ingress_matchrule_annotation := review_ingress_router_rule("traefik.ingress.kubernetes.io/", "router.matchrule", "Host(`anno.example.com`)")

review_ingress_v3_router_rule_annotation := review_ingress_router_rule("traefik.io/", "router.rule", "Host(`anno.example.com`)")

review_ingress_empty_router_rule_annotation := review_ingress_router_rule("traefik.ingress.kubernetes.io/", "router.rule", "")

# two rule annotations = two violations
review_ingress_both_rule_annotations := {
	"review": {
		"kind": {"group": "networking.k8s.io", "version": "v1", "kind": "Ingress"},
		"object": {
			"metadata": {
				"namespace": "default", "name": "test",
				"annotations": {
					"traefik.ingress.kubernetes.io/router.rule": "Host(`anno.example.com`)",
					"traefik.io/router.matchrule": "Host(`anno2.example.com`)",
				},
			},
			"spec": {"rules": [{"host": "app.example.com", "http": {"paths": [{"path": "/"}]}}]},
		},
	},
}

# Traefik annotations without a routing rule stay fine
review_ingress_harmless_annotations := {
	"review": {
		"kind": {"group": "networking.k8s.io", "version": "v1", "kind": "Ingress"},
		"object": {
			"metadata": {
				"namespace": "default", "name": "test",
				"annotations": {
					"traefik.ingress.kubernetes.io/router.tls": "true",
					"traefik.io/rule.stripping": "/api",
					"kubernetes.io/ingress.class": "traefik",
				},
			},
			"spec": {"rules": [{"host": "app.example.com", "http": {"paths": [{"path": "/"}]}}]},
		},
	},
}

test_ingress_router_rule_annotation_rejected if {
	res := violation with input as review_ingress_router_rule_annotation with data.inventory as {}
	count(res) == 1
}

test_ingress_matchrule_annotation_rejected if {
	res := violation with input as review_ingress_matchrule_annotation with data.inventory as {}
	count(res) == 1
}

test_ingress_v3_router_rule_annotation_rejected if {
	res := violation with input as review_ingress_v3_router_rule_annotation with data.inventory as {}
	count(res) == 1
}

test_ingress_empty_router_rule_annotation_rejected if {
	res := violation with input as review_ingress_empty_router_rule_annotation with data.inventory as {}
	count(res) == 1
}

test_ingress_both_rule_annotations_rejected if {
	res := violation with input as review_ingress_both_rule_annotations with data.inventory as {}
	count(res) == 2
}

test_ingress_harmless_annotations_allowed if {
	res := violation with input as review_ingress_harmless_annotations with data.inventory as {}
	count(res) == 0
}

# =============================================================================
# SECTION 14: TESTS - API VERSION INDEPENDENCE
# The policy identifies kinds by group + kind only: while a CRD serves
# several versions (upgrade windows, Gateway API v1beta1 next to v1) a write
# through any of them is a valid write and must be reviewed. Unserved versions
# never reach admission, so an unpinned check cannot let fiction through.
# Only group + kind stay pinned - a foreign group must still be ignored.
# =============================================================================

# --- Reviews arriving through a non-default version ---
review_traefik_v1 := {
	"review": {
		"kind": {"group": "traefik.io", "version": "v1", "kind": "IngressRoute"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"routes": [{"match": "Host(`app.example.com`)"}]},
		},
	},
}

review_gateway_v1beta1 := {
	"review": {
		"kind": {"group": "gateway.networking.k8s.io", "version": "v1beta1", "kind": "Gateway"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"listeners": [{"hostname": "app.example.com"}]},
		},
	},
}

review_httproute_v1beta1 := {
	"review": {
		"kind": {"group": "gateway.networking.k8s.io", "version": "v1beta1", "kind": "HTTPRoute"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"hostnames": ["app.example.com"], "rules": [{"matches": [{"path": {"value": "/"}}]}]},
		},
	},
}

# --- Inventories stored under a non-default version ---
inventory_traefik_v1 := {
	"namespace": {"tenant-a": {"traefik.io/v1": {"IngressRoute": {"ir-v1": {
		"metadata": {"name": "ir-v1", "namespace": "tenant-a"},
		"spec": {"routes": [{"match": "Host(`app.example.com`)"}]},
	}}}}},
}

inventory_gateway_v1beta1 := {
	"namespace": {"tenant-a": {"gateway.networking.k8s.io/v1beta1": {"Gateway": {"gw-beta": {
		"metadata": {"name": "gw-beta", "namespace": "tenant-a"},
		"spec": {"listeners": [{"hostname": "app.example.com"}]},
	}}}}},
}

inventory_httproute_v1beta1 := {
	"namespace": {"tenant-a": {"gateway.networking.k8s.io/v1beta1": {"HTTPRoute": {"hr-beta": {
		"metadata": {"name": "hr-beta", "namespace": "tenant-a"},
		"spec": {"hostnames": ["app.example.com"], "rules": [{"matches": [{"path": {"value": "/"}}]}]},
	}}}}},
}

# --- Guard: kind detection stays pinned to group + kind ---
review_gateway_foreign_group := {
	"review": {
		"kind": {"group": "gateway.networking.example.io", "version": "v1", "kind": "Gateway"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"listeners": [{"hostname": "app.example.com"}]},
		},
	},
}

# review through a newer/older version still conflicts (input side unpinned)
test_traefik_v1_review_conflicts if {
	res := violation with input as review_traefik_v1 with data.inventory as inventory_traefik
	count(res) == 1
}

test_gateway_v1beta1_review_conflicts if {
	res := violation with input as review_gateway_v1beta1 with data.inventory as inventory_ingress
	count(res) == 1
}

test_httproute_v1beta1_review_conflicts if {
	res := violation with input as review_httproute_v1beta1 with data.inventory as inventory_ingress
	count(res) == 1
}

# inventory stored under another version still conflicts (inventory side)
test_ingress_vs_traefik_v1_inventory_conflicts if {
	res := violation with input as review_ingress with data.inventory as inventory_traefik_v1
	count(res) == 1
}

test_traefik_v1alpha1_vs_traefik_v1_inventory_conflicts if {
	res := violation with input as review_traefik_simple with data.inventory as inventory_traefik_v1
	count(res) == 1
}

test_ingress_vs_gateway_v1beta1_inventory_conflicts if {
	res := violation with input as review_ingress with data.inventory as inventory_gateway_v1beta1
	count(res) == 1
}

test_ingress_vs_httproute_v1beta1_inventory_conflicts if {
	res := violation with input as review_ingress with data.inventory as inventory_httproute_v1beta1
	count(res) == 1
}

# the same object listed under two declared versions yields one violation
# (identical messages deduplicate in the violation set) - what the inventory
# looks like after a CRD upgrade when contextAwareResources lists both
test_ingress_vs_traefik_both_versions_inventory_one_violation if {
	res := violation with input as review_ingress with data.inventory as {
		"namespace": {"tenant-a": {
			"traefik.io/v1alpha1": inventory_traefik["namespace"]["tenant-a"]["traefik.io/v1alpha1"],
			"traefik.io/v1": inventory_traefik_v1["namespace"]["tenant-a"]["traefik.io/v1"],
		}},
	}
	count(res) == 1
}

test_foreign_group_gateway_ignored if {
	res := violation with input as review_gateway_foreign_group with data.inventory as inventory_ingress
	count(res) == 0
}

# =============================================================================
# SECTION 15: TESTS - NESTED WILDCARDS
# "*.sub.example.com" claims a whole branch of the domain "*.example.com"
# covers - the multi-level "safer" stance applied to wildcard-vs-wildcard
# pairs (the literal case sub.app.example.com vs *.example.com is denied
# already). Disjoint branches and lookalike suffixes must stay allowed.
# =============================================================================

inventory_ingress_wild_nested := {
	"namespace": {"tenant-a": {"networking.k8s.io/v1": {"Ingress": {"ing-wc-nest": {
		"metadata": {"name": "ing-wc-nest", "namespace": "tenant-a"},
		"spec": {"rules": [{"host": "*.sub.example.com", "http": {"paths": [{"path": "/"}]}}]},
	}}}}},
}

inventory_ingress_wild_lookalike := {
	"namespace": {"tenant-a": {"networking.k8s.io/v1": {"Ingress": {"ing-wc-look": {
		"metadata": {"name": "ing-wc-look", "namespace": "tenant-a"},
		"spec": {"rules": [{"host": "*.notexample.com", "http": {"paths": [{"path": "/"}]}}]},
	}}}}},
}

review_ingress_wild_nested := {
	"review": {
		"kind": {"group": "networking.k8s.io", "version": "v1", "kind": "Ingress"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"rules": [{"host": "*.sub.example.com", "http": {"paths": [{"path": "/"}]}}]},
		},
	},
}

review_ingress_wild_deep := {
	"review": {
		"kind": {"group": "networking.k8s.io", "version": "v1", "kind": "Ingress"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"rules": [{"host": "*.x.y.example.com", "http": {"paths": [{"path": "/"}]}}]},
		},
	},
}

review_ingress_wild_disjoint := {
	"review": {
		"kind": {"group": "networking.k8s.io", "version": "v1", "kind": "Ingress"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"rules": [{"host": "*.bar.example.com", "http": {"paths": [{"path": "/"}]}}]},
		},
	},
}

review_ingress_wild_nested_same_ns := {
	"review": {
		"kind": {"group": "networking.k8s.io", "version": "v1", "kind": "Ingress"},
		"object": {
			"metadata": {"namespace": "tenant-a", "name": "test"},
			"spec": {"rules": [{"host": "*.sub.example.com", "http": {"paths": [{"path": "/"}]}}]},
		},
	},
}

review_traefik_wild_nested := {
	"review": {
		"kind": {"group": "traefik.io", "version": "v1alpha1", "kind": "IngressRoute"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"routes": [{"match": "Host(`*.sub.example.com`)"}]},
		},
	},
}

# nesting is detected in both directions and on both sides of the pair
test_wild_nested_review_vs_wild_inventory_rejected if {
	res := violation with input as review_ingress_wild_nested with data.inventory as inventory_ingress_wildcard
	count(res) == 1
}

test_wild_review_vs_wild_nested_inventory_rejected if {
	res := violation with input as review_ingress_wildcard with data.inventory as inventory_ingress_wild_nested
	count(res) == 1
}

test_traefik_wild_nested_pair_rejected if {
	res := violation with input as review_traefik_wild_nested with data.inventory as inventory_traefik_wildcard
	count(res) == 1
}

# arbitrarily deep nesting still falls inside the outer wildcard
test_wild_deep_nested_review_rejected if {
	res := violation with input as review_ingress_wild_deep with data.inventory as inventory_ingress_wildcard
	count(res) == 1
}

# guards: disjoint branches and a lookalike suffix must NOT conflict
test_wild_disjoint_branches_allowed if {
	res := violation with input as review_ingress_wild_disjoint with data.inventory as inventory_ingress_foo_wildcard
	count(res) == 0
}

test_wild_lookalike_suffix_allowed if {
	res := violation with input as review_ingress_wildcard with data.inventory as inventory_ingress_wild_lookalike
	count(res) == 0
}

# same namespace (implicit project) still forgives the nested pair
test_wild_nested_same_namespace_allowed if {
	res := violation with input as review_ingress_wild_nested_same_ns with data.inventory as inventory_ingress_wildcard
	count(res) == 0
}

# =============================================================================
# SECTION 16: TESTS - DOUBLE WILDCARD "**" (Traefik v3 syntax) DENIED
# Host(`**.example.com`) matches one or more labels below the domain - a
# multi-label claim no other kind can express (the API rejects the form on
# their host fields). It is rejected as a capability, like the regex matchers:
# unconditionally, no namespace/project skip, whatever it overlaps with.
# =============================================================================

review_traefik_doublewild := {
	"review": {
		"kind": {"group": "traefik.io", "version": "v1alpha1", "kind": "IngressRoute"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"routes": [{"match": "Host(`**.example.com`)"}]},
		},
	},
}

review_traefik_doublewild_multi := {
	"review": {
		"kind": {"group": "traefik.io", "version": "v1alpha1", "kind": "IngressRoute"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"routes": [{"match": "Host(`web.example.com`) || Host(`**.example.com`)"}]},
		},
	},
}

# the claim sits in the SAME namespace as the outer single wildcard it would
# nest into - a conflict would be skipped here, the capability denial is not
review_traefik_doublewild_same_ns := {
	"review": {
		"kind": {"group": "traefik.io", "version": "v1alpha1", "kind": "IngressRoute"},
		"object": {
			"metadata": {"namespace": "tenant-a", "name": "test"},
			"spec": {"routes": [{"match": "Host(`**.example.com`)"}]},
		},
	},
}

# --- denied even with an empty inventory (nothing to conflict with) ---
test_doublewild_denied_empty_inventory if {
	res := violation with input as review_traefik_doublewild with data.inventory as {}
	count(res) == 1
}

test_doublewild_denied_multi_host if {
	res := violation with input as review_traefik_doublewild_multi with data.inventory as {}
	count(res) == 1
}

test_doublewild_same_namespace_still_denied if {
	res := violation with input as review_traefik_doublewild_same_ns with data.inventory as inventory_ingress_wildcard
	count(res) == 1
}

test_doublewild_message_names_the_form if {
	res := violation with input as review_traefik_doublewild with data.inventory as {}
	some v in res
	contains(v.msg, "double wildcard")
}

# --- guard: the single-label wildcard stays the allowed wildcard form ---
test_single_wildcard_still_allowed if {
	res := violation with input as review_traefik_wildcard with data.inventory as {}
	count(res) == 0
}

# --- bare wildcard Host(`*`): documented catch-all matching EVERY request ---
# It extracts as a host claim (so the host-required rule passes) and overlaps
# with nothing (so the conflict rules pass) - only the capability denial sees
# it; denied in the same family as the double wildcard above.

review_traefik_barestar := {
	"review": {
		"kind": {"group": "traefik.io", "version": "v1alpha1", "kind": "IngressRoute"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"routes": [{"match": "Host(`*`)"}]},
		},
	},
}

review_traefik_barestar_multi := {
	"review": {
		"kind": {"group": "traefik.io", "version": "v1alpha1", "kind": "IngressRoute"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"routes": [{"match": "Host(`web.example.com`) || Host(`*`)"}]},
		},
	},
}

test_barestar_denied_empty_inventory if {
	res := violation with input as review_traefik_barestar with data.inventory as {}
	count(res) == 1
}

test_barestar_denied_multi_host if {
	res := violation with input as review_traefik_barestar_multi with data.inventory as {}
	count(res) == 1
}

test_barestar_message_names_the_form if {
	res := violation with input as review_traefik_barestar with data.inventory as {}
	some v in res
	contains(v.msg, "catch-all")
}

# guard: the "Host(`*`)" catch-all denial must not spill into "*" prefixes
# that are part of a legitimate single-label wildcard claim
test_wild_prefix_forms_not_barestar if {
	res := violation with input as review_traefik_wild_nested with data.inventory as {}
	count(res) == 0
}

# =============================================================================
# SECTION 17: TESTS - DELEGATED WILDCARD DOMAINS (settings: delegated_wildcards)
# A platform wildcard like *.dyn.cloud.example.com is a hand-out entrypoint,
# not an exclusive claim: when the settings delegate a domain, a conflict pair
# is skipped when ONE side is exactly "*.<delegated>" and the two hosts differ
# (the wildcard itself is never handed out). Both directions are required:
# users add subdomains under the running wildcard, and the platform re-creates
# its wildcard over the already handed-out subdomains. User-vs-user conflicts
# inside the delegated domain, nested wildcards conflicting with ANOTHER user,
# and every undelegated domain stay denied; without the setting the old
# deny-everything stance is unchanged.
# =============================================================================

params_delegated := {"parameters": {"delegated_wildcards": ["dyn.cloud.example.com"]}}

# settings arrive next to "review" in the input object
delegated(review) := merged if {
	merged := object.union(review, params_delegated)
}

delegated_with(review, domains) := merged if {
	merged := object.union(review, {"parameters": {"delegated_wildcards": domains}})
}

# --- the platform wildcard (inventory side) ---
inventory_gateway_delegated_wildcard := {
	"namespace": {"tenant-a": {"gateway.networking.k8s.io/v1": {"Gateway": {"gw-dyn": {
		"metadata": {"name": "gw-dyn", "namespace": "tenant-a"},
		"spec": {"listeners": [{"hostname": "*.dyn.cloud.example.com"}]},
	}}}}},
}

# a nested wildcard of the delegated domain - it is NOT the delegated one
inventory_gateway_delegated_branch := {
	"namespace": {"tenant-a": {"gateway.networking.k8s.io/v1": {"Gateway": {"gw-dyn-sub": {
		"metadata": {"name": "gw-dyn-sub", "namespace": "tenant-a"},
		"spec": {"listeners": [{"hostname": "*.sub.dyn.cloud.example.com"}]},
	}}}}},
}

inventory_ingress_delegated_user := {
	"namespace": {"tenant-a": {"networking.k8s.io/v1": {"Ingress": {"ing-dyn-user": {
		"metadata": {"name": "ing-dyn-user", "namespace": "tenant-a"},
		"spec": {"rules": [{"host": "aaa.dyn.cloud.example.com", "http": {"paths": [{"path": "/"}]}}]},
	}}}}},
}

# --- user claims inside the delegated domain (review side) ---
review_ingress_deleg_sub := {
	"review": {
		"kind": {"group": "networking.k8s.io", "version": "v1", "kind": "Ingress"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"rules": [{"host": "app.dyn.cloud.example.com", "http": {"paths": [{"path": "/"}]}}]},
		},
	},
}

review_ingress_deleg_multilabel := {
	"review": {
		"kind": {"group": "networking.k8s.io", "version": "v1", "kind": "Ingress"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"rules": [{"host": "a.b.dyn.cloud.example.com", "http": {"paths": [{"path": "/"}]}}]},
		},
	},
}

review_ingress_deleg_reclaim := {
	"review": {
		"kind": {"group": "networking.k8s.io", "version": "v1", "kind": "Ingress"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"rules": [{"host": "*.dyn.cloud.example.com", "http": {"paths": [{"path": "/"}]}}]},
		},
	},
}

review_ingress_deleg_user := {
	"review": {
		"kind": {"group": "networking.k8s.io", "version": "v1", "kind": "Ingress"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"rules": [{"host": "aaa.dyn.cloud.example.com", "http": {"paths": [{"path": "/"}]}}]},
		},
	},
}

review_ingress_deleg_sub_sub := {
	"review": {
		"kind": {"group": "networking.k8s.io", "version": "v1", "kind": "Ingress"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"rules": [{"host": "app.sub.dyn.cloud.example.com", "http": {"paths": [{"path": "/"}]}}]},
		},
	},
}

# the platform re-creating its own wildcard while subdomains are live
review_gateway_deleg_recreate := {
	"review": {
		"kind": {"group": "gateway.networking.k8s.io", "version": "v1", "kind": "Gateway"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"listeners": [{"hostname": "*.dyn.cloud.example.com"}]},
		},
	},
}

review_traefik_deleg_nested := {
	"review": {
		"kind": {"group": "traefik.io", "version": "v1alpha1", "kind": "IngressRoute"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"routes": [{"match": "Host(`*.app.dyn.cloud.example.com`)"}]},
		},
	},
}

review_httproute_deleg_sub := {
	"review": {
		"kind": {"group": "gateway.networking.k8s.io", "version": "v1", "kind": "HTTPRoute"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"hostnames": ["app.dyn.cloud.example.com"]},
		},
	},
}

# --- delegated: the wildcard side forgives every subdomain variant ---
test_delegated_subdomain_allowed if {
	inp := delegated(review_ingress_deleg_sub)
	res := violation with input as inp with data.inventory as inventory_gateway_delegated_wildcard
	count(res) == 0
}

test_delegated_multilabel_allowed if {
	inp := delegated(review_ingress_deleg_multilabel)
	res := violation with input as inp with data.inventory as inventory_gateway_delegated_wildcard
	count(res) == 0
}

test_delegated_nested_wildcard_allowed if {
	inp := delegated(review_traefik_deleg_nested)
	res := violation with input as inp with data.inventory as inventory_gateway_delegated_wildcard
	count(res) == 0
}

# the exemption is host-based, not kind-based - HTTPRoute vs the platform Gateway
test_delegated_httproute_allowed if {
	inp := delegated(review_httproute_deleg_sub)
	res := violation with input as inp with data.inventory as inventory_gateway_delegated_wildcard
	count(res) == 0
}

# both directions: the platform re-creates its wildcard over a live subdomain
test_delegated_wildcard_recreate_allowed if {
	inp := delegated(review_gateway_deleg_recreate)
	res := violation with input as inp with data.inventory as inventory_ingress_delegated_user
	count(res) == 0
}

# settings are normalized like every other host (case, trailing dot)
test_delegated_settings_normalized if {
	inp := delegated_with(review_ingress_deleg_sub, ["dyn.cloud.example.com."])
	res := violation with input as inp with data.inventory as inventory_gateway_delegated_wildcard
	count(res) == 0
}

# --- guards: the delegation stops at the wildcard's subdomains ---
# reclaiming the delegated wildcard itself stays a conflict...
test_delegated_wildcard_reclaim_denied if {
	inp := delegated(review_ingress_deleg_reclaim)
	res := violation with input as inp with data.inventory as inventory_gateway_delegated_wildcard
	count(res) == 1
}

# ...user-vs-user inside the delegated domain stays a conflict (each side is
# individually exempt from the platform wildcard, not from each other)...
test_delegated_user_user_denied if {
	inp := delegated(review_ingress_deleg_user)
	res := violation with input as inp with data.inventory as inventory_ingress_delegated_user
	count(res) == 1
}

# ...a nested wildcard is delegated only against the DELEGATED wildcard, not
# against another user's claim inside it...
test_delegated_branch_not_delegated if {
	inp := delegated(review_ingress_deleg_sub_sub)
	res := violation with input as inp with data.inventory as inventory_gateway_delegated_branch
	count(res) == 1
}

# ...and undelegated domains are untouched by the setting
test_delegated_other_domain_still_denied if {
	inp := delegated(review_ingress)
	res := violation with input as inp with data.inventory as inventory_gateway_wildcard
	count(res) == 1
}

# without a delegation the old deny-everything stance is unchanged...
test_delegated_empty_settings_denies if {
	inp := delegated_with(review_ingress_deleg_sub, [])
	res := violation with input as inp with data.inventory as inventory_gateway_delegated_wildcard
	count(res) == 1
}

# ...likewise when the policy ships with no settings object at all
test_delegated_no_parameters_denies if {
	res := violation with input as review_ingress_deleg_sub with data.inventory as inventory_gateway_delegated_wildcard
	count(res) == 1
}

# --- one-character subdomains are never handed out ---
# Traefik derives a router's default priority from the rule length, so a host
# like a.dyn.cloud.example.com has exactly the same length as the delegated
# wildcard *.dyn.cloud.example.com and would TIE with it. Such a host keeps
# conflicting with the wildcard - in both directions (a one-char subdomain
# live under the wildcard blocks the platform from re-creating it over it).
inventory_ingress_delegated_onechar := {
	"namespace": {"tenant-a": {"networking.k8s.io/v1": {"Ingress": {"ing-dyn-onechar": {
		"metadata": {"name": "ing-dyn-onechar", "namespace": "tenant-a"},
		"spec": {"rules": [{"host": "a.dyn.cloud.example.com", "http": {"paths": [{"path": "/"}]}}]},
	}}}}},
}

review_ingress_deleg_onechar := {
	"review": {
		"kind": {"group": "networking.k8s.io", "version": "v1", "kind": "Ingress"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"rules": [{"host": "a.dyn.cloud.example.com", "http": {"paths": [{"path": "/"}]}}]},
		},
	},
}

review_ingress_deleg_twochar := {
	"review": {
		"kind": {"group": "networking.k8s.io", "version": "v1", "kind": "Ingress"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"rules": [{"host": "ab.dyn.cloud.example.com", "http": {"paths": [{"path": "/"}]}}]},
		},
	},
}

review_traefik_deleg_onechar_branch := {
	"review": {
		"kind": {"group": "traefik.io", "version": "v1alpha1", "kind": "IngressRoute"},
		"object": {
			"metadata": {"namespace": "default", "name": "test"},
			"spec": {"routes": [{"match": "Host(`*.a.dyn.cloud.example.com`)"}]},
		},
	},
}

# a one-char host under the delegated wildcard is not exempt from it...
test_delegated_onechar_denied if {
	inp := delegated(review_ingress_deleg_onechar)
	res := violation with input as inp with data.inventory as inventory_gateway_delegated_wildcard
	count(res) == 1
}

# ...and the other direction: the wildcard may not be re-created over a live
# one-char subdomain (the priority tie would come back with it)
test_delegated_onechar_recreate_denied if {
	inp := delegated(review_gateway_deleg_recreate)
	res := violation with input as inp with data.inventory as inventory_ingress_delegated_onechar
	count(res) == 1
}

# guards: only the exact one-character host ties with the wildcard -
# a two-character host (longer rule, strictly higher priority) stays handed out...
test_delegated_twochar_subdomain_allowed if {
	inp := delegated(review_ingress_deleg_twochar)
	res := violation with input as inp with data.inventory as inventory_gateway_delegated_wildcard
	count(res) == 0
}

# ...and a nested wildcard below a one-char label is longer than the delegated
# wildcard and matches hosts the wildcard never matches - still delegated
test_delegated_onechar_branch_allowed if {
	inp := delegated(review_traefik_deleg_onechar_branch)
	res := violation with input as inp with data.inventory as inventory_gateway_delegated_wildcard
	count(res) == 0
}
