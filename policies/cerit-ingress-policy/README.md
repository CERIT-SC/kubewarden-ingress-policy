# cerit-ingress-policy Policy

This policy prevents the creation of Ingress, Gateway, HTTPRoute, and Traefik IngressRoute resources that have host rules conflicting with existing routing resources in **other namespaces**. Namespaces belonging to the same [Rancher project](#rancher-project-grouping) are treated as a single namespace.

In addition, it rejects regex-based routing matchers, which could otherwise slip through the conflict detection unseen (see [Matcher Whitelist](#matcher-whitelist-no-regex-matchers)).

**This policy is designed for the Multi-tenancy Kubernetes clusters.**

**Features:**
- Detects exact hostname conflicts across all namespaces
- Supports wildcard hostname matching (e.g., `*.example.com` conflicts with `app.example.com`)
- URL paths are **not evaluated** - a conflicting host is denied regardless of the paths (or `PathPrefix`es) used
- Cross-resource type conflict detection (e.g., Ingress vs Gateway, IngressRoute vs HTTPRoute)
- **Allows conflicts within the same namespace** - namespace administrators manage their own resources
- **Allows conflicts across namespaces of the same Rancher project** - the project membership is read from the `field.cattle.io/projectId` namespace label
- Regex matchers are rejected - Traefik match expressions may use only the `Host`, `Path` and `PathPrefix` whitelist, HTTPRoute must not use the `RegularExpression` path match type
- The Traefik v3 syntax wildcard host (`**.example.com`, one-or-more labels) is rejected - no other kind can even spell a multi-label wildcard claim
- The bare wildcard `Host(`*`)` is rejected - Traefik treats it as a catch-all matching every request; it reads as a host claim yet conflicts with nothing
- Traefik `router.rule`/`router.matchrule` annotations on Ingress are rejected - they replace the routing rule with hosts the policy cannot see
- **Every rule/listener/route must claim a host** - hostless (catch-all) claims serve every domain while staying invisible to the conflict detection and are denied for all kinds, regardless of namespace or Rancher project
- Platform wildcards used to hand subdomains out (e.g. `*.dyn.cloud.example.com`) can be [delegated by settings](#settings) - subdomains under them are then free for users, while the wildcard itself and user-vs-user conflicts stay protected

> [!WARNING]
> Although asterisk acts as wildcard for **only one level** of a domain name, the policy **detects conflicts even for multi-level** subdomains. E.g.:
>
> `*.example.com` **does** overlap with `app.example.com`, but **doesn't** overlap with `sub.app.example.com`. However this policy detects this case as conflict too.
>
> The same applies to **nested wildcards**: `*.example.com` conflicts with `*.sub.example.com`, which claims a whole branch of the domain the outer wildcard was given for. Wildcards of **disjoint branches** (`*.foo.example.com` vs `*.bar.example.com`) share no claim and stay allowed.
>
> This is intentional to prevent potential overly complex settings across multiple namespaces.

## Supported Resources

| Kind | API Group | Currently served version |
|------|-----------|--------------------------|
| Ingress | networking.k8s.io | v1 |
| Gateway | gateway.networking.k8s.io | v1 |
| HTTPRoute | gateway.networking.k8s.io | v1 |
| IngressRoute | traefik.io | v1alpha1 |

Kinds are recognised by **group + kind only**, so **every API version the cluster serves** for these kinds is reviewed (the versions above are only what is served today). Pinning a version would silently stop reviewing a kind the moment a new version starts being served - a bypass that opens by itself during a CRD upgrade. When that happens, extend `contextAwareResources` and the policy-server RBAC with the new version; the policy image itself does not need to change.

## Settings

| Setting | Type | Default |
|---------|------|---------|
| `delegated_wildcards` | list of domain strings | empty (no delegation) |

A platform wildcard such as `*.dyn.cloud.example.com` can be a hand-out
entrypoint instead of an exclusive claim - users are meant to create their own
`app.dyn.cloud.example.com` under it. Listing the domain delegates it:

```yaml
settings:
  delegated_wildcards:
    - dyn.cloud.example.com
```

A conflicting pair is then skipped when **one side is exactly `*.<delegated>`
and the two hosts differ** - in either direction (the exemption is host-based,
not kind-based). What stays denied:

| Pair inside a delegated domain | Result |
|--------------------------------|--------|
| `app.dyn.cloud.example.com` vs `*.dyn.cloud.example.com` | Allowed (any host under the wildcard: literal, multi-label, nested `*.app.` wildcard) |
| `*.dyn.cloud.example.com` vs `*.dyn.cloud.example.com` | Denied - delegation hands out subdomains, never the wildcard itself |
| `aaa.dyn.cloud.example.com` vs `aaa.dyn.cloud.example.com` | Denied - users still conflict with each other |
| `app.sub.dyn.cloud.example.com` vs `*.sub.dyn.cloud.example.com` | Denied - only the literal `*.<delegated>` delegates, a nested wildcard does not |
| `a.dyn.cloud.example.com` vs `*.dyn.cloud.example.com` | Denied - Traefik's default router priority is the rule length, so a one-character host ties with the wildcard; one-char subdomains are never handed out (both directions - a live one blocks the platform's own wildcard re-creation) |

The delegation overrides namespace **and** Rancher project separation (that is
its purpose - the platform wildcard lives in its own project), it applies to
conflicts in both directions so the platform can re-create its own wildcard
over the already handed-out subdomains, and settings entries are normalized
like any other host (case, trailing dot). Without the setting (or with an
empty list) the deny-everything default is unchanged.

## Access to Kubernetes resources

Access has to be granted at deployment time by setting the `contextAwareResources`
attribute of the `ClusterAdmissionPolicy`.

Context aware policies cannot be deployed using the `AdmissionPolicy`
custom resource.

Besides the routing kinds, the policy also reads `Namespace` objects (cluster-scoped)
to resolve the [Rancher project](#rancher-project-grouping) of a namespace, so
`v1/Namespace` has to be listed in `contextAwareResources` and the policy-server
service account needs `get/list/watch` on `namespaces`.

The RBAC has to be in place **before** the `ClusterAdmissionPolicy` is applied -
policy-server starts watching the declared resources when the policy is registered
and a missing grant leaves it without the namespace inventory (the Rancher project
grouping then silently never applies). A sample `values.yaml` granting all the
permissions is in [`docs/example-ac-values.yaml`](../../docs/example-ac-values.yaml).

Refer to the [context aware documentation](https://docs.kubewarden.io/explanations/context-aware-policies)
for more details.

## Wildcard Hostname Matching

The policy supports wildcard hostnames with the following behavior:

| Incoming Host | Existing Host | Result |
|---------------|---------------|--------|
| `*.example.com` | `*.example.com` | Denied (identical) |
| `*.example.com` | `app.example.com` | Denied (overlap) |
| `*.example.com` | `example.com` | Allowed |
| `*.app.example.com` | `*.other.example.com` | Allowed (disjoint branches) |
| `*.example.com` | `*.sub.example.com` | Denied (nested branch of the same domain) |
| `*.example.com` | `app.sub.example.com` | Denied (no overlap, but safer) |

## Path Handling

**URL paths are not checked.** Only hostnames are compared - if the hosts conflict, the request is denied no matter what paths the resources use (see `cerit-cross-traefik` for the path-aware variant):

| Host 1 | Path 1 | Host 2 | Path 2 | Result |
|--------|--------|--------|--------|--------|
| `app.example.com` | `/`  | `app.example.com` | `/` | Denied |
| `app.example.com` | `/a` | `app.example.com` | `/b` | Denied |
| `app.example.com` | `/api` | `app.example.com` | `/web` | Denied |

## Matcher Whitelist (No Regex Matchers)

Conflict detection can only reason about **literal** hostnames - a regex-based matcher could match hosts that no comparison would ever see as conflicting. Therefore resources using regex matchers are denied at admission:

| Kind | Option | Result |
|------|--------|--------|
| IngressRoute | `Host()`, `Path()`, `PathPrefix()` match functions | Allowed (a `Host()` claim is still required in every route, see below) |
| IngressRoute | any other match function (`HostRegexp`, `PathRegexp`, `HeadersRegex`, ...) | Denied |
| IngressRoute | `Host()` with the double-wildcard prefix `**.` (Traefik v3 syntax to match multi-level subdomain) | Denied |
| IngressRoute | `Host(`*`)` - bare wildcard, Traefik's catch-all matching every request | Denied |
| HTTPRoute | path match type `Exact` or `PathPrefix` (default) | Allowed |
| HTTPRoute | path match type `RegularExpression` | Denied |
| Ingress | `traefik.io/router.rule`, `.../router.matchrule` and the `traefik.ingress.kubernetes.io/` prefix | Denied |

The host fields of the other kinds (`Ingress.spec.rules[].host`, `Gateway.spec.listeners[].hostname`, `HTTPRoute.spec.hostnames[]`) are validated by the API server as DNS names or wildcards, so a regex cannot be stored there.

The double wildcard `Host(`**.example.com`)` (Traefik v3 syntax) claims **one or more** labels below a domain - a multi-label coverage the policy denies even for plain hosts (see the warning at the top) and that the API validation of the other kinds does not let them spell at all. It is therefore denied as a capability rather than reasoned about, whatever it would or would not overlap with.

The bare wildcard `Host(`*`)` is denied for the mirror-image reason: Traefik documents `*` not as a subdomain wildcard but as a **catch-all matching every request**. As a mere string it passes the host-required rule (it reads as a claim) and every conflict check (it matches nothing literally) - it would squat all yet-unclaimed domains of the cluster invisibly, exactly what the [host claims protection](#host-claims-no-catch-alls) exists for.

The Traefik Ingress provider **replaces** the entire host-derived router rule with a `router.rule`/`router.matchrule` annotation - the hosts it names never appear in the spec and would stay invisible to the conflict detection, so the annotations are denied on presence alone (any value, including empty). Other Traefik annotations (TLS, middlewares, ...) are unaffected; a custom routing rule belongs into an IngressRoute, which the policy reads in full.

## Host Claims (No Catch-Alls)

A resource (or a single rule/listener/route of it) that claims **no host** matches every hostname at the proxy while the conflict detection has nothing to compare it against - it can squat all yet-unclaimed domains of the cluster undetected. Therefore every reviewed resource must name a host everywhere; multiple host claims per resource are fine:

| Kind | Denied when |
|------|-------------|
| Ingress | a `spec.rules[]` entry has no `host` (or the list is empty) |
| Gateway | a `spec.listeners[]` entry has no `hostname` (or the list is empty) |
| HTTPRoute | `spec.hostnames` is missing or empty |
| IngressRoute | a route's match expression contains no (extractable) `Host()` matcher |

Unlike conflicts, this denial is **unconditional** - same-namespace and Rancher project skips do not apply. Hostless objects created before the policy was deployed conflict with nothing (they are reported by background audit only).

## Same Namespace Behavior

**Conflicts within the same namespace are allowed.** This policy only detects conflicts across namespaces that do not share a [Rancher project](#rancher-project-grouping). Within a single namespace, it is the responsibility of the namespace administrator to manage resource conflicts.

| Scenario | Namespace | Result |
|----------|-----------|--------|
| `app.example.com` vs `app.example.com` | Different | Denied |
| `app.example.com` vs `app.example.com` | Same | Allowed |
| `*.example.com` vs `app.example.com` | Different | Denied |
| `*.example.com` vs `app.example.com` | Same | Allowed |

## Rancher Project Grouping

Rancher groups namespaces into projects and maintains the label `field.cattle.io/projectId` on every namespace object (the value has the form `<cluster-id>:<project-id>`, only its equality matters). When the incoming resource and the conflicting existing resource live in namespaces carrying the **same** label value, the conflict is skipped - namespaces of one Rancher project behave like a single namespace.

| Scenario | Result |
|----------|--------|
| Same namespace | Allowed |
| Different namespaces, same `field.cattle.io/projectId` | Allowed |
| Different namespaces, different projects | Denied |
| Any of the namespaces without the label | Denied (not grouped, its own project) |

The same-namespace rule is evaluated independently of the label, so on clusters without Rancher (or before the `Namespace` context-aware access is granted) the policy behaves exactly as a namespace-only policy.

## Traefik Match Expression Syntax

Traefik IngressRoute uses match expressions instead of structured fields. Only the `Host(...)` expressions are evaluated for conflicts; `Path` and `PathPrefix` are allowed but ignored by this policy. Any other match function is rejected (see [Matcher Whitelist](#matcher-whitelist-no-regex-matchers)).

Examples of the allowed patterns:
```
Host(`app.example.com`)                        # Single host, all paths
Host(`app.example.com`) && PathPrefix(`/api`)  # Host with prefix path
Host(`app.example.com`) && Path(`/exact`)      # Host with exact path
Host(`*.example.com`)                          # Wildcard host
Host(`a.com`) || Host(`b.com`)                 # Multiple hosts
```

Examples of rejected patterns:
```
HostRegexp(`{sub:[a-z-]+}.example.com`)                  # Regex host, denied
Host(`app.example.com`) && PathRegexp(`/[a-z]+`)         # Regex path, denied
Host(`app.example.com`) && HeadersRegex(`X-Auth`, `^t`)  # Any other function is denied too
```
