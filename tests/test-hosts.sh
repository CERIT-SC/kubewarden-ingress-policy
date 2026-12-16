#!/usr/bin/env bash
# Test script for the cerit-cross-traefik
# Usage: ./test.sh

set -u

NS_A=ns-a
NS_B=ns-b
# platform hand-out domain: the fixture Gateway in PLATFORM_NS claims
# "*.$DELEGATED_DOMAIN" and conflicts with exactly that wildcard are skipped
# via the CAP setting delegated_wildcards - the value here MUST match the
# entry in the deployed ClusterAdmissionPolicy (override by env, the CAP
# template and gateway-dyn-platform.yaml ship with dyn.cloud.example.com)
DELEGATED_DOMAIN="${DELEGATED_DOMAIN:-dyn.cloud.example.com}"
PLATFORM_NS=ns-platform
PLATFORM_GW=dyn-platform
PASS=0; FAIL=0

# Benchmark timing
TIME_START=$(date +%s.%N)

# Templates
INGRESS_TEMPLATE=ingress-template.yaml
GATEWAY_TEMPLATE=gateway-template.yaml
HTTROUTE_TEMPLATE=httproute-template.yaml
NAMESPACE_TEMPLATE=namespace-template.yaml

# Test scenarios (shared across all suites)
# The tenancy unit is the RANCHER PROJECT, not the namespace - the namespace
# only says where the two halves of a conflicting pair live.
# Format:
#------------------------------------------------------------------------------------------------------------------
#  name                              host_a                host_b              expect  project
#------------------------------------------------------------------------------------------------------------------
# project scope (namespaces are re-labeled with field.cattle.io/projectId):
#   diff   - ns-a=p-aaa, ns-b=p-bbb: two projects, a conflict must be denied
#   same   - ns-a=p-aaa, ns-b=p-aaa: ONE project across two namespaces, the
#            identical pairs must stay allowed (namespaces of one Rancher
#            project behave like a single namespace)
#   samens - both resources in unlabeled ns-a: an unlabeled namespace IS its
#            own implicit project, so the pair is the same implicit project
#            and stays allowed (the namespace-level rule of the policy)
# Hosts only - URL paths are not evaluated by the policy.
declare -a SCENARIOS=(
  # Reject cases across two Rancher projects (policy should deny)
  "same-host                      app.example.com         app.example.com       deny    diff"
  "wildcard-same                    *.example.com           *.example.com       deny    diff"
  "wildcard-overlap                 *.example.com         app.example.com       deny    diff"
  "wildcard-overlap-r             app.example.com           *.example.com       deny    diff"
  "wildcard-overlap-2         sub.app.example.com           *.example.com       deny    diff"
  "wildcard-overlap-2-r             *.example.com     sub.app.example.com       deny    diff"
  "wildcard-sub                 *.foo.example.com     app.foo.example.com       deny    diff"
  "wildcard-sub-r             app.foo.example.com       *.foo.example.com       deny    diff"
  # Nested wildcards: the multi-level "safer" stance applied to wildcards -
  # *.sub.example.com claims a whole branch of the domain *.example.com was
  # given for, the same overlap the literal case (wildcard-overlap-2) denies
  "wildcard-nest                    *.example.com       *.sub.example.com       deny    diff"
  "wildcard-nest-r              *.sub.example.com           *.example.com       deny    diff"
  # Allow cases within ONE project spread over two namespaces
  # (copy of the cases above, both namespaces carrying the same projectId)
  "same-host                      app.example.com         app.example.com       allow   same"
  "wildcard-same                    *.example.com           *.example.com       allow   same"
  "wildcard-overlap                 *.example.com         app.example.com       allow   same"
  "wildcard-overlap-r             app.example.com           *.example.com       allow   same"
  "wildcard-overlap-2         sub.app.example.com           *.example.com       allow   same"
  "wildcard-overlap-2-r             *.example.com     sub.app.example.com       allow   same"
  "wildcard-sub                 *.foo.example.com     app.foo.example.com       allow   same"
  "wildcard-sub-r             app.foo.example.com       *.foo.example.com       allow   same"
  "wildcard-nest                    *.example.com       *.sub.example.com       allow   same"
  "wildcard-nest-r              *.sub.example.com           *.example.com       allow   same"
  # Allow cases (no host overlap, always allowed regardless of project)
  "wildcard-host                    *.example.com             example.com       allow   diff"
  "wildcard-host-r                    example.com           *.example.com       allow   diff"
  "wildcard-diff                *.app.example.com     *.other.example.com       allow   diff"
  # Guard for the nesting rule: wildcards sharing a parent domain but naming
  # disjoint branches must stay allowed (nesting, not "any shared suffix")
  "wildcard-nest-disjoint       *.foo.example.com       *.bar.example.com       allow   diff"
  "same-host-sub                  app.example.com     sub.app.example.com       allow   diff"
  "same-host-sub-r            sub.app.example.com         app.example.com       allow   diff"
  "diff-host                      app.example.com       other.example.com       allow   diff"
  # Same namespace = same implicit (unlabeled) project, representatives of
  # the deny cases above - namespace admins manage their own resources
  "samens-host                    app.example.com         app.example.com       allow   samens"
  "samens-wildcard                  *.example.com         app.example.com       allow   samens"
)

# Paths are not tested - resources are always created with the root path "/"
# (the shared templates require TEST_PATH to be set for ing/hr).
# Extra cases: matcher whitelist per kind (single resource, no conflict needed)
# Regex-based matchers must be rejected by the policy at admission.
# Format:
#-------------------------------------------------------------------------------
#  name                 kind  option        expect
#-------------------------------------------------------------------------------
# option = matcher to use: Traefik match function (ir) resp. path match type (hr),
#          "nohost" = resource claiming no host at all (catch-all)
declare -a OPTION_CASES=(
  # Traefik IngressRoute - only Host, Path and PathPrefix are whitelisted
  "ir-host-allow          ir  host          allow"
  "ir-path-allow          ir  path          allow"
  "ir-pathprefix-allow    ir  pathprefix    allow"
  "ir-hostregexp-deny     ir  hostregexp    deny"
  "ir-pathregexp-deny     ir  pathregexp    deny"
  "ir-headersregex-deny   ir  headersregex  deny"
  # double wildcard Host(`**.example.com`): a multi-label claim no other kind
  # can express (the API rejects "**." on ing/gw/hr hosts) - denied as a
  # capability, unconditionally like the regex matchers: no Rancher project or
  # same namespace skip applies, so one bare resource is the whole test
  "ir-doublewild-deny     ir  doublewild    deny"
  # bare wildcard Host(`*`): documented catch-all matching EVERY request - it
  # reads as a host claim yet overlaps with nothing, so it must be denied by
  # the same capability rule family (unconditionally, no project/ns skip)
  "ir-barestar-deny       ir  barestar      deny"
  # HTTPRoute - RegularExpression path match is rejected
  "hr-prefix-allow        hr  prefix        allow"
  "hr-exact-allow         hr  exact         allow"
  "hr-regex-deny          hr  regex         deny"
  # Ingress and Gateway have no regex-capable fields (hosts are API-validated)
  "ing-root-allow         ing root          allow"
  "gw-listener-allow      gw  root          allow"
  # Catch-all resources (no host claim): they invisibly serve every domain
  # while staying invisible to the host-conflict logic - rejected for all kinds
  "ing-nohost-deny        ing nohost        deny"
  "gw-nohost-deny         gw  nohost        deny"
  "hr-nohost-deny         hr  nohost        deny"
  "ir-nohost-deny         ir  nohost        deny"
  # Traefik Ingress provider: router.rule/matchrule annotations replace the
  # whole host-derived rule - the hosts they name stay invisible to the spec
  "ing-anno-routerrule-deny    ing routerrule    deny"
  "ing-anno-matchrule-deny     ing matchrule     deny"
  "ing-anno-v3-routerrule-deny ing v3routerrule  deny"
  # Guard: a Traefik annotation that does not carry a routing rule stays fine
  "ing-anno-routeranno-allow   ing plainanno     allow"
)

# Extra cases: Rancher project grouping (same conflicting pair, varying labels)
# The policy reads the field.cattle.io/projectId label from the namespaces,
# "-" means the label is not set at all (an empty value would count as grouped).
# Format:
#-------------------------------------------------------------------------------
#  name                     project_a  project_b  expect
#-------------------------------------------------------------------------------
declare -a PROJECT_CASES=(
  "proj-same-allow          p-aaa      p-aaa      allow"
  "proj-diff-deny           p-aaa      p-bbb      deny"
  "proj-a-unlabeled-deny    -          p-aaa      deny"
  "proj-b-unlabeled-deny    p-aaa      -          deny"
  "proj-none-unlabeled-deny -          -          deny"
)

apply_resource() {               # $1=kind $2=ns $3=host $4=suffix
  local kind=$1 ns=$2 host=$3 suffix=$4
  case "$kind" in
    ing) SUFFIX="$suffix" TEST_HOST="$host" TEST_PATH="/" envsubst <  "$INGRESS_TEMPLATE" | kubectl -n "$ns" apply -f - >/dev/null 2>&1 ;;
    gw)  SUFFIX="$suffix" TEST_HOST="$host"                   envsubst <  "$GATEWAY_TEMPLATE" | kubectl -n "$ns" apply -f - >/dev/null 2>&1 ;;
    hr)  SUFFIX="$suffix" TEST_HOST="$host" TEST_PATH="/" envsubst < "$HTTROUTE_TEMPLATE" | kubectl -n "$ns" apply -f - >/dev/null 2>&1 ;;
    ir)  # a full match expression can be passed instead of a plain host
         local match="$host"; [[ "$match" == 'Host('* ]] || match="Host(\`$host\`)"
         printf '%s\n' "apiVersion: traefik.io/v1alpha1" "kind: IngressRoute" "metadata:" "  name: test-$suffix" "spec:" "  routes:" "  - match: $match" "    kind: Rule" "    services:" "    - name: test" "      port: 80" | kubectl -n "$ns" apply -f - >/dev/null 2>&1 ;;
  esac
}

delete_resource() {              # $1=kind $2=ns
  local kind=$1 ns=$2 name="$3"
  case "$kind" in
    ing) kubectl -n "$ns" delete      ingress "$name" --ignore-not-found >/dev/null 2>&1 ;;
    gw)  kubectl -n "$ns" delete      gateway "$name" --ignore-not-found >/dev/null 2>&1 ;;
    hr)  kubectl -n "$ns" delete    httproute "$name" --ignore-not-found >/dev/null 2>&1 ;;
    ir)  kubectl -n "$ns" delete ingressroute "$name" --ignore-not-found >/dev/null 2>&1 ;;
  esac
}

clean_all() {
  local kinds=${1:-"ing"}
  for kind in $kinds; do
    delete_resource "$kind" "$NS_A" "test-first"
    # Same namespace:
    delete_resource "$kind" "$NS_A" "test-second"
    # Cross namespace:
    delete_resource "$kind" "$NS_B" "test-second"
  done
}

run_test() {                     # $1=name $2=kind_a $3=host_a $4=kind_b $5=host_b $6=expect $7=project scope
  local name=$1 kind_a=$2 host_a=$3 kind_b=$4 host_b=$5 expect=$6 scope=$7
  local kinds="ing"
  [[ "$kind_a" == "gw" || "$kind_b" == "gw" ]] && kinds="$kinds gw"
  [[ "$kind_a" == "hr" || "$kind_b" == "hr" ]] && kinds="$kinds hr"
  [[ "$kind_a" == "ir" || "$kind_b" == "ir" ]] && kinds="$kinds ir"
  clean_all "$kinds"

  # Arrange the Rancher projects of the two namespaces (the pair lives in
  # ns-a and ns-b, only the projectId labels decide the policy's behavior)
  local ns_a="$NS_A"
  local ns_b="$NS_B"
  case "$scope" in
    diff)   ensure_project "$NS_A" p-aaa; ensure_project "$NS_B" p-bbb ;;
    same)   ensure_project "$NS_A" p-aaa; ensure_project "$NS_B" p-aaa ;;
    samens) ensure_project "$NS_A" "-";   ensure_project "$NS_B" "-"; ns_b="$NS_A" ;;
  esac

  if ! apply_resource "$kind_a" "$ns_a" "$host_a" "first"; then
    printf "\033[31mFAIL\033[0m %s: fail also for ns A (expected OK)\n" "$name"
    FAIL=$((FAIL+1)); return
  fi

  apply_resource "$kind_b" "$ns_b" "$host_b" "second"
  local rc=$?

  if { [ "$expect" = deny ] && [ $rc -ne 0 ]; } || \
     { [ "$expect" = allow ] && [ $rc -eq 0 ]; }; then
    printf "\033[32mPASS\033[0m %s \t(%s project)\n" "$name" "$scope"
    PASS=$((PASS+1))
  else
    printf "\033[31mFAIL\033[0m %s \t(%s project: expected %s)\n" "$name" "$scope" "$expect"
    FAIL=$((FAIL+1))
  fi
  clean_all "$kinds"
}

apply_option_resource() {        # $1=kind $2=ns $3=host $4=option $5=suffix
  local kind=$1 ns=$2 host=$3 option=$4 suffix=$5
  case "$kind" in
    ing|gw)
      if [[ "$option" == "nohost" ]]; then
        # the templates always set a host - build the hostless form inline
        case "$kind" in
          ing) printf '%s\n' "apiVersion: networking.k8s.io/v1" "kind: Ingress" "metadata:" "  name: test-$suffix" "spec:" "  rules:" "  - http:" "      paths:" "      - path: /" "        pathType: Prefix" "        backend:" "          service:" "            name: test" "            port:" "              number: 80" | kubectl -n "$ns" apply -f - >/dev/null 2>&1 ;;
          gw)  printf '%s\n' "apiVersion: gateway.networking.k8s.io/v1" "kind: Gateway" "metadata:" "  name: test-$suffix" "spec:" "  gatewayClassName: nginx" "  listeners:" "  - name: http" "    port: 80" "    protocol: HTTP" | kubectl -n "$ns" apply -f - >/dev/null 2>&1 ;;
        esac
        return
      fi
      # Traefik replaces the host-derived router rule with these annotations
      # (v2 prefix, v3 prefix and the legacy matchrule spelling) - the rule
      # is built with a host that never appears in the spec, the spec itself
      # stays conflict-free so only the annotation can make this ingress fail
      if [[ "$option" == "routerrule" || "$option" == "matchrule" ||
            "$option" == "v3routerrule" || "$option" == "plainanno" ]]; then
        local anno
        case "$option" in
          routerrule)   anno="traefik.ingress.kubernetes.io/router.rule: 'Host(\`anno.example.com\`)'" ;;
          matchrule)    anno="traefik.ingress.kubernetes.io/router.matchrule: 'Host(\`anno.example.com\`)'" ;;
          v3routerrule) anno="traefik.io/router.rule: 'Host(\`anno.example.com\`)'" ;;
          plainanno)    anno="traefik.ingress.kubernetes.io/router.tls: \"true\"" ;;
        esac
        printf '%s\n' "apiVersion: networking.k8s.io/v1" "kind: Ingress" "metadata:" "  name: test-$suffix" "  annotations:" "    $anno" "spec:" "  rules:" "  - host: $host" "    http:" "      paths:" "      - path: /" "        pathType: Prefix" "        backend:" "          service:" "            name: test" "            port:" "              number: 80" | kubectl -n "$ns" apply -f - >/dev/null 2>&1
        return
      fi
      apply_resource "$kind" "$ns" "$host" "$suffix" ;;
    hr)
      local path_type
      if [[ "$option" == "nohost" ]]; then
        printf '%s\n' "apiVersion: gateway.networking.k8s.io/v1" "kind: HTTPRoute" "metadata:" "  name: test-$suffix" "spec:" "  rules:" "  - matches:" "    - path:" "        type: PathPrefix" "        value: /api" "    backendRefs:" "    - name: test" "      port: 80" | kubectl -n "$ns" apply -f - >/dev/null 2>&1
        return
      fi
      case "$option" in
        exact)  path_type="Exact" ;;
        prefix) path_type="PathPrefix" ;;
        regex)  path_type="RegularExpression" ;;
      esac
      printf '%s\n' "apiVersion: gateway.networking.k8s.io/v1" "kind: HTTPRoute" "metadata:" "  name: test-$suffix" "spec:" "  hostnames:" "  - '$host'" "  rules:" "  - matches:" "    - path:" "        type: $path_type" "        value: /api" "    backendRefs:" "    - name: test" "      port: 80" | kubectl -n "$ns" apply -f - >/dev/null 2>&1 ;;
    ir)
      local match
      case "$option" in
        host)         match="Host(\`$host\`)" ;;
        path)         match="Host(\`$host\`) && Path(\`/exact\`)" ;;
        pathprefix)   match="Host(\`$host\`) && PathPrefix(\`/api\`)" ;;
        hostregexp)   match="HostRegexp(\`{sub:[a-z-]+}.example.com\`)" ;;
        pathregexp)   match="Host(\`$host\`) && PathRegexp(\`/[a-z]+\`)" ;;
        headersregex) match="Host(\`$host\`) && HeadersRegex(\`X-Auth\`, \`^tok.\`)" ;;
        doublewild)   match="Host(\`**.example.com\`)" ;;
        barestar)     match="Host(\`*\`)" ;;
        nohost)       match="PathPrefix(\`/\`)" ;;
      esac
      printf '%s\n' "apiVersion: traefik.io/v1alpha1" "kind: IngressRoute" "metadata:" "  name: test-$suffix" "spec:" "  routes:" "  - match: $match" "    kind: Rule" "    services:" "    - name: test" "      port: 80" | kubectl -n "$ns" apply -f - >/dev/null 2>&1 ;;
  esac
}

run_option_test() {              # $1=name $2=kind $3=option $4=expect
  local name=$1 kind=$2 option=$3 expect=$4
  local host=opt.example.com
  delete_resource "$kind" "$NS_A" "test-opt"

  apply_option_resource "$kind" "$NS_A" "$host" "$option" "opt"
  local rc=$?

  if { [ "$expect" = deny ] && [ $rc -ne 0 ]; } || \
     { [ "$expect" = allow ] && [ $rc -eq 0 ]; }; then
    printf "\033[32mPASS\033[0m %s \t(option %s)\n" "$name" "$option"
    PASS=$((PASS+1))
  else
    printf "\033[31mFAIL\033[0m %s \t(option %s: expected %s)\n" "$name" "$option" "$expect"
    FAIL=$((FAIL+1))
  fi
  delete_resource "$kind" "$NS_A" "test-opt"
}

apply_namespace() {                # $1=name
  NS_NAME="$1" envsubst < "$NAMESPACE_TEMPLATE" | kubectl apply -f - >/dev/null 2>&1
}

set_project() {                    # $1=ns $2=project id, "-" removes the label
  local ns=$1 project=$2
  if [ "$project" = "-" ]; then
    kubectl label namespace "$ns" field.cattle.io/projectId-        >/dev/null 2>&1
  else
    kubectl label namespace "$ns" "field.cattle.io/projectId=$project" --overwrite >/dev/null 2>&1
  fi
}

clean_projects() {
  set_project "$NS_A" "-"
  set_project "$NS_B" "-"
}

# Like set_project but a no-op when the label already matches and pauses
# after a change - the policy reads the labels from policy-server's inventory
# (watch), so a just-written label needs a moment to arrive there; without
# the wait a same-project pair can be denied from a stale unlabeled inventory
ensure_project() {                 # $1=ns $2=project id, "-" removes the label
  local cur want=$2
  cur=$(kubectl get namespace "$1" -o jsonpath='{.metadata.labels.field\.cattle\.io/projectId}' 2>/dev/null)
  [ "$want" = "-" ] && want=""
  if [ "$cur" != "$want" ]; then
    set_project "$1" "$2"
    sleep 2
  fi
}

run_project_test() {               # $1=name $2=project_a $3=project_b $4=expect
  local name=$1 proj_a=$2 proj_b=$3 expect=$4
  local host=proj.example.com
  delete_resource ing "$NS_A" "test-first"
  delete_resource ing "$NS_B" "test-second"

  set_project "$NS_A" "$proj_a"
  set_project "$NS_B" "$proj_b"

  if ! apply_resource ing "$NS_A" "$host" "first"; then
    printf "\033[31mFAIL\033[0m %s: fail also for ns A (expected OK)\n" "$name"
    FAIL=$((FAIL+1)); clean_projects; return
  fi

  apply_resource ing "$NS_B" "$host" "second"
  local rc=$?

  if { [ "$expect" = deny ] && [ $rc -ne 0 ]; } || \
     { [ "$expect" = allow ] && [ $rc -eq 0 ]; }; then
    printf "\033[32mPASS\033[0m %s \t(projects: %s / %s)\n" "$name" "$proj_a" "$proj_b"
    PASS=$((PASS+1))
  else
    printf "\033[31mFAIL\033[0m %s \t(projects: %s / %s: expected %s)\n" "$name" "$proj_a" "$proj_b" "$expect"
    FAIL=$((FAIL+1))
  fi
  delete_resource ing "$NS_A" "test-first"
  delete_resource ing "$NS_B" "test-second"
  clean_projects
}

apply_platform_gw() {            # the fixture is the DELEGATED wildcard itself
  printf '%s\n' "apiVersion: gateway.networking.k8s.io/v1" "kind: Gateway" "metadata:" "  name: $PLATFORM_GW" "spec:" "  gatewayClassName: nginx" "  listeners:" "  - name: http" "    port: 80" "    protocol: HTTP" "    hostname: '*.$DELEGATED_DOMAIN'" | kubectl -n "$PLATFORM_NS" apply -f - >/dev/null 2>&1
}

# single resource against the persistent platform wildcard (other namespaces
# of the pair stay empty - delegation is about the fixture, not a pair)
run_deleg_test() {               # $1=name $2=kind $3=ns $4=host $5=expect
  local name=$1 kind=$2 ns=$3 host=$4 expect=$5
  delete_resource "$kind" "$ns" "test-deleg"

  apply_resource "$kind" "$ns" "$host" "deleg"
  local rc=$?

  if { [ "$expect" = deny ] && [ $rc -ne 0 ]; } || \
     { [ "$expect" = allow ] && [ $rc -eq 0 ]; }; then
    printf "\033[32mPASS\033[0m %s \t(against $PLATFORM_GW)\n" "$name"
    PASS=$((PASS+1))
  else
    printf "\033[31mFAIL\033[0m %s \t(against $PLATFORM_GW: expected %s)\n" "$name" "$expect"
    FAIL=$((FAIL+1))
  fi
  delete_resource "$kind" "$ns" "test-deleg"
}

# two user resources in the delegated domain, the platform fixture untouched
run_deleg_pair_test() {          # $1=name $2=kind_a $3=host_a $4=kind_b $5=host_b $6=expect
  local name=$1 kind_a=$2 host_a=$3 kind_b=$4 host_b=$5 expect=$6
  delete_resource "$kind_a" "$NS_A" "test-first"
  delete_resource "$kind_b" "$NS_B" "test-second"

  if ! apply_resource "$kind_a" "$NS_A" "$host_a" "first"; then
    printf "\033[31mFAIL\033[0m %s: fail also for ns A (expected OK)\n" "$name"
    FAIL=$((FAIL+1)); return
  fi

  apply_resource "$kind_b" "$NS_B" "$host_b" "second"
  local rc=$?

  if { [ "$expect" = deny ] && [ $rc -ne 0 ]; } || \
     { [ "$expect" = allow ] && [ $rc -eq 0 ]; }; then
    printf "\033[32mPASS\033[0m %s \t(pair under $DELEGATED_DOMAIN)\n" "$name"
    PASS=$((PASS+1))
  else
    printf "\033[31mFAIL\033[0m %s \t(pair under $DELEGATED_DOMAIN: expected %s)\n" "$name" "$expect"
    FAIL=$((FAIL+1))
  fi
  delete_resource "$kind_a" "$NS_A" "test-first"
  delete_resource "$kind_b" "$NS_B" "test-second"
}

clean_exit() {
  clean_all
  clean_projects
  exit 0
}

trap 'echo "SIGTERM received. Cleaning namespaces..."; clean_exit' TERM
trap 'echo "SIGINT received. Cleaning namespaces..."; clean_exit' INT

# Setup namespaces (from the namespace template)
apply_namespace "$NS_A"
apply_namespace "$NS_B"

echo "=== Testing cerit-cross-traefik ==="
echo

echo "--- matcher whitelist ---"
for option_case in "${OPTION_CASES[@]}"; do
  read -r name kind option expect <<< "$option_case"
  run_option_test "$name" "$kind" "$option" "$expect"
done
echo

echo "--- rancher project grouping ---"
for project_case in "${PROJECT_CASES[@]}"; do
  read -r name proj_a proj_b expect <<< "$project_case"
  run_project_test "$name" "$proj_a" "$proj_b" "$expect"
done
clean_projects
echo

echo "--- delegated wildcard domain (CAP settings: delegated_wildcards) ---"
# The platform Gateway in $PLATFORM_NS claims *.$DELEGATED_DOMAIN as the
# hand-out entrypoint; the CAP delegates that domain via settings, so a
# conflict pair where one side is EXACTLY this wildcard and the hosts differ
# is skipped - any host under it (literal, nested wildcard, multi-label), any
# Rancher project, both directions. The fixture stays on the cluster after
# the run (it mirrors the production entrypoint, kubectl apply is idempotent
# and equal to templates/gateway-dyn-platform.yaml).
clean_projects
apply_platform_gw
sleep 2   # let the fixture reach policy-server's inventory (watch)
run_deleg_test "delw-lit-b"        ing "$NS_B" "app.$DELEGATED_DOMAIN"           allow
run_deleg_test "delw-nested-b"     ir  "$NS_B" "Host(\`*.app.$DELEGATED_DOMAIN\`)" allow
run_deleg_test "delw-multilabel-b" ing "$NS_B" "a.b.$DELEGATED_DOMAIN"           allow
# Guards: delegation covers subdomains only - reclaiming the delegated
# wildcard itself, colliding with another user inside the delegated domain,
# or conflicting with a nested wildcard (which is NOT the delegated one)
# must all stay denied
run_deleg_test "delw-claim-again-b" ing "$NS_B" "*.$DELEGATED_DOMAIN"            deny
run_deleg_pair_test "delw-user-user-b"  ing "aaa.$DELEGATED_DOMAIN"  ing "aaa.$DELEGATED_DOMAIN"              deny
run_deleg_pair_test "delw-not-branch-b" gw "*.sub.$DELEGATED_DOMAIN" ing "app.sub.$DELEGATED_DOMAIN"          deny
# platform re-creation: delete the fixture, hand a subdomain out, then re-apply
# the wildcard over the live subdomain - delegation must work in this
# direction too, or the platform could never restore its own Gateway
kubectl -n "$PLATFORM_NS" delete gateway "$PLATFORM_GW" --ignore-not-found >/dev/null 2>&1
sleep 2   # the stale fixture in the inventory would deny the hand-out by itself
delete_resource ing "$NS_B"      "test-recreate"
delete_resource gw  "$PLATFORM_NS" "test-recreate"
apply_resource ing "$NS_B" "app.$DELEGATED_DOMAIN" "recreate"
if [ $? -ne 0 ]; then
  printf "\033[31mFAIL\033[0m delw-platform-recreate: fail handing out (wildcard absent, expected OK)\n"
  FAIL=$((FAIL+1))
elif apply_resource gw "$PLATFORM_NS" "*.$DELEGATED_DOMAIN" "recreate"; then
  printf "\033[32mPASS\033[0m delw-platform-recreate \t(wildcard over live subdomain)\n"
  PASS=$((PASS+1))
else
  printf "\033[31mFAIL\033[0m delw-platform-recreate \t(expected allow, wildcard denied under live subdomain)\n"
  FAIL=$((FAIL+1))
fi
delete_resource ing "$NS_B"        "test-recreate"
delete_resource gw  "$PLATFORM_NS" "test-recreate"
apply_platform_gw   # restore the fixture under its real name for the next run
echo

echo "--- host claim normalization (host case, matcher formatting) ---"
# The same host in a different form must still be recognized as a conflict:
# hostnames are case-insensitive and the match expression may carry whitespace
# the policy parser must tolerate. The API server forces lowercase hosts on
# ing/gw/hr, so only an IngressRoute can claim a mixed-case/spaced host - and
# it must collide with every kind, whichever side of the pair it is on.
run_test "ir-case-mixed-b"    ing        "app.example.com"     ir     'Host(`App.Example.com`)'   deny diff
run_test "ir-case-mixed-a"     ir  'Host(`App.Example.com`)'  ing           "app.example.com"     deny diff
run_test "ir-case-upper-gw-b"  gw        "app.example.com"     ir     'Host(`APP.EXAMPLE.COM`)'   deny diff
run_test "ir-case-upper-gw-a"  ir  'Host(`APP.EXAMPLE.COM`)'   gw           "app.example.com"     deny diff
run_test "ir-case-mixed-hr-b"  hr        "app.example.com"     ir     'Host(`App.Example.com`)'   deny diff
run_test "ir-case-mixed-hr-a"  ir  'Host(`App.Example.com`)'   hr           "app.example.com"     deny diff
run_test "ir-case-upper-ir-b"  ir        "app.example.com"     ir     'Host(`APP.EXAMPLE.COM`)'   deny diff
# case-insensitive wildcard overlap (only expressible with the ir side cased)
run_test "ir-case-wild-ir"     ir      "*.foo.example.com"     ir 'Host(`app.FOO.example.com`)'   deny diff
run_test "ir-spaced-b"        ing        "app.example.com"     ir    'Host( `app.example.com` )'  deny diff
run_test "ir-spaced-a"         ir 'Host( `app.example.com` )' ing           "app.example.com"     deny diff
# Regression guard (passes already): conflict in the 2nd Host() of a multi-host match
run_test "ir-multi-host-b"    ing        "app.example.com"     ir     'Host(`web.example.com`) || Host(`app.example.com`)' deny diff
# Trailing dot: "app.example.com." (FQDN form) is the same domain as
# "app.example.com". The API server rejects the dotted form on ing/gw/hr, so
# only an ir match string can carry it - and it must collide with every kind,
# whichever side of the pair it is on (same as the case normalization above).
run_test "ir-dot-ing-b"       ing        "app.example.com"     ir     'Host(`app.example.com.`)'  deny diff
run_test "ir-dot-ing-a"        ir  'Host(`app.example.com.`)' ing           "app.example.com"     deny diff
run_test "ir-dot-gw-b"         gw        "app.example.com"     ir     'Host(`app.example.com.`)'  deny diff
run_test "ir-dot-gw-a"         ir  'Host(`app.example.com.`)'  gw           "app.example.com"     deny diff
run_test "ir-dot-hr-b"         hr        "app.example.com"     ir     'Host(`app.example.com.`)'  deny diff
run_test "ir-dot-hr-a"         ir  'Host(`app.example.com.`)'  hr           "app.example.com"     deny diff
run_test "ir-dot-ir-b"         ir        "app.example.com"     ir     'Host(`app.example.com.`)'  deny diff
run_test "ir-dot-ir-a"         ir  'Host(`app.example.com.`)'  ir           "app.example.com"     deny diff
# FQDN-form wildcard must still overlap its subdomains
run_test "ir-dot-wild-b"      ing        "app.example.com"     ir       'Host(`*.example.com.`)'  deny diff
# Guard: stripping the dot must not create a false conflict (label boundary)
run_test "ir-dot-no-false"    ing            "example.com"     ir      'Host(`notexample.com.`)' allow diff
echo

declare -a KINDS=( "ing:Ingress" "gw:Gateway" "hr:HTTPRoute" "ir:IngressRoute" )

for combo_a in "${KINDS[@]}"; do
  IFS=':' read -r kind_a name_a <<< "$combo_a"

  for combo_b in "${KINDS[@]}"; do
    IFS=':' read -r kind_b name_b <<< "$combo_b"

    echo "--- ${name_a} vs ${name_b} ---"

    for scenario in "${SCENARIOS[@]}"; do
      read -r name host_a host_b expect scope <<< "$scenario"

      run_test "${kind_a}-${kind_b}-${name}" "$kind_a" "$host_a" \
               "$kind_b" "$host_b" "$expect" "$scope"
    done
    echo
  done
done

TIME_END=$(date +%s.%N)
TIME_TOTAL=$(echo "$TIME_END - $TIME_START" | bc)

echo
echo "=========================================="
echo "SUMMARY: PASS: $PASS  FAIL: $FAIL"
echo "Total time: ${TIME_TOTAL}s"
echo "=========================================="
[ "$FAIL" -eq 0 ]
