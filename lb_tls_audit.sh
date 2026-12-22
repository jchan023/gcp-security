#!/bin/bash -
#===============================================================================
# HTTPS load balancer TLS policy, across every project in the org. Read-only.
#
# Flags target HTTPS proxies whose SSL policy allows TLS older than 1.2: either
# no SSL policy attached (GCP's default policy accepts TLS 1.0) or a policy
# whose minTlsVersion is TLS_1_0 or TLS_1_1.
#===============================================================================
set -uo pipefail
source "$(dirname "$0")/lib_audit.sh"

FOUND=false

for project in $AUDIT_PROJECTS; do
  PROXIES=$(gcloud compute target-https-proxies list --project="$project" --format=json 2>"$ERR") \
    || { skip_check "$project" "target HTTPS proxies"; continue; }
  [ -z "$PROXIES" ] || [ "$PROXIES" = "[]" ] && continue

  POLICIES=$(gcloud compute ssl-policies list --project="$project" --format=json 2>"$ERR") \
    || { skip_check "$project" "SSL policies"; POLICIES="[]"; }
  [ -z "$POLICIES" ] && POLICIES="[]"

  OUT=$(jq -rn --argjson proxies "$PROXIES" --argjson pol "$POLICIES" '
    ($pol | map({key: .selfLink, value: (.minTlsVersion // "TLS_1_0")}) | from_entries) as $min
    | $proxies[]
    | .name as $n
    | (.sslPolicy // "") as $sp
    | if $sp == "" then "HTTPS proxy \($n): no SSL policy attached (default policy allows TLS 1.0)"
      elif ($min[$sp] // "TLS_1_0") | IN("TLS_1_0", "TLS_1_1")
        then "HTTPS proxy \($n): SSL policy \($sp | split("/") | last) allows \($min[$sp] // "TLS_1_0")"
      else empty end
  ' 2>/dev/null)
  [ -n "$OUT" ] && { echo "$OUT" | sed "s/^/$project: /"; FOUND=true; }
done

if [ "$FOUND" = false ]; then
  echo "No HTTPS load balancers allowing TLS older than 1.2 found"
fi
