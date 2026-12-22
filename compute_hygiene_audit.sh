#!/bin/bash -
#===============================================================================
# Compute Engine hygiene, across every project in the org. Read-only.
#
#   - Instances missing any required label (REQUIRED_LABELS, default
#     "environment owner project dataclassification application"). GKE-managed
#     nodes are skipped by default because they take labels from the node
#     pool; set INCLUDE_GKE_NODES=true to include them.
#   - Managed instance groups with no autoscaler. GKE-managed groups (name
#     starts with "gke-") are skipped, they scale through the cluster.
#===============================================================================
set -uo pipefail
source "$(dirname "$0")/lib_audit.sh"

FOUND=false
REQUIRED_LABELS="${REQUIRED_LABELS:-environment owner project dataclassification application}"
INCLUDE_GKE_NODES="${INCLUDE_GKE_NODES:-false}"

for project in $AUDIT_PROJECTS; do
  VMS=$(gcloud compute instances list --project="$project" --format=json 2>"$ERR") \
    || { skip_check "$project" "VM instances"; VMS="[]"; }
  [ -z "$VMS" ] && VMS="[]"
  OUT=$(echo "$VMS" | jq -r --arg req "$REQUIRED_LABELS" --arg gke "$INCLUDE_GKE_NODES" '
    ($req | split(" ") | map(select(. != ""))) as $need
    | .[] | select($gke == "true" or ((.labels // {}) | has("goog-gke-node") | not))
    | (.labels // {}) as $l
    | [$need[] | select(($l[.] // "") == "")] as $missing
    | select($missing | length > 0)
    | "VM \(.name) is missing labels: \($missing | join(", "))"
  ' 2>/dev/null)
  [ -n "$OUT" ] && { echo "$OUT" | sed "s/^/$project: /"; FOUND=true; }

  MIGS=$(gcloud compute instance-groups managed list --project="$project" --format=json 2>"$ERR") \
    || { skip_check "$project" "managed instance groups"; MIGS="[]"; }
  [ -z "$MIGS" ] && MIGS="[]"
  OUT=$(echo "$MIGS" | jq -r '
    .[] | select((.name | startswith("gke-") | not) and ((.autoscaler // "") == ""))
    | "managed instance group \(.name) has no autoscaler"
  ' 2>/dev/null)
  [ -n "$OUT" ] && { echo "$OUT" | sed "s/^/$project: /"; FOUND=true; }
done

if [ "$FOUND" = false ]; then
  echo "No unlabeled VMs or managed instance groups without autoscaling found"
fi
