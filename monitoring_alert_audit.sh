#!/bin/bash -
#===============================================================================
# Cloud Monitoring alert policy coverage, across every project in the org.
# Read-only. For each project that HAS the resource, flags the absence of an
# alert policy on the matching metric:
#
#   Compute Engine   CPU utilization
#   Cloud SQL        CPU, disk utilization, memory utilization, disk read ops
#                    and disk write ops
#   Pub/Sub          oldest unacked message age
#   Firestore        document read count and write count (native mode)
#   Datastore mode   entity read size and entity write size
#
# A policy counts if any of its conditions reference the metric, whether or not
# it is enabled-and-notifying, so this is coverage by configuration only. A
# project that is monitored through another project's metrics scope will look
# uncovered here; check the scoping project instead.
#===============================================================================
set -uo pipefail
source "$(dirname "$0")/lib_audit.sh"

FOUND=false

# has_metric <policies-json> <substring of a metric type>
# Here-string, not "echo | grep -q": under pipefail grep -q exits on the first
# match, echo gets SIGPIPE, and the pipeline would wrongly report no match.
has_metric() { grep -qF "$2" <<< "$1"; }

report_missing() { # project, resource label, metric label
  echo "$1: no alert policy for $3 ($2)"
  FOUND=true
}

for project in $AUDIT_PROJECTS; do
  # Which resources exist here? Each list is skipped quietly if its API is off.
  N_VM=$(gcloud compute instances list --project="$project" --format="value(name)" 2>"$ERR" | grep -c . || true)
  N_SQL=$(gcloud sql instances list --project="$project" --format="value(name)" 2>"$ERR" | grep -c . || true)
  N_SUB=$(gcloud pubsub subscriptions list --project="$project" --format="value(name)" 2>"$ERR" | grep -c . || true)
  DBS=$(gcloud firestore databases list --project="$project" --format=json 2>"$ERR" || echo "[]")
  [ -z "$DBS" ] && DBS="[]"
  N_FS=$(echo "$DBS" | jq '[.[] | select(.type == "FIRESTORE_NATIVE")] | length' 2>/dev/null || echo 0)
  N_DS=$(echo "$DBS" | jq '[.[] | select(.type == "DATASTORE_MODE")] | length' 2>/dev/null || echo 0)

  [ "$N_VM" -eq 0 ] && [ "$N_SQL" -eq 0 ] && [ "$N_SUB" -eq 0 ] && [ "$N_FS" -eq 0 ] && [ "$N_DS" -eq 0 ] && continue

  POLICIES=$(gcloud monitoring policies list --project="$project" --format=json 2>"$ERR") \
    || { skip_check "$project" "alert policies"; continue; }
  [ -z "$POLICIES" ] && POLICIES="[]"

  [ "$N_VM" -gt 0 ] && ! has_metric "$POLICIES" "compute.googleapis.com/instance/cpu/utilization" \
    && report_missing "$project" "$N_VM VMs" "CPU utilization"
  if [ "$N_SQL" -gt 0 ]; then
    has_metric "$POLICIES" "cloudsql.googleapis.com/database/cpu/utilization" || report_missing "$project" "$N_SQL Cloud SQL" "CPU utilization"
    has_metric "$POLICIES" "cloudsql.googleapis.com/database/disk/utilization" || has_metric "$POLICIES" "cloudsql.googleapis.com/database/disk/bytes_used" \
      || report_missing "$project" "$N_SQL Cloud SQL" "disk space"
    has_metric "$POLICIES" "cloudsql.googleapis.com/database/memory/utilization" || has_metric "$POLICIES" "cloudsql.googleapis.com/database/memory/usage" \
      || report_missing "$project" "$N_SQL Cloud SQL" "memory utilization"
    { has_metric "$POLICIES" "cloudsql.googleapis.com/database/disk/read_ops_count" && has_metric "$POLICIES" "cloudsql.googleapis.com/database/disk/write_ops_count"; } \
      || report_missing "$project" "$N_SQL Cloud SQL" "disk read and write ops"
  fi
  [ "$N_SUB" -gt 0 ] && ! has_metric "$POLICIES" "pubsub.googleapis.com/subscription/oldest_unacked_message_age" \
    && report_missing "$project" "$N_SUB Pub/Sub subscriptions" "oldest unacked message age"
  if [ "$N_FS" -gt 0 ]; then
    has_metric "$POLICIES" "firestore.googleapis.com/document/read_count" || report_missing "$project" "Firestore" "document read count"
    has_metric "$POLICIES" "firestore.googleapis.com/document/write_count" || report_missing "$project" "Firestore" "document write count"
  fi
  if [ "$N_DS" -gt 0 ]; then
    has_metric "$POLICIES" "datastore.googleapis.com/entity/read_sizes" || report_missing "$project" "Datastore mode" "entity read size"
    has_metric "$POLICIES" "datastore.googleapis.com/entity/write_sizes" || has_metric "$POLICIES" "datastore.googleapis.com/index/write_count" \
      || report_missing "$project" "Datastore mode" "entity write size"
  fi
done

if [ "$FOUND" = false ]; then
  echo "No missing Cloud Monitoring alert policies found for existing VMs, Cloud SQL, Pub/Sub, Firestore or Datastore"
fi
