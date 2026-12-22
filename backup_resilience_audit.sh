#!/bin/bash -
#===============================================================================
# Backup and resilience for Cloud Storage and Cloud SQL, across every project in the org.
# Read-only.
#
#   Buckets:  single-region location type (not redundant: use dual-region or
#             multi-region), and neither object versioning nor a retention
#             policy (nothing protects against accidental deletion/overwrite).
#             Soft delete is reported separately because it is not the same as
#             versioning or retention.
#   Cloud SQL: automated backups disabled (read replicas are skipped, they
#             cannot take backups), and no redundancy (availability type is not
#             REGIONAL and there is no read replica).
#
# Scoping: SKIP_BUCKET_REGEX (default none) skips buckets by name, e.g.
# '^(gcf-|artifacts\.|.*_cloudbuild$)' for build/runtime buckets that need no
# versioning. Nothing here names a project.
#===============================================================================
set -uo pipefail
source "$(dirname "$0")/lib_audit.sh"

FOUND=false
SKIP_BUCKET_REGEX="${SKIP_BUCKET_REGEX:-}"

for project in $AUDIT_PROJECTS; do
  BUCKETS=$(gcloud storage buckets list --project="$project" --format=json 2>"$ERR") \
    || { skip_check "$project" "list buckets"; BUCKETS="[]"; }
  [ -z "$BUCKETS" ] && BUCKETS="[]"
  OUT=$(echo "$BUCKETS" | jq -r --arg skip "$SKIP_BUCKET_REGEX" '
    .[] | select(($skip == "") or ((.name // "") | test($skip) | not))
    | .name as $n
    | (if (.location_type // "") == "region" then "bucket gs://\($n): single-region (\(.location // "unknown")), not redundant" else empty end),
      (if (.versioning_enabled // false) != true and (.retention_policy // null) == null
        then "bucket gs://\($n): neither object versioning nor a retention policy" else empty end)
  ' 2>/dev/null)
  [ -n "$OUT" ] && { echo "$OUT" | sed "s/^/$project: /"; FOUND=true; }

  SQL=$(gcloud sql instances list --project="$project" --format=json 2>"$ERR") \
    || { skip_check "$project" "Cloud SQL instances"; SQL="[]"; }
  [ -z "$SQL" ] && SQL="[]"
  OUT=$(echo "$SQL" | jq -r '
    .[] | .name as $n
    | (if .instanceType != "READ_REPLICA_INSTANCE" and (.settings.backupConfiguration.enabled // false) != true
        then "Cloud SQL \($n): automated backups disabled" else empty end),
      (if .instanceType != "READ_REPLICA_INSTANCE" and (.settings.availabilityType // "ZONAL") != "REGIONAL" and ((.replicaNames // []) | length) == 0
        then "Cloud SQL \($n): no redundancy (zonal, no read replica)" else empty end)
  ' 2>/dev/null)
  [ -n "$OUT" ] && { echo "$OUT" | sed "s/^/$project: /"; FOUND=true; }
done

if [ "$FOUND" = false ]; then
  echo "No single-region buckets, unprotected buckets, or Cloud SQL backup/redundancy gaps found"
fi
