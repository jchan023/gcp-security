#!/bin/bash -
#===============================================================================
# Log sink destinations, across the org and every project. Read-only.
# (logging_config_audit.sh already covers sink existence, disabled sinks and
# _Default retention; this adds what happens to the exported logs.)
#
#   1. Destination outside the org: the sink's destination project is not one
#      of this org's projects, so nothing here can verify who can read it.
#   2. Public destination: a destination Cloud Storage bucket or Pub/Sub topic
#      with an allUsers/allAuthenticatedUsers IAM binding.
#   3. Short retention: a destination Logging bucket (other than _Required,
#      which is fixed at 400 days) retained fewer than MIN_SINK_RETENTION_DAYS
#      (default 365).
#
# Org-level sinks need the org ID, found from the first project's ancestors.
#===============================================================================
set -uo pipefail
source "$(dirname "$0")/lib_audit.sh"

FOUND=false
MIN_SINK_RETENTION_DAYS="${MIN_SINK_RETENTION_DAYS:-365}"

in_org() { # project id or number
  grep -qxF "$1" <<< "$(echo "$ALL_PROJECT_IDS $ALL_PROJECT_NUMBERS" | tr ' ' '\n')"
}

check_sink() { # scope label, sink "name<TAB>destination"
  local scope="$1" name="$2" dest="$3" proj="" kind="" res=""
  case "$dest" in
    storage.googleapis.com/*)
      res="${dest#storage.googleapis.com/}"; kind=bucket
      proj=$(gcloud storage buckets describe "gs://$res" --raw --format="value(projectNumber)" 2>"$ERR") \
        || { skip_check "$scope" "describe sink bucket gs://$res"; return; } ;;
    pubsub.googleapis.com/projects/*)
      res="${dest#pubsub.googleapis.com/projects/}"; proj="${res%%/*}"; kind=topic ;;
    bigquery.googleapis.com/projects/*)
      res="${dest#bigquery.googleapis.com/projects/}"; proj="${res%%/*}"; kind=dataset ;;
    logging.googleapis.com/projects/*)
      res="${dest#logging.googleapis.com/projects/}"; proj="${res%%/*}"; kind=logbucket ;;
    *) return ;;
  esac

  if ! in_org "$proj"; then
    echo "$scope: sink $name sends logs to $kind outside the org ($res)"; FOUND=true
  fi

  case "$kind" in
    bucket)
      POL=$(gcloud storage buckets get-iam-policy "gs://$res" --format=json 2>/dev/null)
      if grep -qE '"allUsers"|"allAuthenticatedUsers"' <<< "$POL"; then
        echo "$scope: sink $name destination bucket gs://$res is publicly accessible"; FOUND=true
      fi ;;
    topic)
      POL=$(gcloud pubsub topics get-iam-policy "${res#*/topics/}" --project="$proj" --format=json 2>/dev/null)
      if grep -qE '"allUsers"|"allAuthenticatedUsers"' <<< "$POL"; then
        echo "$scope: sink $name destination topic $res is publicly accessible"; FOUND=true
      fi ;;
    logbucket)
      local b="${res##*/buckets/}" loc="${res#*/locations/}"; loc="${loc%%/*}"
      [ "$b" = "_Required" ] && return
      local days
      days=$(gcloud logging buckets describe "$b" --location="$loc" --project="$proj" --format="value(retentionDays)" 2>/dev/null)
      if [ -n "$days" ] && [ "$days" -lt "$MIN_SINK_RETENTION_DAYS" ]; then
        echo "$scope: sink $name destination log bucket $b keeps logs $days days (< $MIN_SINK_RETENTION_DAYS)"; FOUND=true
      fi ;;
  esac
}

scan_sinks() { # scope label, then gcloud logging sinks list flags
  local scope="$1"; shift
  local rows
  rows=$(gcloud logging sinks list "$@" --format="value(name,destination)" 2>"$ERR") \
    || { skip_check "$scope" "list log sinks"; return; }
  while IFS=$'\t' read -r name dest; do
    [ -z "$name" ] && continue
    case "$name" in _Default|_Required) continue ;; esac
    check_sink "$scope" "$name" "$dest"
  done <<< "$rows"
}

FIRST=$(echo "$AUDIT_PROJECTS" | head -1)
if [ -n "$FIRST" ]; then
  ORG=$(gcloud projects get-ancestors "$FIRST" --format="value(id,type)" 2>"$ERR" | awk '$2=="organization"{print $1}')
  [ -n "$ORG" ] && scan_sinks "org $ORG" --organization="$ORG"
fi

for project in $AUDIT_PROJECTS; do
  scan_sinks "$project" --project="$project"
done

if [ "$FOUND" = false ]; then
  echo "No log sinks to destinations outside the org, public destinations, or short retention found"
fi
