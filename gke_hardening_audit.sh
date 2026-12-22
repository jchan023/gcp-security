#!/bin/bash -
#===============================================================================
# GKE cluster and node pool hardening, across every project in the org.
# Read-only. Complements network_exposure_audit.sh (public control-plane
# endpoint, no authorized networks), which stays the place for those two.
#
# Cluster checks: alpha features, Binary Authorization, Kubernetes dashboard,
# Alias IPs, client-certificate auth, legacy ABAC, intranode visibility,
# logging/monitoring, network policy (Dataplane V2 counts), private endpoint,
# private nodes, shielded nodes, control-plane authorized networks.
# Node pool checks: custom (non-default) service account, GKE metadata server,
# auto-repair, auto-upgrade, legacy metadata endpoints, COS_CONTAINERD image,
# integrity monitoring, secure boot.
#
# One line per cluster/node pool per failed check, so a finding can be traced
# to a resource. Compliance mapping: compliance/control-mapping.md.
#===============================================================================
set -uo pipefail
source "$(dirname "$0")/lib_audit.sh"

FOUND=false

JQ_FILTER='
  .[] as $c
  | ($c.name) as $n
  | (
    (
      (if $c.enableKubernetesAlpha == true then "alpha features enabled" else empty end),
      (if ($c.binaryAuthorization.evaluationMode // "DISABLED") == "DISABLED"
          and ($c.binaryAuthorization.enabled // false) != true
        then "Binary Authorization not enforced" else empty end),
      (if $c.addonsConfig.kubernetesDashboard.disabled == false then "Kubernetes dashboard enabled" else empty end),
      (if ($c.ipAllocationPolicy.useIpAliases // false) != true then "Alias IPs not enabled" else empty end),
      (if $c.masterAuth.clientCertificateConfig.issueClientCertificate == true then "client certificate authentication enabled" else empty end),
      (if $c.legacyAbac.enabled == true then "legacy ABAC authorization enabled" else empty end),
      (if ($c.networkConfig.enableIntraNodeVisibility // false) != true then "intranode visibility not enabled" else empty end),
      (if ($c.loggingService // "none") == "none" then "logging disabled" else empty end),
      (if ($c.monitoringService // "none") == "none" then "monitoring disabled" else empty end),
      (if ($c.networkPolicy.enabled // false) != true and ($c.networkConfig.datapathProvider // "") != "ADVANCED_DATAPATH"
        then "network policy not enabled (and not Dataplane V2)" else empty end),
      (if ($c.privateClusterConfig.enablePrivateEndpoint // false) != true then "private endpoint not enabled (public access allowed)" else empty end),
      (if ($c.privateClusterConfig.enablePrivateNodes // false) != true then "private nodes not enabled" else empty end),
      (if ($c.shieldedNodes.enabled // false) != true then "shielded nodes not enabled" else empty end),
      (if ($c.masterAuthorizedNetworksConfig.enabled // false) != true then "control plane authorized networks not enabled" else empty end)
    ) | "GKE cluster \($n): \(.)"
  ),
  ( $c.nodePools[]? as $p
    | ($p.config // {}) as $cfg
    | (
        (if ($cfg.serviceAccount // "default") == "default" or (($cfg.serviceAccount // "") | test("-compute@developer\\.gserviceaccount\\.com$"))
          then "uses the default compute service account" else empty end),
        (if ($cfg.workloadMetadataConfig.mode // "") != "GKE_METADATA" then "GKE metadata server not enabled" else empty end),
        (if ($p.management.autoRepair // false) != true then "auto-repair disabled" else empty end),
        (if ($p.management.autoUpgrade // false) != true then "auto-upgrade disabled" else empty end),
        (if ($cfg.metadata["disable-legacy-endpoints"] // "true") == "false" then "legacy metadata endpoints enabled" else empty end),
        (if (($cfg.imageType // "") | ascii_upcase) != "COS_CONTAINERD" then "image type is \($cfg.imageType // "unknown") (not COS_CONTAINERD)" else empty end),
        (if ($cfg.shieldedInstanceConfig.enableIntegrityMonitoring // false) != true then "integrity monitoring not enabled" else empty end),
        (if ($cfg.shieldedInstanceConfig.enableSecureBoot // false) != true then "secure boot not enabled" else empty end)
      ) | "GKE cluster \($n) node pool \($p.name): \(.)"
  )
'

for project in $AUDIT_PROJECTS; do
  CLUSTERS=$(gcloud container clusters list --project="$project" --format=json 2>"$ERR") \
    || { skip_check "$project" "GKE clusters"; continue; }
  [ -z "$CLUSTERS" ] || [ "$CLUSTERS" = "[]" ] && continue
  OUT=$(echo "$CLUSTERS" | jq -r "$JQ_FILTER" 2>"$ERR") \
    || { skip_check "$project" "parse GKE clusters"; continue; }
  if [ -n "$OUT" ]; then
    echo "$OUT" | sed "s/^/$project: /"
    FOUND=true
  fi
done

if [ "$FOUND" = false ]; then
  echo "No GKE hardening gaps found"
fi
