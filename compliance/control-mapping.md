# Compliance mapping: Vanta GCP tests

Which audit script gives evidence for each of the GCP tests in Vanta. The test
list was pulled from Vanta on 2026-12-22 (60 tests with the GCP integration).
Use it when a Vanta test fails and you want the resource-level list behind it,
or when deciding which check is missing.

These scripts check configuration only, with the same read-only access as the
rest of the repo. They are a way to find the failing resources faster than the
Vanta UI, not a substitute for Vanta's own test results, and Vanta's test
logic can differ in detail from the checks here.

| Vanta test | Test ID | Script | Coverage |
|---|---|---|---|
| Cloud storage redundant backup enabled (GCP) | `gcp-cloud-storage-redundant-backup` | `backup_resilience_audit.sh` (new) | Covered |
| Cloud SQL redundant backup enabled (GCP) | `gcp-cloud-sql-redundant-backup` | `backup_resilience_audit.sh` (new) | Covered |
| Daily SQL database backups enabled (GCP) | `daily-database-backups-config-gcp` | `backup_resilience_audit.sh` (new) | Covered: automated backups enabled; replicas skipped |
| Storage data versioned or retained (GCP) | `storage-buckets-are-versioned-config-gcp` | `backup_resilience_audit.sh` (new) | Covered |
| Managed Instance Groups have autoscaling enabled (GCP) | `gcp-migs-autoscaling-enabled` | `compute_hygiene_audit.sh` (new) | Covered |
| GCP Compute Engine instances have required labels (GCP) | `gcp-compute-engine-labeled` | `compute_hygiene_audit.sh` (new) | Covered: GKE-managed nodes skipped unless INCLUDE_GKE_NODES=true |
| Compute instance firewall rules do not allow public port 22 (GCP) | `firewall-config-default-deny-gcp` | `firewall_public_audit.sh` | Covered |
| Compute instances public ports restricted (GCP) | `gcp-computeinstance-ports-restricted` | `firewall_public_audit.sh` | Covered: flags every rule open to the internet, sensitive ports marked |
| GKE clusters do not have alpha features enabled. | `gcp-kubernetes-cluster-no-alpha-clusters` | `gke_hardening_audit.sh` (new) | Covered |
| GKE clusters enforce use of binary authorization | `gcp-kubernetes-cluster-enforce-binary-authorization` | `gke_hardening_audit.sh` (new) | Covered |
| GKE clusters use custom service accounts with minimum necessary permissions | `gcp-kubernetes-node-custom-service-account` | `gke_hardening_audit.sh` (new) | Covered |
| GKE Kubernetes Web UI (Dashboard) is disabled | `gcp-kubernetes-cluster-web-ui-disabled` | `gke_hardening_audit.sh` (new) | Covered |
| GKE Metadata Server is enabled | `gcp-kubernetes-node-metadata-server-enabled` | `gke_hardening_audit.sh` (new) | Covered |
| GKE node pools have auto-repair enabled | `gcp-kubernetes-node-auto-repair-enabled` | `gke_hardening_audit.sh` (new) | Covered |
| GKE node pools have auto-upgrade enabled | `gcp-kubernetes-node-auto-upgrade-enabled` | `gke_hardening_audit.sh` (new) | Covered |
| GKE nodes disable legacy Compute Engine metadata APIs | `gcp-kubernetes-node-legacy-metadata-endpoint-disabled` | `gke_hardening_audit.sh` (new) | Covered |
| GKE nodes use Container-Optimized OS (cos_containerd) | `gcp-kubernetes-node-cos-containerd-enabled` | `gke_hardening_audit.sh` (new) | Covered |
| Kubernetes clusters have Alias IPs enabled (GCP) | `gcp-kubernetes-cluster-alias-ips-enabled` | `gke_hardening_audit.sh` (new) | Covered |
| Kubernetes clusters have client certificate authentication disabled (GCP) | `gcp-kubernetes-cluster-client-certificates-auth-disabled` | `gke_hardening_audit.sh` (new) | Covered |
| Kubernetes clusters have control plane with authorized networks enabled (GCP) | `gcp-kubernetes-cluster-control-plane-authorized-networks` | `gke_hardening_audit.sh` (new) | Covered; Also in `network_exposure_audit.sh` |
| Kubernetes clusters have Intranode Visibility enabled (GCP) | `gcp-kubernetes-cluster-intranode-visibility-enabled` | `gke_hardening_audit.sh` (new) | Covered |
| Kubernetes clusters have legacy authorization disabled (GCP) | `gcp-kubernetes-cluster-legacy-auth-disabled` | `gke_hardening_audit.sh` (new) | Covered |
| Kubernetes clusters have logging and cloud monitoring enabled (GCP) | `gcp-kubernetes-cluster-enable-logging` | `gke_hardening_audit.sh` (new) | Covered |
| Kubernetes clusters have Network Policy enabled (GCP) | `gcp-kubernetes-cluster-network-policy-enabled` | `gke_hardening_audit.sh` (new) | Covered |
| Kubernetes clusters have Private Endpoint enabled and Public Access disabled (GCP) | `gcp-kubernetes-cluster-private-endpoint-enabled` | `gke_hardening_audit.sh` (new) | Covered; Also in `network_exposure_audit.sh` |
| Kubernetes clusters have Private Nodes enabled (GCP) | `gcp-kubernetes-cluster-private-nodes-enabled` | `gke_hardening_audit.sh` (new) | Covered |
| Kubernetes clusters have Shielded Nodes enabled (GCP) | `gcp-kubernetes-cluster-shielded-nodes-enabled` | `gke_hardening_audit.sh` (new) | Covered |
| Kubernetes nodes have Integrity Monitoring enabled (GCP) | `gcp-kubernetes-node-integrity-monitoring-enabled` | `gke_hardening_audit.sh` (new) | Covered |
| Kubernetes nodes have Secure Boot enabled (GCP) | `gcp-kubernetes-node-secure-boot-enabled` | `gke_hardening_audit.sh` (new) | Covered |
| Load balancers enforce TLS 1.2 or higher (GCP) | `gcp-load-balancer-frontend-tls-12-enforced` | `lb_tls_audit.sh` (new) | Covered |
| Log sink destinations should be tracked by Vanta (GCP) | `logs-sink-destinations-tracked-gcp` | `log_sink_audit.sh` (new) | Covered: destination project must be in the org (a proxy for "known to Vanta") |
| Only authorized users can access log sinks (GCP) | `logs-centrally-stored-authorization-gcp` | `log_sink_audit.sh` (new) | Covered |
| Only authorized users can access tracked log sinks (GCP) | `logs-sink-destinations-authorization-gcp` | `log_sink_audit.sh` (new) | Covered: Cloud Storage and Pub/Sub destinations |
| Logs retained for 365 days (GCP) | `logs-retained-for-twelve-months-config-gcp` | `log_sink_audit.sh` (new), `logging_config_audit.sh` | Partial: checks retention of sink destination log buckets, not that every project has a qualifying sink |
| Audit Logs tracks all configuration and data accesses (GCP) | `gcp-cloud-audit-logs-admin-activity-data-access` | `logging_config_audit.sh` | Partial: checks Data Access config for key services (IAM, Storage, KMS, Secret Manager, BigQuery), not every service or exempted principals |
| Instance CPU monitored (GCP) | `servers-monitored-and-alarmed-config-cpu-gcp` | `monitoring_alert_audit.sh` (new) | Covered |
| Messaging queue message age monitored (GCP) | `pubsub-subscriptions-monitored-and-alarmed-config-age` | `monitoring_alert_audit.sh` (new) | Covered |
| NoSQL database read frequency monitored (GCP) | `nosql-firestore-monitored-and-alarmed-config-read-gcp` | `monitoring_alert_audit.sh` (new) | Covered |
| NoSQL database read volume monitored (GCP) | `nosql-datastore-monitored-and-alarmed-config-read-gcp` | `monitoring_alert_audit.sh` (new) | Covered |
| NoSQL database write frequency monitored (GCP) | `nosql-firestore-monitored-and-alarmed-config-write-gcp` | `monitoring_alert_audit.sh` (new) | Covered |
| NoSQL database write volume monitored (GCP) | `nosql-datastore-monitored-and-alarmed-config-write-gcp` | `monitoring_alert_audit.sh` (new) | Covered |
| SQL database CPU monitored (GCP) | `mysql-database-monitored-and-alarmed-config-cpu-gcp` | `monitoring_alert_audit.sh` (new) | Covered for Cloud SQL; Cloud Spanner is not checked |
| SQL database free storage space monitored (GCP) | `mysql-database-monitored-and-alarmed-config-storage-space-gcp` | `monitoring_alert_audit.sh` (new) | Covered for Cloud SQL; Cloud Spanner is not checked |
| SQL database I/O monitored (GCP) | `mysql-database-monitored-and-alarmed-config-io-gcp` | `monitoring_alert_audit.sh` (new) | Covered |
| SQL database memory utilization monitored (GCP) | `mysql-database-monitored-and-alarmed-config-free-memory-gcp` | `monitoring_alert_audit.sh` (new) | Covered |
| Critical IAM roles not granted to service accounts (GCP) | `no-nonindividual-primitive-roles-gcp` | `privileged_roles_audit.sh`, `service_account_audit.sh` | Covered |
| IAM Policy bindings do not contain universal role grants (GCP) | `no-allusers-policy-bindings-gcp` | `public_access_audit.sh`, `org_wide_iam_audit.sh` | Covered |
| Cloud infrastructure linked to Vanta | `infra-linked-to-vanta` | None needed | Vanta integration setting, not a GCP configuration |
| Compute instances assigned to VPCs (GCP) | `firewall-config-acl-gcp` | None needed | GCP guarantees every instance sits in a VPC network |
| Datastore Projects encrypted (GCP) | `gcp-datastore-encryption` | None needed | Always passes: GCP encrypts Datastore by default |
| Firestore Projects encrypted (GCP) | `gcp-firestore-encryption` | None needed | Always passes: GCP encrypts Firestore by default |
| Inventory items have active owners | `inventory-list-owners` | None needed | Vanta inventory data, not a GCP configuration |
| Inventory items have descriptions | `inventory-list-descriptions` | None needed | Vanta inventory data, not a GCP configuration |
| Inventory list tracks resources that contain user data | `inventory-list-user-data` | None needed | Vanta inventory data, not a GCP configuration |
| Logs are centrally stored (GCP) | `logs-centrally-stored-config-gcp` | None needed | Always passes: Cloud Logging stores logs centrally by default |
| Service accounts used (GCP) | `infra-unique-accounts-roles-gcp` | None needed | Always passes: all GCP access goes through IAM |
| SSL/TLS on admin page of infrastructure console (GCP) | `require-admin-encrypted-iaas-gcp` | None needed | Always passes: the GCP console is HTTPS only |
| User data in Google Cloud Storage is encrypted at rest (GCP) | `storage-buckets-are-encrypted-config-gcp` | None needed | Always passes: Cloud Storage is encrypted by default |
| User data is encrypted at rest (GCP) | `customer-data-encrypted-at-rest-config-gcp` | None needed | Always passes: GCP encrypts data at rest by default |
| Vulnerability scanner linked to Vanta | `vulnerability-scanner-linked-to-vanta` | None needed | Vanta integration setting, not a GCP configuration |

## Known differences

- GKE-managed nodes and Dataflow worker groups are real VMs and managed
  instance groups to Vanta; `compute_hygiene_audit.sh` skips GKE nodes by
  default for the label check (they take labels from the node pool).
- `monitoring_alert_audit.sh` looks only at alert policies in the project that
  owns the resource. A project monitored through another project's metrics
  scope will show as uncovered.
- Cloud Spanner is covered by two Vanta alert tests but not by this repo.
