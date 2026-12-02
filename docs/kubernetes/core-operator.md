# Core workload bindings

Apply the Core bindings migration `20261201000001` and workload audit projection migration `20261201000002` before enabling the Agent CSI profile. Complete the existing typed runtime authorization preflight if Core has yet to record the `typed_runtime_authorization` gate. A capable Agent requests `kubernetes_read_v1` and `access_audit_v1` on its existing mTLS runtime connection. A migrated Core with the typed gate acknowledges both. Missing negotiation stops workload delivery.

## Provision delegation and policies

Use the existing Caddy mTLS management ingress and keep its session cookie and CSRF token for mutations. Get `csrf_token` from `GET /v1/sys/csrf-token` and send it in `X-CSRF-Token`. Use `Accept: application/json` and send mutation bodies as `application/json`.

| Method and path | JSON body |
| --- | --- |
| `POST /admin/api/kubernetes/clusters` | `id` (operator-assigned UUID), `name`, optional `enabled` |
| `POST /admin/api/kubernetes/nodes` | `cluster_id`, `agent_id` (Core's internal Agent row UUID), `node_name`, `node_uid`, optional `enabled` |
| `POST /admin/api/kubernetes/workloads` | `cluster_id`, `namespace`, `service_account_name`, `service_account_uid`, optional `enabled` |
| `GET /admin/api/kubernetes/{clusters,nodes,workloads}/:id` | Empty |
| `PATCH /admin/api/kubernetes/{clusters,nodes,workloads}/:id` | Any mutable fields from create. Set `enabled` to `false` to disable the binding. |
| `POST /admin/api/kubernetes/workloads/:id/policies` | `name`, `allowed_secrets` (1–32 existing Core static path patterns), optional `deny_policy` |

Cluster IDs and binding row IDs stay fixed. Record the IDs returned during provisioning. Copy the live Node and ServiceAccount UIDs from `kubectl get node "$node_name" -o jsonpath='{.metadata.uid}'` and `kubectl -n "$namespace" get serviceaccount "$service_account" -o jsonpath='{.metadata.uid}'`. Apply a binding update when an object is replaced and its new UID is intentionally authorized. A disabled binding grants no access. The database permits one enabled Node delegation per Agent and one Agent for each enabled Node name and UID in a cluster.

Grant `read` on the same static path through the existing Agent-scoped policy flow. Then create a workload policy through the endpoint above. Core stores the workload association as `kubernetes_workload:<binding UUID>` in the existing policy `entity_bindings` and returns the subject with the binding. To associate an existing policy, call the operator-side `SecretHub.Core.Policies.bind_policy_to_entity/2` with that subject. Existing global denies apply. Global allows cover the Agent policy gate when applicable, and each workload still needs an explicitly associated allow. Delete an obsolete workload-only policy or replace its explicit associations. Removing its last explicit association cannot convert it into a global policy.

For example, `POST /admin/api/kubernetes/workloads/$workload_id/policies` with the following body allows just the selected source path for the ServiceAccount in the binding.

```json
{"name":"payments-csi-read","allowed_secrets":["prod.payments.db"]}
```

The workload read response reports an authorization revision that advances with binding and associated policy changes. Binding API responses report the metadata row revision. Signed `kubernetes.binding_changed` management events identify the record, action, enabled state, and metadata revision. Workload secret reads use schema v3, with correlation IDs and Agent-attested attribution. Core accepts assertions verified no more than five seconds in the future. The assertion expires no later than 30 seconds after verification or the Kubernetes token's expiry, whichever comes first. Core serves only the current static version, with the current static publication string-map limits. Historical static values with the compatible string-map shape and no stored format are reported as `structured`.

## Disable or roll back

Disable the cluster, Node delegation, or exact workload binding to block subsequent Core reads. Follow the main deployment procedure to stop new provider deliveries and drain and acknowledge durable v3 journals while a compatible Core is still serving uploads. Keep the additive migrations if v3 evidence remains retained. The audit migration refuses to remove the projection columns while that evidence exists. Dropping the bindings migration also requires explicitly removing all typed Kubernetes policy associations, with workload-only policies deleted rather than converted to global grants. Binding and projection rollback does not delete authoritative static values.
