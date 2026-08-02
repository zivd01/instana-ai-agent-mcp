# Remediation MCP Server

> **Runaway AI Agent Remediation Engine — Kubernetes / OpenShift Native**
>
> An async Python MCP (Model Context Protocol) server over SSE transport that
> executes controlled Kubernetes remediation actions in response to runaway AI
> workload incidents detected by IBM Instana. Designed for use with AI Agent
> (BOB) and deployed **exclusively** via Kubernetes / OpenShift manifests.

[![Python](https://img.shields.io/badge/Python-3.11%2B-blue)](https://python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-teal)](https://fastapi.tiangolo.com)
[![MCP](https://img.shields.io/badge/MCP-1.0%2B-purple)](https://modelcontextprotocol.io)
[![OpenShift SCC](https://img.shields.io/badge/OpenShift-SCC%20restricted--v2-red)](https://docs.openshift.com)
[![Kubernetes](https://img.shields.io/badge/Kubernetes-1.25%2B-326CE5)](https://kubernetes.io)
[![pytest](https://img.shields.io/badge/tests-pytest%208-green)](https://pytest.org)

> **Enterprise Deployment Policy:** This service is orchestrated **exclusively** via
> `k8s-manifest.yaml`. No Docker Compose is used or supported in this environment.

---

## Table of Contents

1. [Pre-Flight Code Review Audit](#1-pre-flight-code-review-audit)
2. [Architecture Overview](#2-architecture-overview)
3. [Project Structure](#3-project-structure)
4. [Prerequisites](#4-prerequisites)
5. [Configuration & Secrets](#5-configuration--secrets)
6. [Running the Test Suite](#6-running-the-test-suite)
7. [Building the Container Image](#7-building-the-container-image)
8. [Kubernetes / OpenShift Deployment](#8-kubernetes--openshift-deployment)
9. [IBM Instana Integration](#9-ibm-instana-integration)
10. [MCP Tool Reference](#10-mcp-tool-reference)
11. [Security Model](#11-security-model)
12. [Troubleshooting](#12-troubleshooting)

---

## 1. Pre-Flight Code Review Audit

> *Acting as Expert Code Reviewer — architectural plan evaluated against FinOps,
> Security (OpenShift SCCs), and Resilience standards before implementation.*

### ✅ FinOps — Resource Optimisation

| Check | Assessment |
|---|---|
| CPU requests/limits | `50m` request / `500m` limit — I/O-bound workload; most time is idle. Burst headroom 10× for parallel tool dispatches. ✅ |
| Memory requests/limits | `128Mi` request / `256Mi` limit — Python + kubernetes-client baseline ~100 MB. Limit 2× to absorb large API responses. ✅ |
| HPA | Scales 1→3 on CPU 70% / memory 80% — handles mass-remediation events without over-provisioning in steady state. ✅ |
| Single worker | `uvicorn --workers 1` — horizontally scaled by Kubernetes HPA rather than vertically within the pod. Reduces per-pod memory footprint. ✅ |
| tmpfs volumes | `/tmp` mounted as `emptyDir.medium: Memory` — eliminates persistent disk I/O for a stateless process. ✅ |
| Multi-stage Dockerfile | Builder stage compiles deps; runtime stage carries only the venv + source. No pip, gcc, or devDependencies in the final image. ✅ |

### ✅ Security — OpenShift SCC + Kubernetes PSA Compliance

| Check | Assessment |
|---|---|
| Non-root execution | `runAsUser: 1001`, `runAsNonRoot: true` at both pod and container level. Compatible with OpenShift `restricted-v2` SCC. ✅ |
| No privilege escalation | `allowPrivilegeEscalation: false` — no setuid/setgid binary execution possible. ✅ |
| Read-only root FS | `readOnlyRootFilesystem: true` — `/tmp` is the only writable path (tmpfs). ✅ |
| Capability drop | `capabilities.drop: [ALL]` — no Linux capabilities granted. Zero NET_BIND_SERVICE needed (port 8080). ✅ |
| Seccomp profile | `seccompProfile: RuntimeDefault` — syscall surface reduced to container runtime allowlist. Required by PSA restricted profile. ✅ |
| Projected SA token | `automountServiceAccountToken: false` on ServiceAccount; projected token volume with 1h TTL used instead. Eliminates long-lived legacy tokens in etcd. ✅ |
| No hardcoded secrets | All credentials via `secretKeyRef`. Secret manifest contains placeholder only — intended for replacement with Vault/ESO/IBM SM. ✅ |
| Input validation | All Kubernetes resource names validated against RFC 1123 allowlist regex before any API call. Prevents shell metacharacter injection. ✅ |
| Namespace isolation | NetworkPolicy denies all inbound except from `aiops-monitoring` namespace. Denies all egress except K8s API (443/6443) and DNS (53). ✅ |
| PSA audit labels | Namespace carries `enforce: restricted`, `warn: restricted`, `audit: restricted` — violation events recorded to audit log. ✅ |

### ✅ Resilience

| Check | Assessment |
|---|---|
| Startup probe | 60-second budget (12 × 5s) before liveness takes over. Prevents premature pod kill during uvicorn initialisation. ✅ |
| Liveness probe | Restarts on consecutive `/health` failures. Detects hung event loop. ✅ |
| Readiness probe | Removes from Service endpoint slice while unhealthy. Prevents traffic routed to booting pods. ✅ |
| PodDisruptionBudget | `minAvailable: 1` — a remediation service must be available during node drains. ✅ |
| Rolling update | `maxUnavailable: 0` — zero-downtime deployments. ✅ |
| Non-destructive tools | `delete pod`, `delete deployment`, `exec` deliberately omitted. Only non-destructive API operations exposed. ✅ |
| Dry-run mode | `DRY_RUN=true` logs all K8s operations without executing them. Safe staging validation. ✅ |
| Error isolation | Each tool call error is caught and returned as a `TextContent` response. MCP host sees structured errors, not panics. ✅ |

### ⚠️ Known Acceptable Trade-offs

- **Single-file architecture (`server.py`):** Justified for a focused remediation server. Split into modules if the tool count exceeds ~10.
- **Kubernetes client lazy-init:** Initialises on first tool call, not at startup. Acceptable — allows the server to start and serve `/health` even if the K8s API is momentarily unavailable.
- **No mutual TLS between BOB and this server:** Deferred to the service mesh layer (Istio/OSSM). The Bearer token provides authentication; mTLS adds transport-layer mutual authentication.

---

## 2. Architecture Overview

### System Context

```
┌──────────────────────────────────────────────────────────────────────────────┐
│                    Kubernetes / OpenShift Cluster                            │
│                                                                              │
│  ┌─────────────────┐  CPU > 90%  ┌──────────────────────────────────────┐  │
│  │  AI Workload    │ ──────────► │  IBM Instana Agent (DaemonSet)       │  │
│  │  (Runaway Pod)  │  spans/logs │  collects metrics + distributed traces│  │
│  └─────────────────┘             └──────────────┬───────────────────────┘  │
│                                                  │ Webhook POST              │
│  ┌──────────────────────────────┐                │                           │
│  │  remediation-mcp             │                ▼                           │
│  │  Deployment (UID 1001)       │◄── MCP/SSE ──BOB / AI Agent Host          │
│  │  ClusterIP :8080             │   tool calls  │                            │
│  └────────────┬─────────────────┘               │                           │
│               │                                  │ instana-aiops-mcp         │
│               ▼  kubectl API (projected token)   │ analyze-alert →           │
│  ┌──────────────────────────┐                    │ IncidentReport            │
│  │  Kubernetes API Server   │                    │                           │
│  └──────────────────────────┘                    │                           │
│                                                  ▼                           │
│  ┌──────────────────────────────────────────────────────────────────────┐   │
│  │  BOB Decision Logic                                                   │   │
│  │  isRunawayAI=true + signal=RECURSIVE_API_LOOP →                      │   │
│  │  call remediation-mcp:restart_runaway_pod(pod_name, namespace)       │   │
│  └──────────────────────────────────────────────────────────────────────┘   │
└──────────────────────────────────────────────────────────────────────────────┘
```

### Two-Server Architecture

| Server | Language | Transport | Role |
|---|---|---|---|
| [`instana-aiops-mcp`](../instana-aiops-mcp) | TypeScript/Node.js | stdio | **Detect** — pulls Instana traces + metrics, 8-signal engine, returns `IncidentReport` |
| `remediation-mcp` *(this server)* | Python/FastAPI | HTTP/SSE | **Act** — receives tool calls from BOB, executes Kubernetes API operations |

### Signal → Tool Mapping

| `IncidentReport.primarySignal` | Remediation Tool | Action |
|---|---|---|
| `RECURSIVE_API_LOOP` | `restart_runaway_pod` | Rolling restart — breaks the loop |
| `CPU_SATURATION` | `restart_runaway_pod` | Rolling restart — clears hot compute state |
| `LLM_TOKEN_BURN` | `scale_deployment` (replicas=0) | Hard stop — ends all LLM API calls |
| `SUB_TASK_EXPLOSION` | `scale_deployment` (replicas=0) | Hard stop — drains task queue |
| `ERROR_RETRY_STORM` | `apply_rate_limit` + `restart_runaway_pod` | Rate-limit then restart |
| `MEMORY_LEAK` | `get_pod_logs` → `restart_runaway_pod` | Capture logs then restart |
| `DEEP_RECURSION` | `restart_runaway_pod` | Rolling restart — clears stack state |
| `LONG_RUNNING_TRACE` | `describe_workload` → assess → `restart_runaway_pod` | Describe first, then restart |

---

## 3. Project Structure

```
remediation-mcp/
├── server.py           ← Async FastAPI + MCP SSE server (single-file)
├── test_server.py      ← pytest test suite (4 layers: unit/integration/dispatch/security)
├── pytest.ini          ← pytest configuration (asyncio_mode=auto, marker definitions)
├── requirements.txt    ← Production + test dependencies, pinned
├── Dockerfile          ← Multi-stage, non-root UID 1001, OpenShift SCC-compliant
├── .dockerignore       ← Excludes .venv, __pycache__, secrets, docs from build context
├── k8s-manifest.yaml   ← Kubernetes-native manifests only (11 resources, no Compose)
└── README.md           ← This file
```

---

## 4. Prerequisites

### Runtime (Local Development)

| Requirement | Version | Purpose |
|---|---|---|
| Python | 3.11+ | Server runtime and test execution |
| pip | 23+ | Dependency installation |
| Docker or Podman | 24+ / 4+ | Container image build |

### Cluster (Deployment)

| Requirement | Details |
|---|---|
| Kubernetes | 1.25+ with PSA admission controller **or** OpenShift 4.12+ (K3s/OCP) |
| `kubectl` or `oc` | Matching cluster version |
| Container registry | Accessible from cluster nodes |
| Metrics Server | Required for HPA CPU/memory autoscaling |
| Network plugin | Supports `NetworkPolicy` (Calico, Cilium, OVN-Kubernetes, OVS-Multitenant) |

### Optional

| Tool | Purpose |
|---|---|
| [Stakater Reloader](https://github.com/stakater/Reloader) | Auto-restart on Secret/ConfigMap changes |
| [External Secrets Operator](https://external-secrets.io) | Sync secrets from Vault/IBM SM to Kubernetes |
| [Trivy](https://trivy.dev) | Container image vulnerability scanning |

---

## 5. Configuration & Secrets

All configuration is injected exclusively via environment variables. Zero hardcoded values.

### Environment Variable Reference

| Variable | Source | Default | Description |
|---|---|---|---|
| `REMEDIATION_API_KEY` | Secret `remediation-mcp-secrets` | *(none — auth disabled if unset)* | Bearer token for all MCP tool calls. **Required in production.** |
| `LOG_LEVEL` | ConfigMap `remediation-mcp-config` | `INFO` | `DEBUG` / `INFO` / `WARNING` / `ERROR` |
| `DRY_RUN` | ConfigMap `remediation-mcp-config` | `false` | Set `true` to log K8s actions without executing |
| `IN_CLUSTER_CONFIG` | ConfigMap `remediation-mcp-config` | `true` | Use projected ServiceAccount token (in-cluster) |
| `SERVER_PORT` | ConfigMap `remediation-mcp-config` | `8080` | Bind port |
| `KUBECONFIG` | *(unset in cluster)* | `~/.kube/config` | Local dev only — ignored when `IN_CLUSTER_CONFIG=true` |

### Creating the API Key Secret

```bash
# Generate a cryptographically strong key
API_KEY=$(python3 -c "import secrets; print(secrets.token_hex(32))")

# Create the Secret (before applying the manifest)
kubectl create secret generic remediation-mcp-secrets \
  --from-literal=REMEDIATION_API_KEY="$API_KEY" \
  --namespace aiops-remediation \
  --dry-run=client -o yaml | kubectl apply -f -

# Store the key — BOB / the MCP host must present it as a Bearer token
echo "Store this in your vault: $API_KEY"
```

### External Secrets (Production)

Replace the placeholder Secret in `k8s-manifest.yaml` with an `ExternalSecret` resource
that syncs from HashiCorp Vault, IBM Secrets Manager, or AWS Secrets Manager:

```yaml
# ExternalSecret (External Secrets Operator)
apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata:
  name: remediation-mcp-secrets
  namespace: aiops-remediation
spec:
  refreshInterval: 1h
  secretStoreRef:
    name: vault-backend         # your SecretStore name
    kind: ClusterSecretStore
  target:
    name: remediation-mcp-secrets
    creationPolicy: Owner
  data:
    - secretKey: REMEDIATION_API_KEY
      remoteRef:
        key: secret/remediation-mcp/config
        property: api_key
```

---

## 6. Running the Test Suite

### Install Test Dependencies

```bash
cd remediation-mcp

# Create and activate virtual environment
python3.11 -m venv .venv
source .venv/bin/activate          # Linux/macOS
# .\.venv\Scripts\Activate.ps1    # Windows PowerShell

# Install all dependencies (production + test, both in requirements.txt)
pip install -r requirements.txt
```

### Run the Full Suite

No cluster, no credentials, no Kubernetes required — `DRY_RUN=true` is the default
in `test_server.py`:

```bash
# Full suite with verbose output
DRY_RUN=true pytest test_server.py -v

# Expected output:
# test_server.py::TestValidateK8sName::test_valid_simple_name PASSED
# test_server.py::TestValidateK8sName::test_empty_string_raises PASSED
# test_server.py::TestValidateK8sName::test_shell_metacharacters_rejected[my pod] PASSED
# ... (all tests)
# ============ 60+ passed in 2.xx s ============
```

### Run Specific Test Layers

```bash
# Layer 1 only — pure unit tests (fastest, no I/O at all)
DRY_RUN=true pytest test_server.py -v -m unit

# Layer 2 only — HTTP endpoint integration tests
DRY_RUN=true pytest test_server.py -v -k "TestHealth or TestSse or TestMessages"

# Layer 3 only — tool dispatch tests
DRY_RUN=true pytest test_server.py -v -k "Tool or Dispatcher"

# Layer 4 only — security tests
DRY_RUN=true pytest test_server.py -v -k "TestAuthentication or TestInput"
```

### Coverage Report

```bash
DRY_RUN=true pytest test_server.py \
  --cov=server \
  --cov-report=term-missing \
  --cov-report=html:coverage-report \
  -v

# View HTML report
open coverage-report/index.html        # macOS
xdg-open coverage-report/index.html   # Linux
```

### What the Tests Cover

| Test Class | Layer | What It Validates |
|---|---|---|
| `TestValidateK8sName` | Unit | RFC 1123 allowlist, whitespace trimming, shell metacharacter rejection |
| `TestValidateReplicaCount` | Unit | Bounds 0–100, float rejection |
| `TestValidateTailLines` | Unit | Bounds 1–5000 |
| `TestDeriveDeploymentName` | Unit | Pod-name → Deployment-name stripping algorithm |
| `TestHealthEndpoint` | Integration | HTTP 200, response schema, no-auth requirement for probes |
| `TestSseEndpoint` | Integration | SSE stream headers, auth enforcement |
| `TestMessagesEndpoint` | Integration | Route existence, auth enforcement |
| `TestRestartRunawayPodTool` | Dispatch | K8s adapter called with correct args, derived name, explicit name, error propagation |
| `TestScaleDeploymentTool` | Dispatch | Scale to 0 FinOps warning, bounds validation |
| `TestCordonNodeTool` | Dispatch | Adapter called, uncordon hint in response |
| `TestGetPodLogsTool` | Dispatch | Default/custom tail_lines, invalid tail rejection |
| `TestDescribeWorkloadTool` | Dispatch | JSON code block in response |
| `TestApplyRateLimitTool` | Dispatch | enable/disable paths |
| `TestCallToolDispatcher` | Error Contract | ValueError → TextContent, K8sError → TextContent, RuntimeError → TextContent |
| `TestAuthentication` | Security | 401 no-header, 403 wrong-token, 401 missing-Bearer-prefix, /health bypasses auth |
| `TestInputSanitisationEndToEnd` | Security | 5 injection payloads rejected before K8s adapter is called |
| `TestDryRunMode` | Dry-run | No K8s calls made, `[DRY-RUN]` prefix in all responses |

---

## 7. Building the Container Image

### Build

```bash
cd remediation-mcp

# Verify .dockerignore is present (prevents .venv and secrets from entering context)
ls -la .dockerignore

# Single-arch build (local testing)
docker build --tag remediation-mcp:1.0.0 .

# Production build (AMD64 — most Kubernetes nodes)
docker build \
  --platform linux/amd64 \
  --tag your-registry.io/aiops/remediation-mcp:1.0.0 \
  .
```

### Vulnerability Scan (Required Before Push)

```bash
trivy image \
  --exit-code 1 \
  --severity HIGH,CRITICAL \
  --ignore-unfixed \
  your-registry.io/aiops/remediation-mcp:1.0.0
```

### Push to Registry

```bash
docker push your-registry.io/aiops/remediation-mcp:1.0.0

# OpenShift internal registry
podman push \
  remediation-mcp:1.0.0 \
  default-route-openshift-image-registry.apps.<cluster>/<namespace>/remediation-mcp:1.0.0
```

### Verify Non-Root and Read-Only Constraints

```bash
# Must print uid=1001(appuser)
docker run --rm --entrypoint id remediation-mcp:1.0.0

# Must fail with PermissionError (proves readOnlyRootFilesystem)
docker run --rm --read-only remediation-mcp:1.0.0 \
  python -c "open('/app/test.txt', 'w')"
```

---

## 8. Kubernetes / OpenShift Deployment

### Step 1 — Update the Image Reference

```bash
sed -i 's|your-registry.io/aiops/remediation-mcp:1.0.0|<your-actual-registry-image>|g' \
  k8s-manifest.yaml
```

### Step 2 — Validate the Manifest (Dry Run)

```bash
# Kubernetes
kubectl apply -f k8s-manifest.yaml --dry-run=server --validate=true

# OpenShift
oc apply -f k8s-manifest.yaml --dry-run=server --validate=true
```

### Step 3 — Create the API Key Secret

> The placeholder in `k8s-manifest.yaml` must be replaced before this step.
> Either edit the manifest directly (not recommended for prod) or use:

```bash
API_KEY=$(python3 -c "import secrets; print(secrets.token_hex(32))")

# Kubernetes
kubectl create secret generic remediation-mcp-secrets \
  --from-literal=REMEDIATION_API_KEY="$API_KEY" \
  --namespace aiops-remediation \
  --dry-run=client -o yaml | kubectl apply -f -

# OpenShift
oc create secret generic remediation-mcp-secrets \
  --from-literal=REMEDIATION_API_KEY="$API_KEY" \
  -n aiops-remediation \
  --dry-run=client -o yaml | oc apply -f -
```

### Step 4 — Apply All Manifests

```bash
# Kubernetes
kubectl apply -f k8s-manifest.yaml

# OpenShift (oc is a superset of kubectl; both work)
oc apply -f k8s-manifest.yaml
```

Resources are applied in document order (Namespace first, which is correct).

### Step 5 — Verify the Rollout

```bash
# Watch the rollout
kubectl rollout status deployment/remediation-mcp \
  -n aiops-remediation \
  --timeout=120s

# Verify pod is running as UID 1001
kubectl get pods -n aiops-remediation -l app=remediation-mcp
kubectl exec -n aiops-remediation \
  $(kubectl get pod -n aiops-remediation -l app=remediation-mcp -o name | head -1) \
  -- id

# Confirm /health is responding
kubectl exec -n aiops-remediation \
  $(kubectl get pod -n aiops-remediation -l app=remediation-mcp -o name | head -1) \
  -- wget -qO- http://localhost:8080/health
```

### Step 6 — OpenShift SCC Verification

```bash
# Verify the pod uses restricted-v2 SCC (not anyuid or privileged)
oc get pod -n aiops-remediation -l app=remediation-mcp \
  -o jsonpath='{.items[0].metadata.annotations.openshift\.io/scc}'
# Expected: restricted-v2

# If admission is denied, explicitly grant the SCC to the ServiceAccount:
oc adm policy add-scc-to-user restricted-v2 \
  -z remediation-mcp-sa \
  -n aiops-remediation
```

### Step 7 — Register with BOB / MCP Host

The server is accessible within the cluster at:
`http://remediation-mcp.aiops-remediation.svc.cluster.local:8080`

Add it to your MCP host configuration:

```json
{
  "mcpServers": {
    "remediation": {
      "url": "http://remediation-mcp.aiops-remediation.svc.cluster.local:8080/sse",
      "headers": {
        "Authorization": "Bearer <REMEDIATION_API_KEY>"
      }
    }
  }
}
```

### Teardown

```bash
# Kubernetes
kubectl delete -f k8s-manifest.yaml

# OpenShift
oc delete -f k8s-manifest.yaml
```

---

## 9. IBM Instana Integration

### Architecture

```
IBM Instana Smart Alert
        │
        │  Webhook POST (JSON event payload)
        ▼
  BOB / AI Agent Host
        │
        ├─ calls instana-aiops-mcp:analyze-alert
        │   └─ returns IncidentReport { isRunawayAI: true, primarySignal: "..." }
        │
        └─ calls remediation-mcp:<tool>
            └─ executes Kubernetes API operation
```

### Step 1 — Label AI Workloads in Kubernetes

```yaml
# Add to your AI workload Deployment labels:
labels:
  app: my-ai-agent
  workload-type: ai          # Instana filter dimension
  cost-center: ml-team       # FinOps chargeback
```

### Step 2 — Configure Instana Smart Alerts

Navigate to **Instana UI → Settings → Smart Alerts → Create Smart Alert**.

#### CPU Saturation (→ `restart_runaway_pod`)

```
Alert Type:   Infrastructure
Scope:        Kubernetes Pods — label: workload-type = ai
Metric:       CPU Usage (%)
Condition:    > 90% sustained for 5 minutes
Severity:     Critical (10)
Alert Title:  High CPU on AI Pod — possible runaway loop
```

#### LLM Token Burn (→ `scale_deployment` replicas=0)

```
Alert Type:   Application
Scope:        Services — label: workload-type = ai
Metric:       Outbound Call Rate (calls/min)
Condition:    > 500 calls/min sustained for 2 minutes
Severity:     Critical (10)
Alert Title:  Excessive LLM API calls — possible token burn
```

#### Memory Growth (→ `restart_runaway_pod`)

```
Alert Type:   Infrastructure
Scope:        Kubernetes Pods — label: workload-type = ai
Metric:       Memory Usage (%)
Condition:    > 85% trending upward for 10 minutes
Severity:     Warning (5)
Alert Title:  Memory growth on AI Pod
```

### Step 3 — Configure the Webhook Alert Channel

1. Navigate to **Settings → Alert Channels → Add Alert Channel → Webhook**
2. Set **Webhook URL** to BOB's inbound endpoint
3. Set **Method**: `POST`
4. Set **Header**: `Content-Type: application/json`
5. Select **Default Instana Payload**
6. Click **Test** → verify 2xx response → **Save**

### Step 4 — Sample Instana Webhook Payload

```json
{
  "id": "evt-k8s-cpu-7a2bc1",
  "title": "High CPU on AI Pod — possible runaway loop",
  "type": "ISSUE",
  "severity": 10,
  "startTime": "2025-08-02T14:23:00Z",
  "problem": "CPU utilization exceeded 90% on pod ai-agent-7d9f4b-xkj9m for 5 minutes",
  "entity": {
    "entityId": "snap-abc123def456",
    "entityType": "kubernetesDeployment",
    "label": "ai-agent-service",
    "namespace": "production",
    "podName": "ai-agent-service-7d9f4b-xkj9m",
    "serviceName": "ai-agent-service",
    "serviceId": "svc-xyz789"
  }
}
```

---

## 10. MCP Tool Reference

All tools communicate via `GET /sse` + `POST /messages`.
Authentication: `Authorization: Bearer <REMEDIATION_API_KEY>`.

> ⚠️ All tools are **non-destructive**. No `delete`, no `exec` operations are exposed.
> All generated `kubectl` commands in tool responses require human approval before execution.

| Tool | Trigger Signal | Action | K8s API Call |
|---|---|---|---|
| `restart_runaway_pod` | `RECURSIVE_API_LOOP`, `CPU_SATURATION` | Rolling restart of owning Deployment | `PATCH deployment` annotation |
| `scale_deployment` | `LLM_TOKEN_BURN`, `SUB_TASK_EXPLOSION` | Scale to N replicas (0 = suspend) | `PATCH deployment/scale` |
| `cordon_node` | Node resource exhaustion | Mark node unschedulable | `PATCH node` |
| `get_pod_logs` | `MEMORY_LEAK` (pre-restart) | Return last N log lines | `GET pods/log` |
| `describe_workload` | `LONG_RUNNING_TRACE` | Return Deployment JSON | `GET deployment` |
| `apply_rate_limit` | `ERROR_RETRY_STORM` | Patch runtime ConfigMap | `PATCH configmap` |

---

## 11. Security Model

| Control | Implementation |
|---|---|
| **Non-root UID 1001** | `runAsUser: 1001` at pod + container level. OpenShift restricted-v2 SCC compliant. |
| **Read-only root FS** | `readOnlyRootFilesystem: true`. Only `/tmp` (tmpfs) writable. |
| **No capabilities** | `capabilities.drop: [ALL]`. Zero Linux capabilities granted. |
| **No privilege escalation** | `allowPrivilegeEscalation: false`. |
| **Seccomp** | `RuntimeDefault` at both pod and container level. |
| **Projected SA token** | 1-hour TTL, bound to pod. Legacy auto-mount disabled. |
| **No delete/exec** | Absent from ClusterRole verbs and MCP tool set by design. |
| **Input validation** | RFC 1123 allowlist on all K8s names before any API call. |
| **Bearer auth** | All MCP endpoints require `Authorization: Bearer <key>` when `REMEDIATION_API_KEY` is set. `/health` exempt (K8s probes). |
| **NetworkPolicy** | Ingress from `aiops-monitoring` namespace only. Egress to K8s API + DNS only. |
| **No secrets in env blocks** | Secret values via `secretKeyRef` only. ConfigMap carries non-secret tuning. |
| **Audit labels** | `pod-security.kubernetes.io/audit: restricted` on namespace. |

---

## 12. Troubleshooting

### View Logs

```bash
# Kubernetes
kubectl logs -n aiops-remediation \
  -l app=remediation-mcp \
  --follow --timestamps

# OpenShift
oc logs -n aiops-remediation \
  -l app=remediation-mcp \
  --follow

# Logs from the previous (crashed) pod
kubectl logs -n aiops-remediation \
  -l app=remediation-mcp \
  --previous
```

### Pod Not Starting

```bash
kubectl describe pod -n aiops-remediation -l app=remediation-mcp
kubectl get events -n aiops-remediation --sort-by='.lastTimestamp'
```

Common causes:
- `Secret` missing — run Step 3 of deployment instructions
- `ImagePullBackOff` — update image reference in `k8s-manifest.yaml`
- Init container failure — check init container logs:
  ```bash
  kubectl logs -n aiops-remediation \
    $(kubectl get pod -n aiops-remediation -l app=remediation-mcp -o name | head -1) \
    -c api-connectivity-check
  ```

### 401 / 403 on MCP Tool Calls

```bash
# Verify Secret has the correct key
kubectl get secret remediation-mcp-secrets -n aiops-remediation \
  -o jsonpath='{.data.REMEDIATION_API_KEY}' | base64 -d
```

Ensure BOB sends: `Authorization: Bearer <exact-same-key>`.

### Tool Returns "Kubernetes API error"

```bash
# Test ServiceAccount permissions
kubectl auth can-i patch deployments \
  --as=system:serviceaccount:aiops-remediation:remediation-mcp-sa \
  -n production

kubectl auth can-i get pods/log \
  --as=system:serviceaccount:aiops-remediation:remediation-mcp-sa \
  -n production
# If 'no' — re-apply k8s-manifest.yaml ClusterRole/ClusterRoleBinding
```

### OpenShift SCC Rejection

```bash
# Check which SCC the pod is running under
oc get pod -n aiops-remediation -l app=remediation-mcp \
  -o jsonpath='{.items[0].metadata.annotations.openshift\.io/scc}'

# Grant the correct SCC if rejected
oc adm policy add-scc-to-user restricted-v2 \
  -z remediation-mcp-sa \
  -n aiops-remediation
```

### Verify All Resources Were Created

```bash
kubectl get all,networkpolicy,hpa,pdb,sa,clusterrole,clusterrolebinding \
  -n aiops-remediation \
  -l app=remediation-mcp
```

---

## Contributing

- Add new tools: (1) `Tool` entry in `list_tools()`, (2) branch in `_dispatch()`,
  (3) method in `KubernetesAdapter`, (4) test class in `test_server.py`.
- All new tools must call `_validate_k8s_name()` on every user-supplied resource name.
- Destructive operations (`delete`, `exec`) require explicit security review sign-off.
- Run `DRY_RUN=true pytest test_server.py` and confirm all tests pass before opening a PR.

---

## License

MIT © IBM Corporation

---

*Companion detection server: [`instana-aiops-mcp`](../instana-aiops-mcp/README.md)*
*IBM Instana documentation: https://www.ibm.com/docs/en/instana-observability*
*MCP protocol specification: https://modelcontextprotocol.io*
