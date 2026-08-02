# Instana AIOps MCP Server

> **Runaway AI Agent Detection for Kubernetes Workloads via IBM Instana**
>
> An [MCP (Model Context Protocol)](https://modelcontextprotocol.io) server that ingests IBM Instana
> alert payloads, correlates distributed traces and infrastructure metrics, and produces structured
> incident reports identifying runaway AI agents — including root-cause assessment, FinOps cost
> impact, and prioritised remediation runbooks.

[![Node.js](https://img.shields.io/badge/Node.js-24%2B-brightgreen)](https://nodejs.org)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.4%2B-blue)](https://www.typescriptlang.org)
[![MCP SDK](https://img.shields.io/badge/MCP%20SDK-1.0%2B-purple)](https://modelcontextprotocol.io)
[![License](https://img.shields.io/badge/License-MIT-lightgrey)](LICENSE)

---

## Table of Contents

1. [Architecture & Overview](#1-architecture--overview)
2. [Prerequisites](#2-prerequisites)
3. [Configuration & Secrets Management](#3-configuration--secrets-management)
4. [Running the Agent](#4-running-the-agent)
   - [4.0 Containerisation](#40-containerisation) ← **new**
   - [4.1 Local Development (no container)](#41-local-development-no-container)
   - [4.2 Production Deployment on Kubernetes / OpenShift](#42-production-deployment-on-kubernetes--openshift)
5. [IBM Instana Integration Guide](#5-ibm-instana-integration-guide)
6. [MCP Tool Reference](#6-mcp-tool-reference)
7. [Detection Engine Reference](#7-detection-engine-reference)
8. [Troubleshooting & Logging](#8-troubleshooting--logging)

---

## 1. Architecture & Overview

### Purpose

Modern AI workloads running on Kubernetes — LangChain agents, AutoGen crews, LangGraph graphs,
and custom LLM orchestration pipelines — can enter pathological states that are invisible to
traditional infrastructure monitoring:

| Failure Mode | Observable Symptom | Financial Impact |
|---|---|---|
| Infinite tool-use loop | CPU at 100%, identical traces repeating | LLM API tokens consumed at N×normal rate |
| Hallucination spiral | Deep recursive span trees, long trace durations | Unbounded OpenAI / Anthropic / Bedrock spend |
| Sub-task explosion | Exponential child span fan-out | Parallel compute cost multiplied |
| Retry storm | >40% span error rate, network saturation | Wasted compute + potential rate-limit penalties |
| Memory context leak | Monotonically growing heap | Node OOMKill, pod restart cascades |

This server closes the gap between infrastructure observability (IBM Instana) and AI operational
awareness by providing an AI-native analysis layer that understands *why* a pod is consuming
excessive resources, not just *that* it is.

### Bidirectional Telemetry Flow

```
┌──────────────────────────────────────────────────────────────────────────────┐
│                           Kubernetes / OpenShift Cluster                     │
│                                                                              │
│  ┌─────────────────┐    traces/metrics    ┌──────────────────────────────┐  │
│  │  AI Workload    │ ──────────────────►  │    IBM Instana Agent (DaemonSet)│ │
│  │  (LLM Agent Pod)│                      │    collects spans, CPU, mem  │  │
│  └─────────────────┘                      └──────────────┬───────────────┘  │
│                                                          │                   │
└──────────────────────────────────────────────────────────┼───────────────────┘
                                                           │ REST API + Webhooks
                                                           ▼
                                              ┌────────────────────────┐
                                              │   IBM Instana SaaS /   │
                                              │   On-Prem Backend      │
                                              │                        │
                                              │  Smart Alerts  ──────► Webhook POST
                                              │  Trace Storage         (JSON payload)
                                              │  Metric Time-Series    │
                                              └──────────┬─────────────┘
                                                         │
                          ┌──────────────────────────────▼──────────────────────────┐
                          │            instana-aiops-mcp  (this server)              │
                          │                                                          │
                          │  ┌──────────────┐   ┌──────────────┐  ┌─────────────┐  │
                          │  │ analyze-alert│   │ query-traces │  │query-metrics│  │
                          │  │    tool      │   │    tool      │  │    tool     │  │
                          │  └──────┬───────┘   └──────┬───────┘  └──────┬──────┘  │
                          │         │                   │                 │          │
                          │         └───────────────────▼─────────────────┘          │
                          │                    Detection Engine                       │
                          │         ┌─────────────────────────────────────┐          │
                          │         │  8 signals × confidence scoring     │          │
                          │         │  FinOps impact assessment           │          │
                          │         │  Remediation playbook selection     │          │
                          │         └──────────────────┬──────────────────┘          │
                          └────────────────────────────┼────────────────────────────┘
                                                       │
                                                       ▼
                                           ┌───────────────────────┐
                                           │  Bob / LLM Host       │
                                           │  Incident Report      │
                                           │  (Markdown or JSON)   │
                                           └───────────────────────┘
```

**Pull path** — When `analyze-alert` is invoked, the server calls the Instana REST API to pull
distributed traces (`/api/application-monitoring/v2/analyze/traces`) and infrastructure metrics
(`/api/infrastructure-monitoring/v2/metrics`) for the affected entity over the configured look-back
window.

**Push path** — IBM Instana Smart Alerts fire a Webhook `POST` with a JSON event payload whenever a
configured threshold is breached (e.g., CPU > 90% on a pod labelled `workload-type=ai`). That
payload is passed directly to `analyze-alert` for immediate analysis.

---

## 2. Prerequisites

### Runtime

| Requirement | Minimum Version | Notes |
|---|---|---|
| **Node.js** | 20 LTS (24 recommended) | Required at build and runtime |
| **npm** | 9+ | Bundled with Node.js |
| **TypeScript** | 5.4+ | Dev dependency; installed via npm |

### IBM Instana

| Requirement | Details |
|---|---|
| **Instana Tenant** | SaaS (`*.instana.io`) or on-premises installation |
| **API Token** | Must have **Infrastructure Metrics — Read**, **Application Monitoring — Read**, and **Events — Read** permissions |
| **Instana Agent** | Must be deployed in your cluster (DaemonSet) and reporting the AI workload pods |
| **Smart Alerts** | At least one alert configured to trigger on AI workload CPU/network anomalies |

### Kubernetes / OpenShift (for in-cluster deployment)

| Requirement | Details |
|---|---|
| **Cluster version** | Kubernetes 1.25+ / OpenShift 4.12+ |
| **Namespace** | Dedicated namespace recommended (e.g., `aiops-monitoring`) |
| **RBAC** | ServiceAccount with `get`/`list`/`watch` on `pods`, `deployments`, `events` in monitored namespaces |
| **Network Policy** | Egress allowed to Instana tenant FQDN on port 443 |
| **Secret store** | Kubernetes `Secret` or HashiCorp Vault Agent Injector for credential injection |

### MCP Host

The server uses the **stdio MCP transport** and is designed to be registered with an MCP-compatible
host such as [IBM Bob](https://github.com/ibm/bob), Claude Desktop, or any MCP client.

---

## 3. Configuration & Secrets Management

### Environment Variables

| Variable | Required | Default | Description |
|---|---|---|---|
| `INSTANA_BASE_URL` | Optional* | — | Instana tenant base URL, e.g. `https://acme.instana.io`. Required for live API enrichment; omit to run in heuristic-only mode. |
| `INSTANA_API_TOKEN` | Optional* | — | Instana API token with read permissions. **Never hardcode.** |

> \* Both variables are optional at startup. The server boots in **heuristic-only mode** when
> neither is set — analysis is performed on the raw alert JSON alone without live API calls.
> Set both to enable full trace + metric enrichment.

### Security Best Practices

#### ❌ Never Do This

```bash
# WRONG — token visible in shell history, process list, and logs
INSTANA_API_TOKEN=apiToken-abc123 node build/index.js
```

```json
// WRONG — plaintext secret committed to source control
{
  "env": { "INSTANA_API_TOKEN": "apiToken-abc123" }
}
```

#### ✅ Kubernetes Secrets (Recommended for In-Cluster Deployment)

Create the secret using `kubectl` (the value is base64-encoded automatically):

```bash
kubectl create secret generic instana-aiops-credentials \
  --from-literal=INSTANA_BASE_URL="https://acme.instana.io" \
  --from-literal=INSTANA_API_TOKEN="apiToken-<your-token-here>" \
  --namespace aiops-monitoring
```

Reference it from the Deployment manifest (see [Section 4](#4-running-the-agent)):

```yaml
env:
  - name: INSTANA_BASE_URL
    valueFrom:
      secretKeyRef:
        name: instana-aiops-credentials
        key: INSTANA_BASE_URL
  - name: INSTANA_API_TOKEN
    valueFrom:
      secretKeyRef:
        name: instana-aiops-credentials
        key: INSTANA_API_TOKEN
```

#### ✅ HashiCorp Vault (Enterprise / High-Security Environments)

Use the Vault Agent Injector sidecar to deliver secrets as environment variables without them
touching the container image or Kubernetes etcd in plaintext:

```yaml
# Annotate the Deployment pod template:
annotations:
  vault.hashicorp.com/agent-inject: "true"
  vault.hashicorp.com/role: "instana-aiops-role"
  vault.hashicorp.com/agent-inject-secret-instana: "secret/data/instana/credentials"
  vault.hashicorp.com/agent-inject-template-instana: |
    {{- with secret "secret/data/instana/credentials" -}}
    export INSTANA_BASE_URL="{{ .Data.data.base_url }}"
    export INSTANA_API_TOKEN="{{ .Data.data.api_token }}"
    {{- end }}
```

Store the secrets in Vault:

```bash
vault kv put secret/instana/credentials \
  base_url="https://acme.instana.io" \
  api_token="apiToken-<your-token-here>"
```

#### ✅ IBM Secrets Manager (IBM Cloud Deployments)

For workloads running on IBM Cloud Kubernetes Service (IKS) or Red Hat OpenShift on IBM Cloud
(ROKS), use the IBM Secrets Manager Kubernetes Secrets Provider to bind secrets:

```bash
# Bind an IBM Secrets Manager secret to a Kubernetes Secret
ibmcloud ks ingress secret create \
  --cluster <cluster-name> \
  --cert-crn <secret-crn> \
  --name instana-aiops-credentials \
  --namespace aiops-monitoring
```

---

## 4. Running the Agent

### 4.0 Containerisation

The server ships with a full container build pipeline. Use containers whenever you need
reproducible environments, in-cluster sidecars, or the full two-server dev stack.

#### Project Files Added for Containerisation

```
instana-aiops-mcp/
├── Dockerfile        ← Multi-stage Node.js build; non-root UID 1001; Alpine base
├── .dockerignore     ← Excludes node_modules, .git, docs, build artefacts from context
└── ...               ← (existing files unchanged)

# Root-level (shared):
../docker-compose.yaml  ← Runs both instana-aiops + remediation-mcp together
../.env.example         ← Template — copy to .env before `docker compose up`
```

#### Why `.dockerignore` Matters

[`instana-aiops-mcp/.dockerignore`](.dockerignore) excludes `node_modules/` (400–800 MB)
from the Docker build context. Without it, every build transmits the entire dependency
tree to the Docker daemon — even though the multi-stage `Dockerfile` reinstalls deps
cleanly inside the builder stage via `npm ci`.

It also excludes `.git/`, `README.md`, `docker-compose.yaml`, and the `.bob/` directory,
ensuring no configuration secrets or history can accidentally end up in an image layer.

#### Build the Container Image

```bash
cd instana-aiops-mcp

# Verify .dockerignore is in place
ls -la .dockerignore

# Build for local testing (native host architecture)
docker build --tag instana-aiops-mcp:1.0.0 .

# Build for production (AMD64 — most Kubernetes nodes)
docker build \
  --platform linux/amd64 \
  --tag instana-aiops-mcp:1.0.0 \
  .

# Inspect layers — confirm no node_modules, no tsc, no devDependencies in runtime stage
docker history instana-aiops-mcp:1.0.0

# Verify image size (should be ~120–160 MB — Alpine base + production deps only)
docker image ls instana-aiops-mcp
```

#### Multi-Architecture Build (CI / Registry Push)

```bash
# One-time builder setup
docker buildx create \
  --name aiops-builder \
  --driver docker-container \
  --use

# Build and push linux/amd64 + linux/arm64 in one command
docker buildx build \
  --platform linux/amd64,linux/arm64 \
  --tag your-registry.io/aiops/instana-aiops-mcp:1.0.0 \
  --push \
  .
```

#### Scan for Vulnerabilities

```bash
# Trivy scans both OS packages (Alpine apk) and npm dependencies
trivy image \
  --exit-code 1 \
  --severity HIGH,CRITICAL \
  --ignore-unfixed \
  instana-aiops-mcp:1.0.0
```

#### Run as a Container (stdio mode)

This server uses **stdio MCP transport** — the MCP host spawns it as a child process, not
a TCP server. Running it standalone in Docker is primarily useful for smoke testing:

```bash
# Smoke test: server should start, print the startup log line, then wait on stdin
docker run \
  --rm \
  --interactive \
  --env INSTANA_BASE_URL="https://acme.instana.io" \
  --env INSTANA_API_TOKEN="apiToken-<your-token>" \
  --read-only \
  --user 1001:1001 \
  instana-aiops-mcp:1.0.0
# Press Ctrl+C to exit

# Expected stderr output:
# [instana-aiops-mcp] Instana client configured for: https://acme.instana.io
# [instana-aiops-mcp] Server running on stdio — ready to detect runaway AI agents.
```

#### Verify Non-Root Execution

```bash
# Should print uid=1001(appuser) gid=1001(appgroup)
docker run --rm --entrypoint id instana-aiops-mcp:1.0.0

# Should fail — proves read-only root filesystem
docker run --rm --read-only instana-aiops-mcp:1.0.0 \
  node -e "require('fs').writeFileSync('/app/test.txt', 'x')"
# Expected: EROFS: read-only file system
```

#### Run the Full Two-Server Stack (Docker Compose)

The root-level [`docker-compose.yaml`](../docker-compose.yaml) starts both the detection
server and the remediation server in a shared network:

```bash
# From the repository root:
cp .env.example .env
# Fill in: INSTANA_BASE_URL, INSTANA_API_TOKEN, REMEDIATION_API_KEY

docker compose up --build

# Verify health
docker compose ps
# NAME              STATUS
# instana-aiops     Up (healthy)
# remediation-mcp   Up (healthy)

# Stream detection server logs
docker compose logs -f instana-aiops

# Tear down
docker compose down -v
```

---

### 4.1 Local Development (no container)

#### Clone and Install

```bash
git clone https://github.com/<your-org>/instana-aiops-mcp.git
cd instana-aiops-mcp
npm install
```

#### Build

```bash
npm run build
# Compiles src/ → build/  (TypeScript → ES2022 modules)
```

#### Watch mode (iterative development)

```bash
npm run dev
# Runs tsc --watch; recompiles on every file save
```

#### Run locally (heuristic-only mode)

```bash
node build/index.js
# Server starts on stdio. No Instana credentials required.
# Useful for testing analyze-alert with static JSON payloads.
```

#### Run locally (live API mode)

```bash
export INSTANA_BASE_URL="https://acme.instana.io"
export INSTANA_API_TOKEN="apiToken-<your-token>"
node build/index.js
```

Expected startup output on `stderr`:

```
[instana-aiops-mcp] Instana client configured for: https://acme.instana.io
[instana-aiops-mcp] Server running on stdio — ready to detect runaway AI agents.
```

#### Register with Bob (local `.bob/mcp.json`)

```json
{
  "mcpServers": {
    "instana-aiops": {
      "command": "node",
      "args": ["/absolute/path/to/instana-aiops-mcp/build/index.js"],
      "env": {
        "INSTANA_BASE_URL": "https://acme.instana.io",
        "INSTANA_API_TOKEN": "apiToken-<your-token>"
      }
    }
  }
}
```

> **Security note:** For local development only. In shared or production environments, use
> environment variables injected by the OS keychain, direnv, or a secrets manager.

---

### 4.2 Production Deployment on Kubernetes / OpenShift

The recommended production topology runs the MCP server as a sidecar to the MCP host process, or
as a standalone Deployment accessible via a ClusterIP Service when used with a remote HTTP MCP
client. The example below uses the **stdio transport** model as a co-located process.

#### Step 1 — Create the Namespace and RBAC

```yaml
# rbac.yaml
---
apiVersion: v1
kind: Namespace
metadata:
  name: aiops-monitoring
  labels:
    app.kubernetes.io/managed-by: kubectl
    environment: production

---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: instana-aiops-sa
  namespace: aiops-monitoring

---
# Read-only access to pods and deployments across all namespaces.
# Tighten cluster-scope to specific namespaces in high-security environments.
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: instana-aiops-reader
rules:
  - apiGroups: [""]
    resources: ["pods", "pods/log", "events", "namespaces"]
    verbs: ["get", "list", "watch"]
  - apiGroups: ["apps"]
    resources: ["deployments", "replicasets", "statefulsets"]
    verbs: ["get", "list", "watch"]
  - apiGroups: ["metrics.k8s.io"]
    resources: ["pods", "nodes"]
    verbs: ["get", "list"]

---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: instana-aiops-reader-binding
subjects:
  - kind: ServiceAccount
    name: instana-aiops-sa
    namespace: aiops-monitoring
roleRef:
  kind: ClusterRole
  name: instana-aiops-reader
  apiGroup: rbac.authorization.k8s.io
```

```bash
kubectl apply -f rbac.yaml
```

#### Step 2 — Create the Credentials Secret

```bash
kubectl create secret generic instana-aiops-credentials \
  --from-literal=INSTANA_BASE_URL="https://acme.instana.io" \
  --from-literal=INSTANA_API_TOKEN="apiToken-<your-token>" \
  --namespace aiops-monitoring
```

#### Step 3 — Deploy the Server

```yaml
# deployment.yaml
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: instana-aiops-mcp
  namespace: aiops-monitoring
  labels:
    app: instana-aiops-mcp
    app.kubernetes.io/component: aiops-monitoring
    app.kubernetes.io/part-of: instana-integration
spec:
  # Single replica — the MCP server is stateless; scale to 1 for stdio transport.
  # For HTTP transport deployments, increase replicas and add a HPA.
  replicas: 1
  selector:
    matchLabels:
      app: instana-aiops-mcp
  strategy:
    type: RollingUpdate
    rollingUpdate:
      maxSurge: 1
      maxUnavailable: 0
  template:
    metadata:
      labels:
        app: instana-aiops-mcp
      annotations:
        # Prevent Instana from monitoring this pod's own outbound calls
        # (avoids recursive alert generation)
        instana.io/ignore: "true"
    spec:
      serviceAccountName: instana-aiops-sa

      # Run as non-root for defence-in-depth
      securityContext:
        runAsNonRoot: true
        runAsUser: 1000
        runAsGroup: 1000
        fsGroup: 1000
        seccompProfile:
          type: RuntimeDefault

      containers:
        - name: instana-aiops-mcp
          image: node:24-alpine
          imagePullPolicy: IfNotPresent

          # Override entrypoint to run the compiled server
          command: ["node", "/app/build/index.js"]

          env:
            - name: INSTANA_BASE_URL
              valueFrom:
                secretKeyRef:
                  name: instana-aiops-credentials
                  key: INSTANA_BASE_URL
            - name: INSTANA_API_TOKEN
              valueFrom:
                secretKeyRef:
                  name: instana-aiops-credentials
                  key: INSTANA_API_TOKEN
            - name: NODE_ENV
              value: "production"

          # Conservative resource envelope — adjust based on observed usage.
          # The server is I/O-bound (HTTP to Instana API); CPU needs are minimal.
          resources:
            requests:
              cpu: "50m"
              memory: "128Mi"
            limits:
              cpu: "500m"
              memory: "256Mi"

          # Liveness probe: the process exiting is a hard failure.
          # Since this is a stdio server, probe via a no-op exec.
          livenessProbe:
            exec:
              command: ["node", "-e", "process.exit(0)"]
            initialDelaySeconds: 10
            periodSeconds: 30
            failureThreshold: 3

          readinessProbe:
            exec:
              command: ["node", "-e", "process.exit(0)"]
            initialDelaySeconds: 5
            periodSeconds: 10

          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]

          volumeMounts:
            - name: app-code
              mountPath: /app
              readOnly: true
            - name: tmp
              mountPath: /tmp

      volumes:
        - name: app-code
          configMap:
            name: instana-aiops-app   # Pre-built JS files loaded via ConfigMap
                                       # (or use an initContainer to pull from a registry)
        - name: tmp
          emptyDir: {}

      # Tolerate node pressure; this is a monitoring workload
      tolerations:
        - key: "node.kubernetes.io/memory-pressure"
          operator: "Exists"
          effect: "NoSchedule"

      # Prefer to schedule on a dedicated monitoring node pool
      affinity:
        nodeAffinity:
          preferredDuringSchedulingIgnoredDuringExecution:
            - weight: 80
              preference:
                matchExpressions:
                  - key: workload-type
                    operator: In
                    values: ["monitoring"]
```

> **Note on image strategy:** The manifest above uses the official `node:24-alpine` base image with
> the compiled `build/` directory mounted via a ConfigMap or initContainer. For most teams, the
> recommended approach is to build a custom Docker image:

```dockerfile
# Dockerfile
FROM node:24-alpine AS builder
WORKDIR /app
COPY package*.json ./
RUN npm ci --only=production
COPY tsconfig.json ./
COPY src/ ./src/
RUN npm run build

FROM node:24-alpine AS runtime
WORKDIR /app
RUN addgroup -S aiops && adduser -S aiops -G aiops
COPY --from=builder /app/build ./build
COPY --from=builder /app/node_modules ./node_modules
USER aiops
ENTRYPOINT ["node", "build/index.js"]
```

```bash
docker build -t your-registry/instana-aiops-mcp:1.0.0 .
docker push your-registry/instana-aiops-mcp:1.0.0
```

#### Step 4 — Apply and Verify

```bash
kubectl apply -f deployment.yaml

# Verify pods are running
kubectl get pods -n aiops-monitoring -l app=instana-aiops-mcp

# Tail logs
kubectl logs -n aiops-monitoring -l app=instana-aiops-mcp --follow
```

Expected log output:

```
[instana-aiops-mcp] Instana client configured for: https://acme.instana.io
[instana-aiops-mcp] Server running on stdio — ready to detect runaway AI agents.
```

#### Step 5 — Network Policy (Egress to Instana)

Apply an explicit egress policy to permit outbound HTTPS to the Instana tenant and deny all other
unexpected egress from this pod:

```yaml
# network-policy.yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: instana-aiops-mcp-egress
  namespace: aiops-monitoring
spec:
  podSelector:
    matchLabels:
      app: instana-aiops-mcp
  policyTypes:
    - Egress
  egress:
    # Allow HTTPS to Instana tenant (resolve via DNS; port 443)
    - ports:
        - protocol: TCP
          port: 443
    # Allow DNS resolution
    - ports:
        - protocol: UDP
          port: 53
        - protocol: TCP
          port: 53
```

```bash
kubectl apply -f network-policy.yaml
```

---

## 5. IBM Instana Integration Guide

### 5.1 Creating an Instana API Token

1. In the Instana UI, navigate to **Settings → Team Settings → API Tokens**.
2. Click **Add API Token**.
3. Assign the following permissions — grant the minimum required scope:
   - ☑ **Infrastructure Metrics** — View
   - ☑ **Application Monitoring** — View
   - ☑ **Events** — View
4. Copy the generated token. **This is the only time it is displayed.**
5. Store it in your secrets manager (see [Section 3](#3-configuration--secrets-management)).

### 5.2 Creating a Webhook Alert Channel

The Webhook channel is how Instana delivers alert payloads to the `analyze-alert` tool.

1. Navigate to **Settings → Alert Channels → Add Alert Channel**.
2. Select **Webhook**.
3. Configure the channel:

| Field | Value |
|---|---|
| **Name** | `instana-aiops-mcp` |
| **Webhook URL** | URL of your MCP host's inbound webhook handler (or the AI assistant endpoint that processes incoming alerts) |
| **Method** | `POST` |
| **Headers** | `Content-Type: application/json` |
| **Payload** | Select **Default Instana Payload** (sends the full event JSON) |

4. Click **Test** to send a sample payload and verify connectivity.
5. Click **Save**.

> **Network Connectivity Note:** Instana SaaS delivers webhooks from a set of published IP ranges.
> If your MCP host is behind a firewall or NetworkPolicy, allowlist the Instana webhook source CIDRs.
> For on-premises Instana installations, webhooks originate from the backend server IP.
> See the [Instana network requirements documentation](https://www.ibm.com/docs/en/instana-observability/current?topic=instana-network-requirements)
> for the current IP list.

### 5.3 Configuring Smart Alerts for AI Workload Detection

Smart Alerts define the conditions that trigger the webhook. Configure one alert per runaway
pattern for maximum specificity.

#### Alert 1: High CPU on AI Pods

Detects CPU saturation consistent with a hot compute loop.

1. Navigate to **Settings → Smart Alerts → Create Smart Alert**.
2. Configure:

```
Alert Type:         Infrastructure
Scope:              Kubernetes Pods
Filter:             label:workload-type = ai   (or your own label)
Metric:             CPU Usage (%)
Condition:          > 90%
Time Window:        Sustained for 5 minutes
Severity:           Critical (10)
Alert Channel:      instana-aiops-mcp  (the webhook created in 5.2)
Title:              High CPU on AI Pod - possible runaway loop
```

3. Click **Save & Activate**.

#### Alert 2: Excessive Outbound HTTP Calls (LLM Token Burn)

Detects abnormally high call rates to external AI endpoints.

1. Create a new Smart Alert:

```
Alert Type:         Application
Scope:              Services matching label:workload-type = ai
Metric:             Outbound Call Rate  (calls/min)
Condition:          > 500 calls/min
Time Window:        Sustained for 2 minutes
Severity:           Critical (10)
Alert Channel:      instana-aiops-mcp
Title:              Excessive LLM API calls - possible token burn
```

#### Alert 3: Memory Growth (Context Accumulation)

Detects monotonically growing heap — a sign of unbounded conversation context or embedding
accumulation.

```
Alert Type:         Infrastructure
Scope:              Kubernetes Pods  (filter: workload-type = ai)
Metric:             Memory Usage (%)
Condition:          > 85% AND trending upward for 10 minutes
Severity:           Warning (5)
Alert Channel:      instana-aiops-mcp
Title:              Memory growth trend on AI Pod
```

#### Alert 4: Erroneous Trace Rate (Retry Storm)

Detects high application error rates that drive recursive retry cascades.

```
Alert Type:         Application
Scope:              Services matching label:workload-type = ai
Metric:             Error Rate (%)
Condition:          > 40%
Time Window:        Sustained for 3 minutes
Severity:           Critical (10)
Alert Channel:      instana-aiops-mcp
Title:              High error rate on AI service - possible retry storm
```

### 5.4 Labelling AI Workloads for Instana Scoping

To scope Smart Alerts to AI workloads only, label your Deployment pods:

```yaml
# In your AI workload Deployment spec.template.metadata.labels:
labels:
  app: my-ai-agent
  workload-type: ai          # Instana filter key
  ai-framework: langchain    # Optional: further filtering
  cost-center: ml-team       # Optional: FinOps chargeback
```

The Instana agent picks up pod labels and makes them available as filter dimensions in Smart
Alert configuration and the Infrastructure map.

### 5.5 Sample Instana Webhook Payload

The following is a representative payload that Instana POSTs to your webhook URL when an alert
fires. This is the JSON you pass to the `analyze-alert` tool's `alert_payload` parameter:

```json
{
  "id": "evt-k8s-cpu-7a2bc1",
  "title": "High CPU on AI Pod - possible runaway loop",
  "type": "ISSUE",
  "severity": 10,
  "startTime": "2025-08-02T14:23:00Z",
  "problem": "CPU utilization exceeded 90% on pod ai-agent-service-7d9f4b-xkj9m for 5 minutes",
  "entity": {
    "entityId": "snap-abc123def456",
    "entityType": "kubernetesDeployment",
    "label": "ai-agent-service",
    "namespace": "production",
    "podName": "ai-agent-service-7d9f4b-xkj9m",
    "serviceName": "ai-agent-service",
    "serviceId": "svc-xyz789"
  },
  "metrics": {
    "cpu.used_user_percent": 94.2,
    "mem.used_percent": 67.1
  },
  "traceIds": ["abc123def456789", "def456abc123789"]
}
```

### 5.6 End-to-End Invocation Example

Once a webhook payload is received, invoke the `analyze-alert` MCP tool:

```
Use analyze-alert with the following payload:
<paste the JSON payload from 5.5>
```

With Instana credentials configured, the tool will:

1. Parse and validate the alert JSON
2. Query Instana for the 50 most recent traces on `svc-xyz789`
3. Fetch 10 minutes of CPU, memory, and network metrics for `snap-abc123def456`
4. Run the 8-signal detection engine
5. Return a full incident report with root cause, FinOps impact, and kubectl remediation commands

For deeper trace investigation after the initial report:

```
Use query-traces with:
  entity_id: snap-abc123def456
  window_minutes: 15
  max_results: 50
```

To generate a targeted remediation runbook:

```
Use remediate with:
  signal_type: LLM_TOKEN_BURN
  entity_name: ai-agent-service
  namespace: production
  severity: CRITICAL
```

---

## 6. MCP Tool Reference

### `analyze-alert`

Primary analysis tool. Ingests an Instana alert JSON, optionally enriches it with live traces and
metrics, runs the full detection engine, and returns a structured incident report.

| Parameter | Type | Required | Default | Description |
|---|---|---|---|---|
| `alert_payload` | `string` | ✅ | — | Raw Instana event JSON (max 512 KB). Must contain `title` field. |
| `fetch_traces` | `boolean` | ❌ | `true` | Query Instana for distributed traces. Requires credentials. |
| `fetch_metrics` | `boolean` | ❌ | `true` | Query Instana for CPU/memory metrics. Requires credentials. |
| `analysis_window_minutes` | `number` (1–60) | ❌ | `10` | Look-back window for trace/metric queries. |
| `output_format` | `"markdown"` \| `"json"` | ❌ | `"markdown"` | Output format. Use `"json"` for programmatic processing. |

**Output fields:**

```
isRunawayAI          boolean — primary verdict
confidence           LOW | MEDIUM | HIGH
severity             LOW | MEDIUM | HIGH | CRITICAL
rootCauseAssessment  primarySignal, allSignals[], explanation
affectedEntity       type, name, host, namespace, serviceId
finopsImpact         overallRisk, details[], tokenBurnRate, computeCost
remediationActions   priority-ordered list with kubectl commands
evidence             traceCount, metricSnapshots, keyObservations[]
```

---

### `query-traces`

Query Instana for distributed traces on a specific entity or service.

| Parameter | Type | Required | Default | Description |
|---|---|---|---|---|
| `entity_id` | `string` | ❌ | — | Instana snapshot ID |
| `service_name` | `string` | ❌ | — | Service name filter |
| `trace_ids` | `string[]` | ❌ | — | Fetch specific trace IDs (max 10) |
| `window_minutes` | `number` (1–60) | ❌ | `10` | Look-back window |
| `max_results` | `number` (1–100) | ❌ | `25` | Maximum traces to return |

Returns a Markdown table with trace ID, duration, span count, error count, AI call count, and services.

---

### `query-metrics`

Fetch infrastructure metrics for an entity with anomaly flags.

| Parameter | Type | Required | Default | Description |
|---|---|---|---|---|
| `entity_id` | `string` | ✅ | — | Instana snapshot ID |
| `entity_type` | `string` | ❌ | `"host"` | Entity type (`host`, `dockerContainer`, `kubernetesDeployment`) |
| `metrics` | `string[]` | ❌ | CPU + memory | Metric IDs to fetch |
| `window_minutes` | `number` (1–60) | ❌ | `10` | Look-back window |

Available metric IDs: `cpu.used_user_percent`, `mem.used_percent`, `mem.used`, `net.bytes_rcvd`,
`net.bytes_sent`, `cpu.stolen_percent`.

---

### `get-events`

List recent Instana events and incidents for correlation context.

| Parameter | Type | Required | Default | Description |
|---|---|---|---|---|
| `entity_id` | `string` | ❌ | — | Scope to a specific entity. Omit for global events. |
| `window_minutes` | `number` (1–120) | ❌ | `30` | Look-back window |
| `max_results` | `number` (1–50) | ❌ | `20` | Maximum events to return |

---

### `remediate`

Generate a step-by-step remediation runbook for a detected signal. Entity names are sanitised
against shell metacharacter injection before interpolation into commands.

> ⚠️ This tool **outputs commands for human review only**. No commands are executed automatically.
> All generated `kubectl` and `docker` commands must be reviewed and approved by an operator
> before execution in any environment.

| Parameter | Type | Required | Default | Description |
|---|---|---|---|---|
| `signal_type` | `RunawaySignal` enum | ✅ | — | The primary detected signal |
| `entity_name` | `string` | ✅ | — | Pod or Deployment name |
| `namespace` | `string` | ❌ | `"default"` | Kubernetes namespace |
| `environment` | `"kubernetes"` \| `"docker"` \| `"vm"` \| `"serverless"` | ❌ | `"kubernetes"` | Target environment |
| `severity` | `"LOW"` \| `"MEDIUM"` \| `"HIGH"` \| `"CRITICAL"` | ❌ | `"HIGH"` | Calibrates response aggressiveness |

---

## 7. Detection Engine Reference

### Detection Modes

The engine operates in two modes depending on available data:

| Mode | Triggered When | Signals Available |
|---|---|---|
| **Full analysis** | Instana credentials set + trace/metric data available | All 8 signals, evidence-backed, HIGH confidence possible |
| **Heuristic-only** | No credentials, or entity has no traces/metrics | Keyword-based signals on alert title/problem, max MEDIUM confidence |

### Signal Catalogue

| Signal | Threshold | Confidence Logic | FinOps Impact |
|---|---|---|---|
| `RECURSIVE_API_LOOP` | ≥5 identical `service::operation` calls | HIGH if ≥15×, MEDIUM if ≥5× | HIGH/CRITICAL |
| `LLM_TOKEN_BURN` | ≥10 calls to LLM provider endpoints | Always HIGH (definitive evidence) | CRITICAL |
| `SUB_TASK_EXPLOSION` | ≥8 child spans from single parent | HIGH if ≥16, MEDIUM if ≥8 | HIGH |
| `CPU_SATURATION` | Latest CPU ≥ 85% | HIGH if ≥95%, MEDIUM otherwise | HIGH/CRITICAL |
| `MEMORY_LEAK` | Growth rate ≥ 50 MB/min | HIGH if ≥150 MB/min | HIGH |
| `ERROR_RETRY_STORM` | Error rate ≥ 40% AND ≥5 errors | HIGH if ≥70%, MEDIUM otherwise | HIGH |
| `DEEP_RECURSION` | Span call-stack depth > 20 | HIGH if > 40, MEDIUM otherwise | HIGH |
| `LONG_RUNNING_TRACE` | Any trace duration > 30 seconds | HIGH if > 90s, MEDIUM otherwise | MODERATE |

### Deduplication

When multiple detection paths (trace analysis + heuristics) produce the same signal, only the
highest-confidence instance is retained. Heuristic analysis is suppressed entirely when trace data
is available — this prevents the same signal from being raised twice with differing confidence
levels.

### Known LLM Provider Endpoints

The engine matches outbound HTTP calls against the following patterns:

| Provider | Pattern |
|---|---|
| OpenAI | `openai.com/v*/chat/completions`, `openai.com/v*/embeddings` |
| Anthropic | `api.anthropic.com/v*/messages` |
| Google Gemini | `generativelanguage.googleapis.com` |
| AWS Bedrock | `bedrock.amazonaws.com` |
| Azure OpenAI | `cognitiveservices.azure.com` |
| Google Vertex AI | `aiplatform.googleapis.com` |
| Cohere | `api.cohere.ai` |
| Mistral | `api.mistral.ai` |
| Hugging Face | `huggingface.co/api` |
| Together AI | `together.ai/v*` |
| Generic | Any URL containing `llm`, `language-model`, `inference`, or `chat-completion` |

To add a new provider, update the `AI_ENDPOINT_PATTERNS` array in
[`src/instana-client.ts`](src/instana-client.ts).

---

## 8. Troubleshooting & Logging

### Viewing Logs

All log output uses `stderr` (Node.js `console.error`) to avoid contaminating the MCP stdio
protocol channel on `stdout`.

**Local:**

```bash
# Logs appear directly in terminal stderr stream
node build/index.js 2>&1 | grep "\[instana-aiops"
```

**Kubernetes:**

```bash
# Tail logs from the running pod
kubectl logs -n aiops-monitoring \
  -l app=instana-aiops-mcp \
  --follow \
  --timestamps

# Retrieve logs since last restart
kubectl logs -n aiops-monitoring \
  -l app=instana-aiops-mcp \
  --previous
```

**Log format:**

```
[instana-aiops-mcp] <message>          # Startup / lifecycle events
Trace fetch failed: <error.message>    # Non-fatal API enrichment failure
Metrics fetch failed: <error.message>  # Non-fatal metrics failure
[instana-aiops-mcp] Fatal error: ...   # Process-exiting error
```

> **Security:** The API token is never written to logs. Only the base URL (non-sensitive) appears
> in the startup confirmation line.

---

### Common Issues

#### Server starts but all tools return "credentials not configured"

**Symptom:** Every tool call returns
`❌ Instana credentials not configured. Set INSTANA_BASE_URL and INSTANA_API_TOKEN.`

**Cause:** Environment variables are not present at process startup time.

**Resolution:**

```bash
# Verify variables are set in the current shell
echo $INSTANA_BASE_URL
echo $INSTANA_API_TOKEN

# For Kubernetes: verify the Secret exists and has the correct keys
kubectl get secret instana-aiops-credentials -n aiops-monitoring -o jsonpath='{.data}' | base64 -d

# Verify the Deployment env block references the correct Secret name and key
kubectl describe deployment instana-aiops-mcp -n aiops-monitoring | grep -A5 "Environment"
```

---

#### `analyze-alert` returns "Trace fetch failed"

**Symptom:** Incident report is generated but shows `0` traces analysed and falls back to
heuristic mode.

**Cause (1) — Invalid or expired API token:**

```bash
# Test the token directly against the Instana API
curl -s -o /dev/null -w "%{http_code}" \
  -H "Authorization: apiToken $INSTANA_API_TOKEN" \
  "$INSTANA_BASE_URL/api/application-monitoring/v2/analyze/traces"
# Expected: 200. If 401 → token is invalid. If 403 → token lacks Application Monitoring permission.
```

**Cause (2) — NetworkPolicy blocking egress to Instana:**

```bash
# From inside the pod, test connectivity to Instana
kubectl exec -n aiops-monitoring \
  $(kubectl get pod -n aiops-monitoring -l app=instana-aiops-mcp -o name) \
  -- wget -q --spider $INSTANA_BASE_URL/api/health
# Expected: HTTP response. If timeout → NetworkPolicy egress is blocking port 443.
```

Apply the NetworkPolicy from [Section 4.2, Step 5](#step-5--network-policy-egress-to-instana).

**Cause (3) — Entity ID not present in alert payload:**

The trace query uses `entity.entityId` from the alert. If the payload was manually constructed
without this field, the query has no scope and returns empty results. Ensure the payload includes
the full `entity` block with `entityId` and `serviceId`.

---

#### `analyze-alert` returns `❌ alert_payload exceeds the 512 KB limit`

**Symptom:** Payload size guard rejects the input.

**Cause:** The full Instana event export was pasted instead of a single event payload, or the
payload contains an embedded large `metrics` or `traceIds` block.

**Resolution:** Trim the payload to the essential fields:

```json
{
  "id": "...",
  "title": "...",
  "type": "ISSUE",
  "severity": 10,
  "startTime": "...",
  "problem": "...",
  "entity": { ... },
  "traceIds": ["id1", "id2"]
}
```

---

#### Instana webhook is not reaching the MCP host

**Symptom:** Smart Alert fires in Instana but no analysis is triggered.

**Diagnostic steps:**

1. **Verify the webhook channel** — In Instana, go to **Settings → Alert Channels → instana-aiops-mcp**
   and click **Test**. The test payload should receive a `2xx` response from your endpoint.

2. **Check Instana webhook delivery logs** — Navigate to **Settings → Alert Channels** and inspect
   the delivery history for failed attempts and HTTP status codes.

3. **Firewall / Ingress rules** — Confirm that your MCP host's inbound endpoint is accessible from
   Instana's webhook source IPs. For SaaS, refer to the
   [IBM Instana network requirements](https://www.ibm.com/docs/en/instana-observability/current?topic=instana-network-requirements)
   for the current egress IP ranges.

4. **TLS certificate** — Instana SaaS webhooks require the target endpoint to present a valid,
   publicly trusted TLS certificate. Self-signed certificates are rejected.

---

#### `remediate` generates commands with truncated entity names

**Symptom:** Generated kubectl commands contain a truncated or altered entity name.

**Cause:** The `sanitizeK8sName()` function strips characters outside `[a-zA-Z0-9._/-]` and
truncates to 253 characters (the Kubernetes name length limit). If the input entity name contained
spaces, unicode, or shell metacharacters, they are stripped.

**Resolution:** Pass the exact Kubernetes resource name as it appears in `kubectl get pods`. Entity
names follow RFC 1123 DNS label syntax: lowercase alphanumeric, hyphens permitted, max 253 chars.

---

#### High memory usage in the MCP server process itself

**Symptom:** The `instana-aiops-mcp` pod exceeds its memory limit and is OOMKilled.

**Cause:** A very high `max_results` combined with a long `analysis_window_minutes` can load a
large number of spans into memory simultaneously during detection engine analysis.

**Resolution:**

```bash
# Reduce the default analysis window and result cap in the tool call:
# analysis_window_minutes: 5 (instead of 10)
# max_results: 25 (instead of 50)

# Increase the memory limit in the Deployment:
kubectl set resources deployment/instana-aiops-mcp \
  --limits=memory=512Mi \
  --requests=memory=256Mi \
  -n aiops-monitoring
```

---

### Useful Diagnostic Commands

```bash
# Check all resources in the aiops-monitoring namespace
kubectl get all -n aiops-monitoring

# Describe the deployment for events and resource allocation
kubectl describe deployment instana-aiops-mcp -n aiops-monitoring

# Verify Secret is correctly bound to the Deployment
kubectl get secret instana-aiops-credentials -n aiops-monitoring

# Check NetworkPolicy rules
kubectl describe networkpolicy instana-aiops-mcp-egress -n aiops-monitoring

# List recent Kubernetes events for the pod
kubectl get events -n aiops-monitoring \
  --field-selector involvedObject.name=instana-aiops-mcp \
  --sort-by='.lastTimestamp'

# Test Instana API token permissions
curl -s \
  -H "Authorization: apiToken $INSTANA_API_TOKEN" \
  "$INSTANA_BASE_URL/api/events?pageSize=1" \
  | jq '.data[0].title'
```

---

## Contributing

Pull requests are welcome. For significant changes, open an issue first to discuss the proposed
modification.

Please ensure:

- `npm run build` compiles without errors or warnings
- Any new detection signals are added to both `RunawaySignal` enum in `src/types.ts` and the
  `REMEDIATION_PLAYBOOKS` map in `src/engine/reporter.ts`
- New LLM providers are added to `AI_ENDPOINT_PATTERNS` in `src/instana-client.ts` — this is the
  single source of truth; do not duplicate patterns in tool files

---

## License

MIT © IBM Corporation

---

*For IBM Instana product documentation, see https://www.ibm.com/docs/en/instana-observability*
*For MCP protocol specification, see https://modelcontextprotocol.io*
