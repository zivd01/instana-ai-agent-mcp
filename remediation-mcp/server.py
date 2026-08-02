"""
remediation-mcp/server.py
─────────────────────────────────────────────────────────────────────────────
Runaway AI Agent Remediation MCP Server
A companion to the instana-aiops-mcp detection server.

This server receives remediation commands from an AI Agent (BOB) and executes
them against the Kubernetes / OpenShift cluster using the in-cluster or
kubeconfig-based API.  It exposes an MCP interface over SSE (Server-Sent
Events) transport so that any MCP-compatible host can invoke the tools.

Transport  : HTTP/SSE  (POST /messages  ·  GET /sse)
Protocol   : JSON-RPC 2.0 over MCP 1.0
Framework  : FastAPI + Starlette SSE  + mcp Python SDK
Auth       : Bearer token (REMEDIATION_API_KEY env var) — optional but
             strongly recommended in production.

Environment variables
─────────────────────
  KUBECONFIG              Path to kubeconfig (local dev).  Ignored when
                          IN_CLUSTER_CONFIG=true.
  IN_CLUSTER_CONFIG       "true" to use the pod's ServiceAccount token.
                          Defaults to "false".
  REMEDIATION_API_KEY     Optional bearer token that callers must present in
                          the Authorization header.  If unset, auth is
                          disabled (dev mode only).
  SERVER_HOST             Bind address.  Default: 0.0.0.0
  SERVER_PORT             Bind port.    Default: 8080
  LOG_LEVEL               Python logging level.  Default: INFO
  DRY_RUN                 "true" to log actions without executing them.
                          Default: "false".

Architecture note
─────────────────
Single Responsibility: each MCP tool maps to one operation type
  · restart_runaway_pod    — rolling restart (preserves replica count)
  · scale_deployment       — scale to N replicas (0 = suspend)
  · cordon_node            — prevent new pod scheduling on a node
  · get_pod_logs           — retrieve recent log lines for diagnosis
  · describe_workload      — return Kubernetes resource description
  · apply_rate_limit       — patch a ConfigMap-based rate-limit flag

All Kubernetes operations are non-destructive by design.  Destructive
operations (delete pod, delete deployment) are intentionally omitted to
require human approval before execution.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import sys
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from enum import Enum
from typing import Any, AsyncGenerator

import uvicorn
from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.responses import JSONResponse
from mcp.server import Server
from mcp.server.sse import SseServerTransport
from mcp.types import (
    CallToolResult,
    TextContent,
    Tool,
)
from pydantic import BaseModel, Field
from starlette.responses import Response

# ─────────────────────────────────────────────────────────────────────────────
#  Logging
# ─────────────────────────────────────────────────────────────────────────────

LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO").upper()

logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s  %(levelname)-8s  %(name)s  %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%SZ",
    stream=sys.stderr,  # Keep stdout clean for any JSON-RPC passthrough
)
log = logging.getLogger("remediation-mcp")

# ─────────────────────────────────────────────────────────────────────────────
#  Configuration — all values from environment; never hardcoded
# ─────────────────────────────────────────────────────────────────────────────

class Config:
    """Central configuration resolved once at startup from environment vars."""

    SERVER_HOST: str = os.environ.get("SERVER_HOST", "0.0.0.0")
    SERVER_PORT: int = int(os.environ.get("SERVER_PORT", "8080"))
    IN_CLUSTER:  bool = os.environ.get("IN_CLUSTER_CONFIG", "false").lower() == "true"
    KUBECONFIG:  str | None = os.environ.get("KUBECONFIG")
    API_KEY:     str | None = os.environ.get("REMEDIATION_API_KEY")
    DRY_RUN:     bool = os.environ.get("DRY_RUN", "false").lower() == "true"

    @classmethod
    def log_startup(cls) -> None:
        log.info("remediation-mcp starting up")
        log.info("  SERVER_HOST       = %s", cls.SERVER_HOST)
        log.info("  SERVER_PORT       = %d", cls.SERVER_PORT)
        log.info("  IN_CLUSTER_CONFIG = %s", cls.IN_CLUSTER)
        log.info("  DRY_RUN           = %s", cls.DRY_RUN)
        log.info("  AUTH_ENABLED      = %s", cls.API_KEY is not None)
        # Never log the API key itself — only its presence
        if cls.API_KEY:
            log.info("  REMEDIATION_API_KEY is set (length=%d)", len(cls.API_KEY))
        else:
            log.warning("  REMEDIATION_API_KEY is NOT set — running without auth (dev mode)")


# ─────────────────────────────────────────────────────────────────────────────
#  Kubernetes Client Layer
#  Wraps kubernetes-client/python.  Lazily initialised so that the server
#  starts even when k8s credentials are absent (dry-run / test mode).
# ─────────────────────────────────────────────────────────────────────────────

class KubernetesClientError(Exception):
    """Raised when a Kubernetes API call fails."""


class KubernetesAdapter:
    """
    Thin adapter around the kubernetes-client Python library.

    Provides only the operations the remediation tools require, keeping the
    surface area small and the dependency on the underlying client isolated to
    this class (Open/Closed Principle — swap the client without touching tools).
    """

    def __init__(self) -> None:
        self._core_v1: Any = None
        self._apps_v1: Any = None
        self._initialised = False

    # ── Lazy init ─────────────────────────────────────────────────────────────

    def _ensure_initialised(self) -> None:
        if self._initialised:
            return
        try:
            from kubernetes import client as k8s_client, config as k8s_config  # type: ignore

            if Config.IN_CLUSTER:
                k8s_config.load_incluster_config()
                log.info("kubernetes: loaded in-cluster config")
            elif Config.KUBECONFIG:
                k8s_config.load_kube_config(config_file=Config.KUBECONFIG)
                log.info("kubernetes: loaded kubeconfig from %s", Config.KUBECONFIG)
            else:
                k8s_config.load_kube_config()
                log.info("kubernetes: loaded default kubeconfig (~/.kube/config)")

            self._core_v1 = k8s_client.CoreV1Api()
            self._apps_v1 = k8s_client.AppsV1Api()
            self._initialised = True
        except ImportError:
            raise KubernetesClientError(
                "The 'kubernetes' package is not installed. "
                "Run: pip install kubernetes"
            )
        except Exception as exc:
            raise KubernetesClientError(
                f"Failed to initialise Kubernetes client: {exc}"
            ) from exc

    # ── Pod operations ────────────────────────────────────────────────────────

    async def restart_deployment(self, name: str, namespace: str) -> str:
        """
        Trigger a rolling restart of a Deployment by patching its annotation.
        This is equivalent to `kubectl rollout restart deployment/<name>`.
        Safe: preserves replica count; Kubernetes handles zero-downtime.
        """
        self._ensure_initialised()
        if Config.DRY_RUN:
            msg = f"[DRY-RUN] Would rolling-restart deployment/{name} in {namespace}"
            log.info(msg)
            return msg

        patch_body = {
            "spec": {
                "template": {
                    "metadata": {
                        "annotations": {
                            "kubectl.kubernetes.io/restartedAt": datetime.now(
                                timezone.utc
                            ).isoformat()
                        }
                    }
                }
            }
        }
        try:
            loop = asyncio.get_event_loop()
            await loop.run_in_executor(
                None,
                lambda: self._apps_v1.patch_namespaced_deployment(
                    name=name,
                    namespace=namespace,
                    body=patch_body,
                ),
            )
            msg = f"Rolling restart triggered for deployment/{name} in namespace '{namespace}'"
            log.info("k8s: %s", msg)
            return msg
        except Exception as exc:
            raise KubernetesClientError(
                f"Failed to restart deployment/{name} in {namespace}: {exc}"
            ) from exc

    async def scale_deployment(self, name: str, namespace: str, replicas: int) -> str:
        """
        Scale a Deployment to the specified replica count.
        replicas=0 suspends the workload (hard stop on all LLM calls).
        """
        self._ensure_initialised()
        if Config.DRY_RUN:
            msg = f"[DRY-RUN] Would scale deployment/{name} to {replicas} replica(s) in {namespace}"
            log.info(msg)
            return msg

        patch_body = {"spec": {"replicas": replicas}}
        try:
            loop = asyncio.get_event_loop()
            await loop.run_in_executor(
                None,
                lambda: self._apps_v1.patch_namespaced_deployment_scale(
                    name=name,
                    namespace=namespace,
                    body=patch_body,
                ),
            )
            action = "suspended (scaled to 0)" if replicas == 0 else f"scaled to {replicas}"
            msg = f"deployment/{name} in namespace '{namespace}' {action}"
            log.info("k8s: %s", msg)
            return msg
        except Exception as exc:
            raise KubernetesClientError(
                f"Failed to scale deployment/{name} in {namespace}: {exc}"
            ) from exc

    async def cordon_node(self, node_name: str) -> str:
        """
        Mark a node as unschedulable.  Does not evict existing pods.
        Use when the runaway workload is tied to specific node resources.
        """
        self._ensure_initialised()
        if Config.DRY_RUN:
            msg = f"[DRY-RUN] Would cordon node/{node_name}"
            log.info(msg)
            return msg

        patch_body = {"spec": {"unschedulable": True}}
        try:
            loop = asyncio.get_event_loop()
            await loop.run_in_executor(
                None,
                lambda: self._core_v1.patch_node(name=node_name, body=patch_body),
            )
            msg = f"node/{node_name} cordoned — no new pods will be scheduled on it"
            log.info("k8s: %s", msg)
            return msg
        except Exception as exc:
            raise KubernetesClientError(
                f"Failed to cordon node/{node_name}: {exc}"
            ) from exc

    async def get_pod_logs(
        self, pod_name: str, namespace: str, tail_lines: int = 100
    ) -> str:
        """Retrieve the last N lines of logs from a pod for diagnostic purposes."""
        self._ensure_initialised()
        if Config.DRY_RUN:
            return f"[DRY-RUN] Would fetch last {tail_lines} log lines from pod/{pod_name} in {namespace}"

        try:
            loop = asyncio.get_event_loop()
            logs: str = await loop.run_in_executor(
                None,
                lambda: self._core_v1.read_namespaced_pod_log(
                    name=pod_name,
                    namespace=namespace,
                    tail_lines=tail_lines,
                    timestamps=True,
                ),
            )
            log.info(
                "k8s: retrieved %d log lines from pod/%s in %s",
                logs.count("\n"),
                pod_name,
                namespace,
            )
            return logs or "(no log output)"
        except Exception as exc:
            raise KubernetesClientError(
                f"Failed to get logs for pod/{pod_name} in {namespace}: {exc}"
            ) from exc

    async def describe_deployment(self, name: str, namespace: str) -> str:
        """Return a JSON snapshot of a Deployment for diagnostic context."""
        self._ensure_initialised()
        if Config.DRY_RUN:
            return f"[DRY-RUN] Would describe deployment/{name} in {namespace}"

        try:
            loop = asyncio.get_event_loop()
            obj = await loop.run_in_executor(
                None,
                lambda: self._apps_v1.read_namespaced_deployment(
                    name=name, namespace=namespace
                ),
            )
            # Sanitise: convert the k8s object to a plain dict via its JSON repr
            raw = obj.to_dict()
            # Omit the managed-fields blob — it is large and diagnostically useless
            raw.get("metadata", {}).pop("managed_fields", None)
            return json.dumps(raw, indent=2, default=str)
        except Exception as exc:
            raise KubernetesClientError(
                f"Failed to describe deployment/{name} in {namespace}: {exc}"
            ) from exc

    async def apply_rate_limit_flag(
        self, deployment_name: str, namespace: str, enabled: bool
    ) -> str:
        """
        Patch a well-known ConfigMap annotation to toggle a rate-limit flag.
        The AI workload is expected to watch this ConfigMap and honour the flag.

        Convention: ConfigMap named '<deployment>-runtime-config' in the same
        namespace, with key 'rate_limit_enabled' set to 'true' or 'false'.
        """
        self._ensure_initialised()
        cm_name = f"{deployment_name}-runtime-config"
        flag_value = "true" if enabled else "false"

        if Config.DRY_RUN:
            msg = (
                f"[DRY-RUN] Would set {cm_name}.data.rate_limit_enabled={flag_value} "
                f"in namespace '{namespace}'"
            )
            log.info(msg)
            return msg

        patch_body = {"data": {"rate_limit_enabled": flag_value}}
        try:
            loop = asyncio.get_event_loop()
            await loop.run_in_executor(
                None,
                lambda: self._core_v1.patch_namespaced_config_map(
                    name=cm_name, namespace=namespace, body=patch_body
                ),
            )
            action = "ENABLED" if enabled else "DISABLED"
            msg = (
                f"Rate limiting {action} for deployment/{deployment_name} "
                f"via ConfigMap '{cm_name}' in namespace '{namespace}'"
            )
            log.info("k8s: %s", msg)
            return msg
        except Exception as exc:
            raise KubernetesClientError(
                f"Failed to patch ConfigMap {cm_name} in {namespace}: {exc}"
            ) from exc


# Module-level singleton — instantiated once at startup
_k8s = KubernetesAdapter()


# ─────────────────────────────────────────────────────────────────────────────
#  Input validation helpers
#  Kubernetes resource names follow RFC 1123: [a-z0-9][a-z0-9-]{0,251}[a-z0-9]
#  Node names may also contain dots and forward slashes.
# ─────────────────────────────────────────────────────────────────────────────

_K8S_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._/-]{0,251}[a-zA-Z0-9]$|^[a-zA-Z0-9]$")


def _validate_k8s_name(value: str, field: str) -> str:
    """
    Validate and return a Kubernetes resource name.
    Raises ValueError if the name contains illegal characters.
    """
    stripped = value.strip()
    if not stripped:
        raise ValueError(f"'{field}' must not be empty")
    if not _K8S_NAME_RE.match(stripped):
        raise ValueError(
            f"'{field}' value '{stripped}' contains characters that are not "
            "permitted in Kubernetes resource names. "
            "Only alphanumerics, hyphens, dots, underscores, and forward slashes are allowed."
        )
    return stripped


def _validate_replica_count(value: int) -> int:
    if not isinstance(value, int) or value < 0 or value > 100:
        raise ValueError("replicas must be an integer between 0 and 100")
    return value


def _validate_tail_lines(value: int) -> int:
    if not isinstance(value, int) or value < 1 or value > 5000:
        raise ValueError("tail_lines must be an integer between 1 and 5000")
    return value


# ─────────────────────────────────────────────────────────────────────────────
#  MCP Server — tool definitions
# ─────────────────────────────────────────────────────────────────────────────

mcp_server = Server("remediation-mcp")


@mcp_server.list_tools()
async def list_tools() -> list[Tool]:
    """
    Advertise the available remediation tools to the MCP host.
    This handler is called once when the host connects and discovers capabilities.
    """
    return [
        Tool(
            name="restart_runaway_pod",
            description=(
                "Trigger a rolling restart of the Kubernetes Deployment that owns a runaway "
                "AI pod. This breaks infinite loops and clears in-memory runaway state without "
                "dropping the service — Kubernetes replaces pods one at a time. "
                "Use when CPU is saturated or an agentic loop is detected."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "pod_name": {
                        "type": "string",
                        "description": (
                            "Name of the affected pod (e.g. 'ai-agent-7d9f4b-xkj9m'). "
                            "The Deployment owning this pod is derived from the pod name prefix."
                        ),
                    },
                    "namespace": {
                        "type": "string",
                        "description": "Kubernetes namespace of the pod (e.g. 'production').",
                    },
                    "deployment_name": {
                        "type": "string",
                        "description": (
                            "Optional: explicit Deployment name. If omitted, derived from pod_name "
                            "by stripping the last two dash-separated segments."
                        ),
                    },
                },
                "required": ["pod_name", "namespace"],
            },
        ),
        Tool(
            name="scale_deployment",
            description=(
                "Scale a Deployment to a specified replica count. "
                "Use replicas=0 to hard-stop all LLM calls immediately (emergency FinOps brake). "
                "Use replicas=1 to resume after a fix is deployed."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "deployment_name": {
                        "type": "string",
                        "description": "Kubernetes Deployment name.",
                    },
                    "namespace": {
                        "type": "string",
                        "description": "Kubernetes namespace.",
                    },
                    "replicas": {
                        "type": "integer",
                        "description": "Target replica count (0–100). Use 0 to suspend.",
                        "minimum": 0,
                        "maximum": 100,
                    },
                },
                "required": ["deployment_name", "namespace", "replicas"],
            },
        ),
        Tool(
            name="cordon_node",
            description=(
                "Mark a Kubernetes node as unschedulable, preventing new pods from being "
                "scheduled on it. Does NOT evict existing pods. "
                "Use when a runaway workload is exhausting a specific node's resources."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "node_name": {
                        "type": "string",
                        "description": "Name of the Kubernetes node to cordon.",
                    },
                },
                "required": ["node_name"],
            },
        ),
        Tool(
            name="get_pod_logs",
            description=(
                "Retrieve recent log lines from a pod for diagnostic correlation. "
                "Use to identify loop patterns, exception stacks, or LLM API error responses "
                "before or after applying a remediation action."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "pod_name": {
                        "type": "string",
                        "description": "Name of the pod.",
                    },
                    "namespace": {
                        "type": "string",
                        "description": "Kubernetes namespace.",
                    },
                    "tail_lines": {
                        "type": "integer",
                        "description": "Number of lines to return from the end of the log (1–5000). Default: 100.",
                        "minimum": 1,
                        "maximum": 5000,
                    },
                },
                "required": ["pod_name", "namespace"],
            },
        ),
        Tool(
            name="describe_workload",
            description=(
                "Return a JSON snapshot of a Deployment resource for diagnostic context. "
                "Useful for verifying resource limits, replica count, image version, "
                "and environment variable configuration."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "deployment_name": {
                        "type": "string",
                        "description": "Name of the Kubernetes Deployment.",
                    },
                    "namespace": {
                        "type": "string",
                        "description": "Kubernetes namespace.",
                    },
                },
                "required": ["deployment_name", "namespace"],
            },
        ),
        Tool(
            name="apply_rate_limit",
            description=(
                "Enable or disable a runtime rate-limit flag on an AI workload by patching "
                "its runtime ConfigMap. The workload must implement a hot-reload watcher on "
                "the ConfigMap key 'rate_limit_enabled'. "
                "Use enabled=true to immediately cap LLM API call rates without a pod restart."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "deployment_name": {
                        "type": "string",
                        "description": "Deployment whose ConfigMap will be patched.",
                    },
                    "namespace": {
                        "type": "string",
                        "description": "Kubernetes namespace.",
                    },
                    "enabled": {
                        "type": "boolean",
                        "description": "true to enable rate limiting; false to disable.",
                    },
                },
                "required": ["deployment_name", "namespace", "enabled"],
            },
        ),
    ]


# ─────────────────────────────────────────────────────────────────────────────
#  Tool call dispatcher
# ─────────────────────────────────────────────────────────────────────────────

def _derive_deployment_name(pod_name: str) -> str:
    """
    Derive the Deployment name from a pod name by removing the ReplicaSet hash
    and pod-template hash suffix.

    Kubernetes pod names follow the pattern:
      <deployment>-<replicaset-hash>-<pod-hash>
    e.g. 'ai-agent-service-7d9f4b-xkj9m' → 'ai-agent-service'
    """
    parts = pod_name.split("-")
    # A ReplicaSet hash is typically 7–10 alphanumeric chars; pod hash is 5 chars.
    # Strip up to 2 trailing hash segments.
    if len(parts) >= 3:
        return "-".join(parts[:-2])
    if len(parts) == 2:
        return parts[0]
    return pod_name


@mcp_server.call_tool()
async def call_tool(name: str, arguments: dict[str, Any]) -> list[TextContent]:
    """
    Central dispatcher for all tool calls.
    Each tool is individually validated and executed; errors are returned as
    structured error messages rather than exceptions so the MCP host can
    surface them to the AI agent for reasoning.
    """
    log.info("tool call: %s  args=%s", name, arguments)
    start = time.monotonic()

    try:
        result = await _dispatch(name, arguments)
        elapsed = time.monotonic() - start
        log.info("tool call: %s completed in %.3fs", name, elapsed)
        return [TextContent(type="text", text=result)]

    except ValueError as exc:
        # Input validation failure — agent should retry with corrected parameters
        msg = f"❌ Validation error in tool '{name}': {exc}"
        log.warning(msg)
        return [TextContent(type="text", text=msg)]

    except KubernetesClientError as exc:
        # K8s API failure — operational error, not a bug
        msg = f"❌ Kubernetes API error in tool '{name}': {exc}"
        log.error(msg)
        return [TextContent(type="text", text=msg)]

    except Exception as exc:
        # Unexpected failure — log full traceback
        msg = f"❌ Unexpected error in tool '{name}': {type(exc).__name__}: {exc}"
        log.exception("Unexpected error executing tool '%s'", name)
        return [TextContent(type="text", text=msg)]


async def _dispatch(name: str, args: dict[str, Any]) -> str:
    """Route a validated tool call to the appropriate KubernetesAdapter method."""

    if name == "restart_runaway_pod":
        pod_name = _validate_k8s_name(args.get("pod_name", ""), "pod_name")
        namespace = _validate_k8s_name(args.get("namespace", ""), "namespace")
        deployment_name = args.get("deployment_name") or _derive_deployment_name(pod_name)
        deployment_name = _validate_k8s_name(deployment_name, "deployment_name")
        result = await _k8s.restart_deployment(deployment_name, namespace)
        return (
            f"✅ {result}\n\n"
            f"The Deployment '{deployment_name}' in namespace '{namespace}' has received a "
            f"rolling restart signal. Kubernetes will replace pods one at a time. "
            f"Monitor with: kubectl rollout status deployment/{deployment_name} -n {namespace}"
        )

    elif name == "scale_deployment":
        deployment_name = _validate_k8s_name(args.get("deployment_name", ""), "deployment_name")
        namespace       = _validate_k8s_name(args.get("namespace", ""), "namespace")
        replicas        = _validate_replica_count(int(args.get("replicas", -1)))
        result = await _k8s.scale_deployment(deployment_name, namespace, replicas)
        finops_note = (
            "\n\n⚠️  Scaled to 0 — all LLM API calls have stopped. "
            "Remember to scale back up after deploying a fix: "
            f"kubectl scale deployment/{deployment_name} --replicas=1 -n {namespace}"
            if replicas == 0
            else ""
        )
        return f"✅ {result}{finops_note}"

    elif name == "cordon_node":
        node_name = _validate_k8s_name(args.get("node_name", ""), "node_name")
        result = await _k8s.cordon_node(node_name)
        return (
            f"✅ {result}\n\n"
            f"No new pods will be scheduled on node '{node_name}'. "
            f"To uncordon when resolved: kubectl uncordon {node_name}"
        )

    elif name == "get_pod_logs":
        pod_name   = _validate_k8s_name(args.get("pod_name", ""), "pod_name")
        namespace  = _validate_k8s_name(args.get("namespace", ""), "namespace")
        tail_lines = _validate_tail_lines(int(args.get("tail_lines", 100)))
        logs = await _k8s.get_pod_logs(pod_name, namespace, tail_lines)
        return f"📋 Last {tail_lines} log lines from pod/{pod_name} in '{namespace}':\n\n```\n{logs}\n```"

    elif name == "describe_workload":
        deployment_name = _validate_k8s_name(args.get("deployment_name", ""), "deployment_name")
        namespace       = _validate_k8s_name(args.get("namespace", ""), "namespace")
        description = await _k8s.describe_deployment(deployment_name, namespace)
        return f"📦 Deployment description for '{deployment_name}' in '{namespace}':\n\n```json\n{description}\n```"

    elif name == "apply_rate_limit":
        deployment_name = _validate_k8s_name(args.get("deployment_name", ""), "deployment_name")
        namespace       = _validate_k8s_name(args.get("namespace", ""), "namespace")
        enabled         = bool(args.get("enabled", True))
        result = await _k8s.apply_rate_limit_flag(deployment_name, namespace, enabled)
        return f"✅ {result}"

    else:
        raise ValueError(f"Unknown tool: '{name}'. Available tools: restart_runaway_pod, scale_deployment, cordon_node, get_pod_logs, describe_workload, apply_rate_limit")


# ─────────────────────────────────────────────────────────────────────────────
#  Authentication middleware
# ─────────────────────────────────────────────────────────────────────────────

def _verify_bearer_token(request: Request) -> None:
    """
    Validate the Authorization: Bearer <token> header when an API key is
    configured.  Passes through without checking if no key is configured
    (developer convenience mode — never use in production without a key).
    """
    if Config.API_KEY is None:
        return  # Auth disabled

    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or malformed Authorization header. Expected: 'Bearer <token>'",
            headers={"WWW-Authenticate": "Bearer"},
        )
    token = auth_header.removeprefix("Bearer ").strip()
    if token != Config.API_KEY:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid API key",
        )


# ─────────────────────────────────────────────────────────────────────────────
#  FastAPI application + SSE transport
# ─────────────────────────────────────────────────────────────────────────────

# The SSE transport bridges the HTTP layer and the MCP protocol layer.
# It owns two HTTP routes:
#   GET  /sse       — client opens an SSE stream; receives the session endpoint URL
#   POST /messages  — client sends JSON-RPC requests; responses flow back via SSE
sse_transport = SseServerTransport("/messages")


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    Config.log_startup()
    yield
    log.info("remediation-mcp shutting down")


app = FastAPI(
    title="Remediation MCP Server",
    description="Runaway AI Agent Remediation — MCP over SSE",
    version="1.0.0",
    docs_url="/docs",       # Swagger UI (disable in prod via env if desired)
    redoc_url="/redoc",
    lifespan=lifespan,
)


@app.get("/health", tags=["ops"])
async def health() -> JSONResponse:
    """Liveness + readiness probe endpoint."""
    return JSONResponse(
        content={
            "status": "ok",
            "server": "remediation-mcp",
            "version": "1.0.0",
            "dry_run": Config.DRY_RUN,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
    )


@app.get("/sse", tags=["mcp"])
async def sse_endpoint(
    request: Request,
    _auth: None = Depends(_verify_bearer_token),
) -> Response:
    """
    SSE initialisation endpoint.
    The MCP client (BOB / any MCP host) connects here to establish the
    event stream.  The transport replies with the messages endpoint URL
    then keeps the connection alive for the duration of the session.
    """
    async with sse_transport.connect_sse(
        request.scope, request.receive, request._send  # type: ignore[attr-defined]
    ) as (read_stream, write_stream):
        await mcp_server.run(
            read_stream,
            write_stream,
            mcp_server.create_initialization_options(),
        )
    # FastAPI expects a Response return; the SSE loop above handles the actual I/O.
    return Response()


@app.post("/messages", tags=["mcp"])
async def messages_endpoint(
    request: Request,
    _auth: None = Depends(_verify_bearer_token),
) -> Response:
    """
    JSON-RPC message endpoint.
    Receives tool call requests from the MCP host and routes them through
    the SSE transport back to the mcp_server handler.
    """
    await sse_transport.handle_post_message(
        request.scope, request.receive, request._send  # type: ignore[attr-defined]
    )
    return Response()


# ─────────────────────────────────────────────────────────────────────────────
#  Entry point
# ─────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    uvicorn.run(
        "server:app",
        host=Config.SERVER_HOST,
        port=Config.SERVER_PORT,
        log_level=LOG_LEVEL.lower(),
        # Production hardening: single worker (stateless), let Kubernetes scale
        workers=1,
        # Disable reload in production; enable locally with --reload flag
        reload=False,
        # Access log to stderr
        access_log=True,
    )
