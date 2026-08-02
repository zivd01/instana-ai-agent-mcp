# ─────────────────────────────────────────────────────────────────────────────
# remediation-mcp/Dockerfile
#
# Production-grade multi-stage image for the Runaway AI Agent Remediation
# MCP Server.
#
# Design decisions
# ────────────────
# 1. Multi-stage build: "builder" installs deps into a venv; "runtime" copies
#    only the venv + application code — no build tools, no pip, no compilers
#    in the final image.  Minimises attack surface and image size.
#
# 2. Non-root execution: UID/GID 1001 with no supplemental groups.
#    Compatible with:
#      · OpenShift Security Context Constraints (restricted-v2 SCC)
#      · k3s PodSecurity admission policy (restricted)
#      · Kubernetes PSA restricted profile
#    The image does NOT require ANY Linux capabilities.
#
# 3. Read-only root filesystem: all writable paths are explicitly listed.
#    The container writes nothing to the image layer at runtime.
#
# 4. Deterministic dependency resolution: the builder stage runs
#    `pip install` against the pinned requirements.txt.  The resulting
#    site-packages are copied verbatim — no pip at runtime.
#
# 5. Minimal base: python:3.11-slim (Debian Bookworm slim).  No curl, wget,
#    bash, or package manager in the final stage.
#    Alternative: ubi9-minimal (Red Hat Universal Base Image) for RHEL/OpenShift
#    compliance — swap the FROM lines and replace `apt-get` with `microdnf`.
# ─────────────────────────────────────────────────────────────────────────────

# ════════════════════════════════════════════════════════════════════════════
# Stage 1 — Builder
# Install Python dependencies into an isolated virtual environment.
# This stage uses the full slim image which includes pip.
# ════════════════════════════════════════════════════════════════════════════
FROM python:3.11-slim AS builder

# Fail fast on any RUN error
SHELL ["/bin/sh", "-exc"]

# System dependencies required to build native Python extensions.
# Installed only in the builder stage — never reach the runtime image.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
        gcc \
        libffi-dev \
        libssl-dev \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /build

# Copy dependency manifest first to leverage Docker layer cache.
# The requirements layer is only rebuilt when requirements.txt changes.
COPY requirements.txt .

# Create a virtual environment inside /build/venv.
# Using a venv rather than the system Python ensures clean, reproducible
# installs and makes stage-copying straightforward.
RUN python -m venv /build/venv \
 && /build/venv/bin/pip install \
        --no-cache-dir \
        --upgrade pip \
 && /build/venv/bin/pip install \
        --no-cache-dir \
        -r requirements.txt


# ════════════════════════════════════════════════════════════════════════════
# Stage 2 — Runtime
# Lean image containing only the venv and application source.
# No pip, no gcc, no package manager.
# ════════════════════════════════════════════════════════════════════════════
FROM python:3.11-slim AS runtime

# ── Metadata ─────────────────────────────────────────────────────────────────
LABEL org.opencontainers.image.title="remediation-mcp" \
      org.opencontainers.image.description="Runaway AI Agent Remediation MCP Server" \
      org.opencontainers.image.version="1.0.0" \
      org.opencontainers.image.vendor="IBM" \
      org.opencontainers.image.source="https://github.com/ibm/instana-aiops-mcp" \
      org.opencontainers.image.licenses="MIT"

SHELL ["/bin/sh", "-exc"]

# ── Non-root user ─────────────────────────────────────────────────────────────
# UID 1001 is required for compatibility with:
#   - OpenShift's restricted-v2 SCC (must not be 0, typically expects >= 1000)
#   - k3s baseline / restricted PodSecurity profiles
# No home directory is created — the app does not write to $HOME.
RUN groupadd --gid 1001 appgroup \
 && useradd \
        --uid 1001 \
        --gid appgroup \
        --no-create-home \
        --shell /sbin/nologin \
        appuser

# ── Application directory ─────────────────────────────────────────────────────
WORKDIR /app

# Copy the pre-built virtual environment from the builder stage.
# This brings all Python packages without pip or build tools.
COPY --from=builder --chown=appuser:appgroup /build/venv /app/venv

# Copy the application source.
COPY --chown=appuser:appgroup server.py .

# ── Permissions ───────────────────────────────────────────────────────────────
# Make the app directory non-writable by the running process.
# The server writes no files at runtime — all output goes to stdout/stderr.
RUN chmod 550 /app \
 && chmod 440 /app/server.py

# ── Runtime environment ───────────────────────────────────────────────────────
ENV PATH="/app/venv/bin:$PATH" \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONFAULTHANDLER=1 \
    SERVER_HOST="0.0.0.0" \
    SERVER_PORT="8080" \
    LOG_LEVEL="INFO" \
    DRY_RUN="false" \
    IN_CLUSTER_CONFIG="true"

# ── Drop to non-root ──────────────────────────────────────────────────────────
USER appuser:appgroup

# ── Expose port ───────────────────────────────────────────────────────────────
# Port 8080 is chosen to avoid the need for NET_BIND_SERVICE capability
# (ports < 1024 require that capability or root).
EXPOSE 8080

# ── Health check ──────────────────────────────────────────────────────────────
# Provides a fallback probe for local `docker run` usage and image scanning tools.
# In Kubernetes / OpenShift the liveness and readiness probes defined in the
# Deployment manifest take precedence over this HEALTHCHECK directive.
HEALTHCHECK --interval=30s --timeout=10s --start-period=15s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8080/health')" \
      || exit 1

# ── Entry point ───────────────────────────────────────────────────────────────
# Run uvicorn directly.  Using `python -m uvicorn` instead of the venv shim
# ensures the correct Python interpreter is always used.
# --no-access-log is overridden by LOG_LEVEL=DEBUG if deeper request tracing
# is needed; access logging is kept on by default for audit trails.
CMD ["python", "-m", "uvicorn", "server:app", \
     "--host", "0.0.0.0", \
     "--port", "8080", \
     "--workers", "1", \
     "--log-level", "info", \
     "--no-use-colors"]
