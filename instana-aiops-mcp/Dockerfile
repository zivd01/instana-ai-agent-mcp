# ─────────────────────────────────────────────────────────────────────────────
# instana-aiops-mcp/Dockerfile
#
# Container image for the Instana AIOps MCP Detection Server.
# Used when running the server as an in-cluster sidecar or via Docker Compose.
#
# Design decisions
# ────────────────
# 1. Multi-stage build: "builder" compiles TypeScript; "runtime" contains only
#    the compiled JS + production node_modules.  No tsc, no devDependencies
#    in the final image.
#
# 2. Non-root: UID 1001 — consistent with the remediation-mcp server and
#    compatible with OpenShift restricted-v2 SCC.
#
# 3. Minimal base: node:24-alpine (musl libc, ~50 MB).
#    Alpine reduces attack surface and image size vs. Debian-based images.
#
# 4. Read-only root: the server writes nothing at runtime; all output goes
#    to stdout/stderr.  Only /tmp is writable (via tmpfs in k8s).
#
# Primary use: stdio MCP transport — no port exposed by default.
# The CMD runs the server and its stdout/stderr are consumed by the parent
# MCP host process via stdio pipes.
# ─────────────────────────────────────────────────────────────────────────────

# ════════════════════════════════════════════════════════════════════════════
# Stage 1 — Builder
# Install all dependencies (including devDependencies) and compile TypeScript
# ════════════════════════════════════════════════════════════════════════════
FROM node:24-alpine AS builder

SHELL ["/bin/sh", "-exc"]

WORKDIR /build

# Copy manifests first — leverages Docker layer cache.
# npm ci only reruns when package-lock.json changes.
COPY package.json package-lock.json tsconfig.json ./

# Install ALL deps (including devDeps: typescript, @types/node)
RUN npm ci --include=dev

# Copy source and compile
COPY src/ ./src/
RUN npm run build

# Prune devDependencies — only production deps go to the runtime stage
RUN npm prune --omit=dev


# ════════════════════════════════════════════════════════════════════════════
# Stage 2 — Runtime
# Lean image: compiled JS + production node_modules only
# ════════════════════════════════════════════════════════════════════════════
FROM node:24-alpine AS runtime

# ── Metadata ─────────────────────────────────────────────────────────────────
LABEL org.opencontainers.image.title="instana-aiops-mcp" \
      org.opencontainers.image.description="Runaway AI Agent Detection MCP Server — IBM Instana" \
      org.opencontainers.image.version="1.0.0" \
      org.opencontainers.image.vendor="IBM" \
      org.opencontainers.image.source="https://github.com/ibm/instana-aiops-mcp" \
      org.opencontainers.image.licenses="MIT"

SHELL ["/bin/sh", "-exc"]

# ── Non-root user (UID 1001 — matches remediation-mcp for consistency) ────────
RUN addgroup -g 1001 -S appgroup \
 && adduser -u 1001 -S appuser -G appgroup -H -s /sbin/nologin

WORKDIR /app

# Copy compiled output and pruned production node_modules
COPY --from=builder --chown=appuser:appgroup /build/build ./build
COPY --from=builder --chown=appuser:appgroup /build/node_modules ./node_modules
COPY --from=builder --chown=appuser:appgroup /build/package.json ./

# Lock down permissions — server writes nothing to the filesystem at runtime
RUN chmod 550 /app \
 && chmod -R 440 /app/build \
 && chmod -R 440 /app/package.json

# ── Runtime environment ───────────────────────────────────────────────────────
ENV NODE_ENV=production \
    NODE_OPTIONS="--enable-source-maps" \
    # Suppress npm update-check noise in logs
    NO_UPDATE_NOTIFIER=1

# ── Drop to non-root ──────────────────────────────────────────────────────────
USER appuser:appgroup

# ── No EXPOSE: stdio transport uses no TCP port ───────────────────────────────
# If you run this server in HTTP/SSE mode in the future, add: EXPOSE 3000

# ── Entry point ───────────────────────────────────────────────────────────────
# The MCP host (BOB) spawns this as: node /app/build/index.js
# Its stdin/stdout carry the MCP JSON-RPC protocol.
# All application logs go to stderr (never stdout — would corrupt the protocol).
ENTRYPOINT ["node", "build/index.js"]
