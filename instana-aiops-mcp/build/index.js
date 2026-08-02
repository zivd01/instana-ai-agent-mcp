#!/usr/bin/env node
// ─────────────────────────────────────────────────────────────────────────────
//  Instana AIOps MCP Server
//  Detects Runaway AI Agents via IBM Instana telemetry
//
//  Environment Variables:
//    INSTANA_BASE_URL   — e.g. https://my-tenant.instana.io  (optional)
//    INSTANA_API_TOKEN  — Instana API token with read access  (optional)
//
//  Tools exposed:
//    analyze-alert   — Primary tool: ingest alert JSON, run full analysis
//    query-traces    — Fetch Instana distributed traces for an entity
//    query-metrics   — Fetch Instana infrastructure metrics
//    get-events      — List Instana events / incidents
//    remediate       — Generate remediation runbooks for detected signals
// ─────────────────────────────────────────────────────────────────────────────
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { InstanaClient } from "./instana-client.js";
import { registerAnalyzeAlertTool } from "./tools/analyze-alert.js";
import { registerQueryTracesTool } from "./tools/query-traces.js";
import { registerQueryMetricsTool } from "./tools/query-metrics.js";
import { registerGetEventsTool } from "./tools/get-events.js";
import { registerRemediateTool } from "./tools/remediate.js";
// ── Instana Client (optional — enriches analysis if credentials present) ──────
// Credentials are read ONCE at startup so that repeated getClient() calls do not
// re-inspect process.env on every tool invocation.  This also ensures that if the
// env is not set at launch the null sentinel is stable for the lifetime of the
// process — consistent, predictable, and free from TOCTOU races.
function createClientIfConfigured() {
    const baseUrl = process.env["INSTANA_BASE_URL"];
    const apiToken = process.env["INSTANA_API_TOKEN"];
    if (!baseUrl || !apiToken) {
        console.error("[instana-aiops-mcp] No Instana credentials configured. " +
            "Running in heuristic-only mode. " +
            "Set INSTANA_BASE_URL and INSTANA_API_TOKEN to enable live API enrichment.");
        return null;
    }
    // Log the base URL for audit trail; never log the token itself.
    console.error(`[instana-aiops-mcp] Instana client configured for: ${baseUrl}`);
    return new InstanaClient({ baseUrl, apiToken });
}
// ── Server Bootstrap ──────────────────────────────────────────────────────────
async function main() {
    const server = new McpServer({
        name: "instana-aiops-mcp",
        version: "1.0.0",
    });
    // Resolve credentials once at startup — stable reference for all tools.
    const client = createClientIfConfigured();
    const getClient = () => client;
    // Register all tools
    registerAnalyzeAlertTool(server, getClient);
    registerQueryTracesTool(server, getClient);
    registerQueryMetricsTool(server, getClient);
    registerGetEventsTool(server, getClient);
    registerRemediateTool(server);
    // Connect via stdio transport
    const transport = new StdioServerTransport();
    await server.connect(transport);
    console.error("[instana-aiops-mcp] Server running on stdio — ready to detect runaway AI agents.");
}
main().catch((error) => {
    console.error("[instana-aiops-mcp] Fatal error:", error);
    process.exit(1);
});
