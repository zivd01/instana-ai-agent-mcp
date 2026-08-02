// ─────────────────────────────────────────────────────────────────────────────
//  Tool: analyze-alert
//  Primary entry point — ingests an Instana alert payload (JSON), optionally
//  fetches deeper trace + metric data, and returns a full incident report.
// ─────────────────────────────────────────────────────────────────────────────
import { z } from "zod";
import { detectRunawaySignals } from "../engine/detector.js";
import { buildIncidentReport } from "../engine/reporter.js";
import { formatIncidentReport } from "./format-report.js";
// ── Input Schema ──────────────────────────────────────────────────────────────
export const analyzeAlertSchema = z.object({
    alert_payload: z
        .string()
        .describe("JSON string of the Instana alert/event payload. Must contain at least 'id' and 'title'. " +
        "Paste the raw webhook body or Instana event JSON here."),
    fetch_traces: z
        .boolean()
        .optional()
        .describe("If true (default), automatically query Instana for trace data to enrich the analysis. " +
        "Set to false to perform a heuristic-only analysis on the alert payload alone."),
    fetch_metrics: z
        .boolean()
        .optional()
        .describe("If true (default), automatically query Instana for CPU/memory metrics to enrich analysis."),
    analysis_window_minutes: z
        .number()
        .min(1)
        .max(60)
        .optional()
        .describe("Look-back window in minutes for trace/metric queries. Default: 10."),
    output_format: z
        .enum(["markdown", "json"])
        .optional()
        .describe("Output format. 'markdown' (default) is human-readable; 'json' is machine-readable."),
});
// ── Registration ──────────────────────────────────────────────────────────────
export function registerAnalyzeAlertTool(server, getClient) {
    server.registerTool("analyze-alert", {
        description: "Analyse an IBM Instana alert payload to detect runaway AI agents. " +
            "Performs full AIOps + FinOps analysis: identifies recursive loops, LLM token burn, " +
            "sub-task explosions, CPU saturation, memory leaks, and retry storms. " +
            "Returns a structured incident report with root-cause assessment, FinOps cost impact, " +
            "and prioritised remediation actions. If Instana credentials are configured, " +
            "automatically enriches the analysis with live trace and metric data.",
        inputSchema: analyzeAlertSchema,
    }, async ({ alert_payload, fetch_traces, fetch_metrics, analysis_window_minutes, output_format }) => {
        // Guard against unreasonably large payloads before parsing — a malicious or
        // accidental multi-MB string would block the JS event loop during JSON.parse.
        const MAX_PAYLOAD_BYTES = 512 * 1024; // 512 KB
        if (alert_payload.length > MAX_PAYLOAD_BYTES) {
            return {
                content: [{ type: "text", text: `❌ alert_payload exceeds the 512 KB limit (received ${alert_payload.length} bytes). Trim the payload and retry.` }],
                isError: true,
            };
        }
        // Parse alert
        let alert;
        try {
            alert = JSON.parse(alert_payload);
        }
        catch {
            return {
                content: [{ type: "text", text: "❌ Failed to parse `alert_payload` as JSON. Please provide a valid JSON string." }],
                isError: true,
            };
        }
        // Minimal structural validation: title is the only field used in every
        // code path; fail early with a clear message rather than producing a
        // report with "undefined" entity names.
        if (typeof alert.title !== "string" || alert.title.trim() === "") {
            return {
                content: [{ type: "text", text: "❌ alert_payload must contain a non-empty string field `title`." }],
                isError: true,
            };
        }
        const client = getClient();
        const windowMs = (analysis_window_minutes ?? 10) * 60 * 1000;
        const ctx = { alert };
        // Enrich with traces
        if ((fetch_traces ?? true) && client) {
            try {
                const filters = [];
                if (alert.entity?.serviceId) {
                    filters.push({ name: "service.id", value: alert.entity.serviceId });
                }
                if (alert.entity?.label) {
                    filters.push({ name: "service.name", value: alert.entity.label });
                }
                // Also try any explicit trace IDs embedded in the alert
                if (alert.traceIds && alert.traceIds.length > 0) {
                    const traceResults = await Promise.allSettled(alert.traceIds.slice(0, 5).map((tid) => client.getTrace(tid)));
                    ctx.traces = traceResults
                        .filter((r) => r.status === "fulfilled")
                        .map((r) => r.value);
                }
                // Query broader traces
                const queryResults = await client.queryTraces({
                    entityId: alert.entity?.entityId,
                    serviceName: alert.entity?.serviceName,
                    tagFilters: filters,
                    windowMs,
                    maxResults: 50,
                });
                ctx.traces = [...(ctx.traces ?? []), ...queryResults];
            }
            catch (err) {
                // Non-fatal — continue with heuristic analysis
                console.error("Trace fetch failed:", err);
            }
        }
        // Enrich with metrics
        if ((fetch_metrics ?? true) && client && alert.entity?.entityId) {
            try {
                ctx.metrics = await client.getMetrics({
                    entityId: alert.entity.entityId,
                    entityType: alert.entity.entityType,
                    metrics: [
                        "cpu.used_user_percent",
                        "mem.used_percent",
                        "net.bytes_rcvd",
                        "net.bytes_sent",
                    ],
                    windowMs,
                });
            }
            catch (err) {
                console.error("Metrics fetch failed:", err);
            }
        }
        // Run detection + build report
        const signals = detectRunawaySignals(ctx);
        const report = buildIncidentReport(ctx, signals);
        const fmt = output_format ?? "markdown";
        const output = fmt === "json"
            ? JSON.stringify(report, null, 2)
            : formatIncidentReport(report);
        return { content: [{ type: "text", text: output }] };
    });
}
