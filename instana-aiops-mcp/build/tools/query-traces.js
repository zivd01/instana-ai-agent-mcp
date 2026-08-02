// ─────────────────────────────────────────────────────────────────────────────
//  Tool: query-traces
//  Queries Instana for traces on a given entity / service
// ─────────────────────────────────────────────────────────────────────────────
import { z } from "zod";
import { isAIEndpoint } from "../instana-client.js";
export function registerQueryTracesTool(server, getClient) {
    server.registerTool("query-traces", {
        description: "Query IBM Instana for distributed traces on a specific entity or service. " +
            "Requires Instana credentials to be configured. " +
            "Returns a summary of recent traces including durations, span counts, error rates, " +
            "and any AI/LLM endpoint calls detected.",
        inputSchema: z.object({
            entity_id: z
                .string()
                .optional()
                .describe("Instana entity/snapshot ID to scope the trace query."),
            service_name: z
                .string()
                .optional()
                .describe("Service name filter (partial match supported)."),
            trace_ids: z
                .array(z.string())
                .optional()
                .describe("Specific trace IDs to fetch. Supersedes entity_id/service_name if provided."),
            window_minutes: z
                .number()
                .min(1)
                .max(60)
                .optional()
                .describe("Look-back window in minutes. Default: 10."),
            max_results: z
                .number()
                .min(1)
                .max(100)
                .optional()
                .describe("Maximum number of traces to return. Default: 25."),
        }),
    }, async ({ entity_id, service_name, trace_ids, window_minutes, max_results }) => {
        const client = getClient();
        if (!client) {
            return {
                content: [
                    {
                        type: "text",
                        text: "❌ Instana credentials not configured. Set INSTANA_BASE_URL and INSTANA_API_TOKEN environment variables.",
                    },
                ],
                isError: true,
            };
        }
        try {
            let traces;
            if (trace_ids && trace_ids.length > 0) {
                const results = await Promise.allSettled(trace_ids.slice(0, 10).map((id) => client.getTrace(id)));
                traces = results
                    .filter((r) => r.status === "fulfilled")
                    .map((r) => r.value);
            }
            else {
                traces = await client.queryTraces({
                    entityId: entity_id,
                    serviceName: service_name,
                    windowMs: (window_minutes ?? 10) * 60_000,
                    maxResults: max_results ?? 25,
                });
            }
            if (traces.length === 0) {
                return {
                    content: [{ type: "text", text: "No traces found for the given parameters in the specified time window." }],
                };
            }
            const lines = [
                `## Trace Query Results`,
                `Found **${traces.length}** trace(s) in the last ${window_minutes ?? 10} minutes.`,
                "",
                "| Trace ID | Duration | Spans | Errors | AI Calls | Services |",
                "|----------|----------|-------|--------|----------|----------|",
            ];
            // Use the canonical isAIEndpoint helper — single source of truth for
            // AI provider pattern matching (DRY: avoids duplicating regexes here).
            for (const t of traces) {
                const aiCalls = t.spans.filter((s) => (s.http?.url && isAIEndpoint(s.http.url)) ||
                    (s.destination && isAIEndpoint(s.destination))).length;
                const errorCount = t.spans.filter((s) => s.error).length;
                lines.push(`| \`${t.traceId.slice(0, 16)}…\` | ${(t.duration / 1000).toFixed(2)}s | ${t.spans.length} | ${errorCount} | **${aiCalls}** | ${t.services.slice(0, 2).join(", ")} |`);
            }
            const totalAICalls = traces.flatMap((t) => t.spans).filter((s) => (s.http?.url && isAIEndpoint(s.http.url)) ||
                (s.destination && isAIEndpoint(s.destination))).length;
            if (totalAICalls > 0) {
                lines.push("", `> ⚠️ **${totalAICalls} AI/LLM endpoint calls detected** across all traces. Consider running \`analyze-alert\` for full runaway detection.`);
            }
            return { content: [{ type: "text", text: lines.join("\n") }] };
        }
        catch (err) {
            return {
                content: [{ type: "text", text: `❌ Failed to query traces: ${err instanceof Error ? err.message : String(err)}` }],
                isError: true,
            };
        }
    });
}
