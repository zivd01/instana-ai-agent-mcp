// ─────────────────────────────────────────────────────────────────────────────
//  Tool: query-metrics
//  Queries Instana infrastructure metrics for an entity
// ─────────────────────────────────────────────────────────────────────────────
import { z } from "zod";
export function registerQueryMetricsTool(server, getClient) {
    server.registerTool("query-metrics", {
        description: "Query IBM Instana for infrastructure metrics (CPU, memory, network I/O) for a specific entity. " +
            "Requires Instana credentials. Returns time-series data with statistical summary and " +
            "anomaly flags relevant to runaway AI workload detection.",
        inputSchema: z.object({
            entity_id: z
                .string()
                .describe("Instana entity/snapshot ID to query metrics for."),
            entity_type: z
                .string()
                .optional()
                .describe("Entity type, e.g. 'host', 'dockerContainer', 'kubernetesDeployment'. Default: 'host'."),
            metrics: z
                .array(z.enum([
                "cpu.used_user_percent",
                "mem.used_percent",
                "net.bytes_rcvd",
                "net.bytes_sent",
                "mem.used",
                "cpu.stolen_percent",
            ]))
                .optional()
                .describe("Metric IDs to query. Defaults to CPU + memory."),
            window_minutes: z
                .number()
                .min(1)
                .max(60)
                .optional()
                .describe("Look-back window in minutes. Default: 10."),
        }),
    }, async ({ entity_id, entity_type, metrics, window_minutes }) => {
        const client = getClient();
        if (!client) {
            return {
                content: [
                    {
                        type: "text",
                        text: "❌ Instana credentials not configured. Set INSTANA_BASE_URL and INSTANA_API_TOKEN.",
                    },
                ],
                isError: true,
            };
        }
        try {
            const results = await client.getMetrics({
                entityId: entity_id,
                entityType: entity_type,
                metrics: metrics ?? ["cpu.used_user_percent", "mem.used_percent"],
                windowMs: (window_minutes ?? 10) * 60_000,
            });
            if (results.length === 0) {
                return {
                    content: [{ type: "text", text: "No metric data returned for the given entity and time window." }],
                };
            }
            const lines = [
                `## Metric Results — Entity \`${entity_id}\``,
                `Window: last **${window_minutes ?? 10} minutes**`,
                "",
            ];
            for (const m of results) {
                const values = m.dataPoints.map((d) => d.value);
                if (values.length === 0)
                    continue;
                const latest = values[values.length - 1];
                const avg = values.reduce((a, b) => a + b, 0) / values.length;
                // Avoid Math.max/min spread — stack-overflows when dataPoints is large
                let max = -Infinity;
                let min = Infinity;
                for (const v of values) {
                    if (v > max)
                        max = v;
                    if (v < min)
                        min = v;
                }
                const flag = m.metricId.includes("cpu") && latest >= 85
                    ? "🔴 CRITICAL"
                    : m.metricId.includes("cpu") && latest >= 70
                        ? "🟡 ELEVATED"
                        : m.metricId.includes("mem") && latest >= 85
                            ? "🔴 CRITICAL"
                            : "🟢 NORMAL";
                lines.push(`### ${m.metricId}  ${flag}`, `- **Latest:** ${latest.toFixed(2)}${m.unit ?? "%"}`, `- **Avg:** ${avg.toFixed(2)}  **Min:** ${min.toFixed(2)}  **Max:** ${max.toFixed(2)}`, `- **Data points:** ${values.length}`, "");
            }
            return { content: [{ type: "text", text: lines.join("\n") }] };
        }
        catch (err) {
            return {
                content: [{ type: "text", text: `❌ Failed to query metrics: ${err instanceof Error ? err.message : String(err)}` }],
                isError: true,
            };
        }
    });
}
