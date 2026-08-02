// ─────────────────────────────────────────────────────────────────────────────
//  Tool: get-events
//  Lists recent Instana events / incidents for an entity
// ─────────────────────────────────────────────────────────────────────────────
import { z } from "zod";
export function registerGetEventsTool(server, getClient) {
    server.registerTool("get-events", {
        description: "List recent IBM Instana events and incidents for a specific entity or globally. " +
            "Useful for understanding the broader incident context around an alert, " +
            "identifying correlated issues, and seeing event history. Requires Instana credentials.",
        inputSchema: z.object({
            entity_id: z
                .string()
                .optional()
                .describe("Instana entity ID to scope the event query. Omit for global events."),
            window_minutes: z
                .number()
                .min(1)
                .max(120)
                .optional()
                .describe("Look-back window in minutes. Default: 30."),
            max_results: z
                .number()
                .min(1)
                .max(50)
                .optional()
                .describe("Maximum events to return. Default: 20."),
        }),
    }, async ({ entity_id, window_minutes, max_results }) => {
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
            const events = await client.getEvents({
                entityId: entity_id,
                windowMs: (window_minutes ?? 30) * 60_000,
                maxResults: max_results ?? 20,
            });
            if (events.length === 0) {
                return {
                    content: [{ type: "text", text: "No events found in the specified time window." }],
                };
            }
            const severityLabel = (s) => s >= 10 ? "🔴 CRITICAL" : s >= 5 ? "🟡 WARNING" : "🔵 INFO";
            const lines = [
                `## Recent Events (last ${window_minutes ?? 30} min)`,
                `Found **${events.length}** event(s).`,
                "",
                "| Severity | Title | Type | Entity | Start |",
                "|----------|-------|------|--------|-------|",
            ];
            for (const ev of events) {
                const start = new Date(ev.startTime).toISOString().slice(0, 19).replace("T", " ");
                lines.push(`| ${severityLabel(ev.severity)} | ${ev.title.slice(0, 50)} | ${ev.type} | ${ev.entityId?.slice(0, 12) ?? "—"} | ${start} |`);
            }
            const criticalCount = events.filter((e) => e.severity >= 10).length;
            if (criticalCount > 0) {
                lines.push("", `> ⚠️ **${criticalCount} critical event(s)** detected. Use \`analyze-alert\` for runaway AI analysis.`);
            }
            return { content: [{ type: "text", text: lines.join("\n") }] };
        }
        catch (err) {
            return {
                content: [{ type: "text", text: `❌ Failed to fetch events: ${err instanceof Error ? err.message : String(err)}` }],
                isError: true,
            };
        }
    });
}
