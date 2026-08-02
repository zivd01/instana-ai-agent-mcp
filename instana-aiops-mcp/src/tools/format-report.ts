// ─────────────────────────────────────────────────────────────────────────────
//  Markdown Incident Report Formatter
// ─────────────────────────────────────────────────────────────────────────────

import type { IncidentReport } from "../types.js";
import { RunawaySignal } from "../types.js";

const SEVERITY_EMOJI: Record<string, string> = {
  CRITICAL: "🔴",
  HIGH: "🟠",
  MEDIUM: "🟡",
  LOW: "🟢",
};

const SIGNAL_EMOJI: Record<RunawaySignal, string> = {
  [RunawaySignal.RECURSIVE_API_LOOP]: "🔁",
  [RunawaySignal.LLM_TOKEN_BURN]: "💸",
  [RunawaySignal.SUB_TASK_EXPLOSION]: "💥",
  [RunawaySignal.CPU_SATURATION]: "🔥",
  [RunawaySignal.MEMORY_LEAK]: "📈",
  [RunawaySignal.ERROR_RETRY_STORM]: "⛈️",
  [RunawaySignal.DEEP_RECURSION]: "🌀",
  [RunawaySignal.LONG_RUNNING_TRACE]: "⏱️",
};

export function formatIncidentReport(report: IncidentReport): string {
  const sevEmoji = SEVERITY_EMOJI[report.severity] ?? "⚪";
  const lines: string[] = [];

  // ── Header ─────────────────────────────────────────────────────────────────
  lines.push(
    `# ${report.title}`,
    `> **Report ID:** \`${report.reportId}\`  |  **Generated:** ${report.generatedAt}`,
    ""
  );

  // ── Status Banner ──────────────────────────────────────────────────────────
  const statusLine = report.isRunawayAI
    ? `${sevEmoji} **RUNAWAY AI DETECTED** — Severity: **${report.severity}** | Confidence: **${report.confidence}**`
    : `✅ **No Runaway AI Pattern** — Standard incident`;
  lines.push(`---`, `## Status`, statusLine, "");

  // ── Summary ─────────────────────────────────────────────────────────────────
  lines.push(`## 📋 Summary`, report.summary, "");

  // ── Affected Entity ─────────────────────────────────────────────────────────
  lines.push(`## 🖥️ Affected Entity`);
  lines.push(`| Field | Value |`, `|-------|-------|`);
  lines.push(`| **Type** | ${report.affectedEntity.type} |`);
  lines.push(`| **Name** | \`${report.affectedEntity.name}\` |`);
  if (report.affectedEntity.namespace) {
    lines.push(`| **Namespace** | \`${report.affectedEntity.namespace}\` |`);
  }
  if (report.affectedEntity.host) {
    lines.push(`| **Host** | \`${report.affectedEntity.host}\` |`);
  }
  if (report.affectedEntity.serviceId) {
    lines.push(`| **Service ID** | \`${report.affectedEntity.serviceId}\` |`);
  }
  lines.push("");

  // ── Root Cause Assessment ───────────────────────────────────────────────────
  lines.push(
    `## 🔍 Root Cause Assessment`,
    `**Is this a Runaway AI?** ${report.isRunawayAI ? `**YES** ✅` : "**NO**"}`,
    `**Primary Signal:** ${report.rootCauseAssessment.primarySignal.replace(/_/g, " ")}`,
    "",
    report.rootCauseAssessment.explanation,
    ""
  );

  if (report.rootCauseAssessment.allSignals.length > 0) {
    lines.push("### Detected Signals");
    lines.push(
      "| Signal | Confidence | Cost Impact | Evidence |",
      "|--------|------------|-------------|---------|"
    );
    for (const sig of report.rootCauseAssessment.allSignals) {
      const emoji = SIGNAL_EMOJI[sig.signal as RunawaySignal] ?? "⚠️";
      lines.push(
        `| ${emoji} **${sig.signal.replace(/_/g, " ")}** | ${sig.confidence} | ${sig.costImpact} | ${sig.evidence} |`
      );
    }
    lines.push("");
  }

  // ── FinOps Impact ───────────────────────────────────────────────────────────
  const finopsEmoji = SEVERITY_EMOJI[report.finopsImpact.overallRisk] ?? "⚪";
  lines.push(
    `## 💰 FinOps / Cost Impact`,
    `**Overall Risk:** ${finopsEmoji} **${report.finopsImpact.overallRisk}**`,
    ""
  );
  for (const detail of report.finopsImpact.details) {
    lines.push(`- ${detail}`);
  }
  if (report.finopsImpact.estimatedTokenBurnRate) {
    lines.push(`- **Token Burn Rate:** ${report.finopsImpact.estimatedTokenBurnRate}`);
  }
  if (report.finopsImpact.estimatedComputeCost) {
    lines.push(`- **Compute Cost:** ${report.finopsImpact.estimatedComputeCost}`);
  }
  lines.push("");

  // ── Remediation ─────────────────────────────────────────────────────────────
  if (report.remediationActions.length > 0) {
    lines.push(`## 🛠️ Recommended Remediation Actions`);
    lines.push("> Actions are ordered by priority. **Human approval required before execution.**", "");
    for (const action of report.remediationActions) {
      lines.push(
        `### Priority ${action.priority}: ${action.action}`,
        `**Rationale:** ${action.rationale}`,
        `**Estimated Impact:** ${action.estimatedImpact}`
      );
      if (action.command) {
        lines.push("", `\`\`\`bash`, action.command, `\`\`\``);
      }
      lines.push("");
    }
  } else {
    lines.push(
      `## 🛠️ Remediation`,
      "No runaway AI pattern detected. Follow standard incident response procedures.",
      ""
    );
  }

  // ── Evidence ─────────────────────────────────────────────────────────────────
  lines.push(
    `## 📊 Evidence`,
    `| Field | Value |`,
    `|-------|-------|`,
    `| **Alert ID** | \`${report.evidence.alertId}\` |`,
    `| **Traces Analysed** | ${report.evidence.traceCount} |`,
    `| **Metric Data Points** | ${report.evidence.metricSnapshots} |`,
    ""
  );
  if (report.evidence.keyObservations.length > 0) {
    lines.push("**Key Observations:**");
    for (const obs of report.evidence.keyObservations) {
      lines.push(`- ${obs}`);
    }
    lines.push("");
  }

  // ── Footer ─────────────────────────────────────────────────────────────────
  lines.push(
    "---",
    `*Generated by Instana AIOps MCP Server — IBM Instana Runaway AI Detection Engine*`,
    `*For deeper analysis, use the \`query-traces\` and \`query-metrics\` tools.*`
  );

  return lines.join("\n");
}
