// ─────────────────────────────────────────────────────────────────────────────
//  Incident Report Builder
//  Turns raw detection signals + context into a structured IncidentReport
// ─────────────────────────────────────────────────────────────────────────────
import { RunawaySignal } from "../types.js";
// ── Severity mapping ──────────────────────────────────────────────────────────
const SIGNAL_SEVERITY = {
    [RunawaySignal.LLM_TOKEN_BURN]: "CRITICAL",
    [RunawaySignal.RECURSIVE_API_LOOP]: "CRITICAL",
    [RunawaySignal.SUB_TASK_EXPLOSION]: "HIGH",
    [RunawaySignal.ERROR_RETRY_STORM]: "HIGH",
    [RunawaySignal.CPU_SATURATION]: "HIGH",
    [RunawaySignal.DEEP_RECURSION]: "MEDIUM",
    [RunawaySignal.MEMORY_LEAK]: "MEDIUM",
    [RunawaySignal.LONG_RUNNING_TRACE]: "LOW",
};
const SEVERITY_RANK = {
    CRITICAL: 4,
    HIGH: 3,
    MEDIUM: 2,
    LOW: 1,
};
// ── Remediation Playbooks ─────────────────────────────────────────────────────
const REMEDIATION_PLAYBOOKS = {
    [RunawaySignal.RECURSIVE_API_LOOP]: [
        {
            priority: 1,
            action: "Immediately restart the offending Pod/Container",
            command: "kubectl rollout restart deployment/<deployment-name> -n <namespace>",
            rationale: "Break the infinite loop by recycling the process state.",
            estimatedImpact: "Stops runaway compute consumption within seconds.",
        },
        {
            priority: 2,
            action: "Apply a circuit-breaker or loop guard in the agent's tool-use logic",
            rationale: "Prevent recurrence by adding max-iteration limits to agentic loops.",
            estimatedImpact: "Eliminates the root-cause code defect.",
        },
        {
            priority: 3,
            action: "Enable Instana Smart Alerts with a call-rate threshold on this service",
            rationale: "Auto-detect future loops before they cause significant cost.",
            estimatedImpact: "Reduces mean-time-to-detect from minutes to seconds.",
        },
    ],
    [RunawaySignal.LLM_TOKEN_BURN]: [
        {
            priority: 1,
            action: "Rate-limit the LLM API endpoint at the service mesh / ingress level",
            command: "kubectl apply -f rate-limit-policy.yaml",
            rationale: "Caps token burn rate to a safe maximum while root cause is investigated.",
            estimatedImpact: "Immediate cap on API cost accumulation.",
        },
        {
            priority: 2,
            action: "Suspend or scale-to-zero the offending AI workload deployment",
            command: "kubectl scale deployment/<deployment-name> --replicas=0 -n <namespace>",
            rationale: "Hard stop on all LLM calls from this service.",
            estimatedImpact: "Stops cost bleeding entirely. Causes service disruption.",
        },
        {
            priority: 3,
            action: "Review LLM provider usage dashboard and set a hard spend limit / quota",
            rationale: "Guard rail at the provider level to cap financial exposure.",
            estimatedImpact: "Limits maximum blast radius for future incidents.",
        },
        {
            priority: 4,
            action: "Implement prompt caching / semantic deduplication to avoid repeated identical calls",
            rationale: "Architectural fix — cache responses for identical prompts.",
            estimatedImpact: "Reduces token spend by up to 90% for looping workloads.",
        },
    ],
    [RunawaySignal.SUB_TASK_EXPLOSION]: [
        {
            priority: 1,
            action: "Restart the orchestrator Pod to clear the task queue",
            command: "kubectl delete pod <pod-name> -n <namespace>",
            rationale: "Clears the accumulated sub-task backlog.",
            estimatedImpact: "Stops exponential fan-out immediately.",
        },
        {
            priority: 2,
            action: "Add a maximum concurrency limit to the agent's sub-task spawning logic",
            rationale: "Prevent recursive spawning beyond a defined depth/breadth limit.",
            estimatedImpact: "Eliminates root cause in agent code.",
        },
    ],
    [RunawaySignal.CPU_SATURATION]: [
        {
            priority: 1,
            action: "Increase CPU resource limits temporarily to stabilise the workload",
            command: "kubectl set resources deployment/<name> --limits=cpu=4000m -n <namespace>",
            rationale: "Prevents OOMKill / throttling cascade while root cause is fixed.",
            estimatedImpact: "Stabilises latency. Does not stop the runaway — must pair with restart.",
        },
        {
            priority: 2,
            action: "Restart the Pod and monitor CPU trend post-restart",
            command: "kubectl rollout restart deployment/<deployment-name> -n <namespace>",
            rationale: "Clears any in-memory hot loop state.",
            estimatedImpact: "Typically resolves CPU saturation within 30–60 seconds.",
        },
    ],
    [RunawaySignal.MEMORY_LEAK]: [
        {
            priority: 1,
            action: "Configure a liveness probe with memory threshold to auto-restart on leak",
            rationale: "Auto-recovery mechanism for memory leaks in production.",
            estimatedImpact: "Reduces MTTR for future occurrences.",
        },
        {
            priority: 2,
            action: "Capture a heap dump before restarting for post-mortem analysis",
            command: "kubectl exec <pod-name> -n <namespace> -- jmap -dump:format=b,file=/tmp/heap.hprof 1",
            rationale: "Evidence for root-cause analysis without losing signal.",
            estimatedImpact: "Enables permanent fix via code change.",
        },
    ],
    [RunawaySignal.ERROR_RETRY_STORM]: [
        {
            priority: 1,
            action: "Implement exponential backoff with jitter on all retry logic",
            rationale: "Reduces thundering-herd load from synchronised retries.",
            estimatedImpact: "Reduces retry-driven load by 60–80%.",
        },
        {
            priority: 2,
            action: "Temporarily disable retries via feature flag and monitor error rate",
            rationale: "Quick mitigation to stop the storm while backoff is implemented.",
            estimatedImpact: "Immediate load reduction.",
        },
    ],
    [RunawaySignal.DEEP_RECURSION]: [
        {
            priority: 1,
            action: "Add a recursion depth guard / max-depth parameter to the agent's planner",
            rationale: "Prevents stack overflow and runaway recursive planning.",
            estimatedImpact: "Eliminates the class of deep-recursion defects.",
        },
    ],
    [RunawaySignal.LONG_RUNNING_TRACE]: [
        {
            priority: 1,
            action: "Add a timeout / deadline to the long-running operation",
            rationale: "Enforces a maximum execution budget for any single agent action.",
            estimatedImpact: "Prevents indefinite resource hold.",
        },
    ],
};
// ── Builder ───────────────────────────────────────────────────────────────────
export function buildIncidentReport(ctx, signals) {
    const { alert } = ctx;
    const isRunaway = signals.length > 0;
    // Determine overall severity
    const topSeverity = signals.reduce((acc, sig) => {
        const s = SIGNAL_SEVERITY[sig.signal] ?? "LOW";
        return SEVERITY_RANK[s] > SEVERITY_RANK[acc] ? s : acc;
    }, "LOW");
    // Overall confidence
    const highCount = signals.filter((s) => s.confidence === "HIGH").length;
    const overallConfidence = highCount >= 2 ? "HIGH" : highCount === 1 ? "MEDIUM" : signals.length > 0 ? "LOW" : "LOW";
    // Primary signal (highest severity + confidence).
    // Use a shallow copy to avoid mutating the caller's array — Array.sort() is in-place.
    const primarySignal = [...signals].sort((a, b) => SEVERITY_RANK[SIGNAL_SEVERITY[b.signal] ?? "LOW"] -
        SEVERITY_RANK[SIGNAL_SEVERITY[a.signal] ?? "LOW"])[0]?.signal ?? "UNDETERMINED";
    // Collect remediation from all detected signals (deduplicate by priority+action)
    const remediationMap = new Map();
    for (const sig of signals) {
        for (const action of REMEDIATION_PLAYBOOKS[sig.signal] ?? []) {
            if (!remediationMap.has(action.action)) {
                remediationMap.set(action.action, action);
            }
        }
    }
    const remediationActions = [...remediationMap.values()].sort((a, b) => a.priority - b.priority);
    // FinOps impact
    const hasCriticalCost = signals.some((s) => s.costImpact === "CRITICAL");
    const hasHighCost = signals.some((s) => s.costImpact === "HIGH");
    const finopsDetails = [];
    if (signals.some((s) => s.signal === RunawaySignal.LLM_TOKEN_BURN)) {
        finopsDetails.push("Active LLM token burn — API costs accumulating in real time.");
    }
    if (signals.some((s) => s.signal === RunawaySignal.RECURSIVE_API_LOOP)) {
        finopsDetails.push("Recursive API loop amplifies per-request cost N-fold.");
    }
    if (signals.some((s) => s.signal === RunawaySignal.CPU_SATURATION)) {
        finopsDetails.push("Elevated compute costs from sustained CPU saturation.");
    }
    if (signals.some((s) => s.signal === RunawaySignal.SUB_TASK_EXPLOSION)) {
        finopsDetails.push("Sub-task explosion multiplies parallel compute and API spend.");
    }
    if (finopsDetails.length === 0) {
        finopsDetails.push("Minimal direct FinOps impact observed at this time.");
    }
    const entity = alert.entity ?? {};
    return {
        reportId: `AIOPS-${alert.id ?? Date.now()}-${Date.now()}`,
        generatedAt: new Date().toISOString(),
        isRunawayAI: isRunaway,
        confidence: overallConfidence,
        severity: isRunaway ? topSeverity : "LOW",
        title: isRunaway
            ? `⚠️ Runaway AI Agent Detected — ${entity.label ?? entity.podName ?? entity.serviceName ?? "Unknown Entity"}`
            : `✅ No Runaway AI Pattern — ${alert.title}`,
        summary: buildSummary(alert, signals, entity),
        rootCauseAssessment: {
            primarySignal,
            allSignals: signals,
            explanation: buildExplanation(signals, primarySignal),
        },
        affectedEntity: {
            type: entity.entityType ?? "Unknown",
            name: entity.label ?? entity.podName ?? entity.containerName ?? entity.serviceName ?? alert.title,
            host: entity.host,
            namespace: entity.namespace,
            serviceId: entity.serviceId,
        },
        finopsImpact: {
            overallRisk: hasCriticalCost ? "CRITICAL" : hasHighCost ? "HIGH" : "MODERATE",
            details: finopsDetails,
            estimatedTokenBurnRate: signals.some((s) => s.signal === RunawaySignal.LLM_TOKEN_BURN)
                ? "Unbounded — rate limiting required immediately"
                : undefined,
            estimatedComputeCost: signals.some((s) => s.signal === RunawaySignal.CPU_SATURATION)
                ? "Elevated — sustained CPU above threshold"
                : undefined,
        },
        remediationActions: isRunaway ? remediationActions : [],
        evidence: {
            alertId: alert.id ?? "N/A",
            traceCount: ctx.traces?.length ?? 0,
            metricSnapshots: ctx.metrics?.reduce((acc, m) => acc + m.dataPoints.length, 0) ?? 0,
            keyObservations: signals.map((s) => s.evidence),
        },
    };
}
function buildSummary(alert, signals, entity) {
    if (signals.length === 0) {
        return `Alert "${alert.title}" was analysed. No runaway AI patterns were detected in available trace and metric data. Standard investigation procedures apply.`;
    }
    const entityName = entity.label ?? entity.podName ?? entity.serviceName ?? "the affected entity";
    const signalNames = signals.map((s) => s.signal.replace(/_/g, " ")).join(", ");
    return `A runaway AI workload has been detected on ${entityName}. The following anomalous patterns were identified: ${signalNames}. Immediate remediation is required to prevent further cost accumulation and service degradation.`;
}
function buildExplanation(signals, primary) {
    if (signals.length === 0) {
        return "Insufficient evidence of runaway AI behaviour in the available telemetry. No recursive loops, excessive LLM calls, or anomalous metric patterns were identified.";
    }
    const primarySig = signals.find((s) => s.signal === primary);
    return `Primary indicator: ${primary.replace(/_/g, " ")}. ${primarySig?.evidence ?? ""} ${signals.length > 1 ? `${signals.length - 1} additional corroborating signal(s) detected.` : ""}`;
}
