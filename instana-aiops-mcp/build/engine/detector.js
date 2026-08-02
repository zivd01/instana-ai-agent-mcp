// ─────────────────────────────────────────────────────────────────────────────
//  Runaway AI Detection Engine
//  Analyses traces + metrics for patterns indicative of runaway AI workloads
// ─────────────────────────────────────────────────────────────────────────────
import { isAIEndpoint } from "../instana-client.js";
import { RunawaySignal } from "../types.js";
// ── Thresholds ────────────────────────────────────────────────────────────────
const THRESHOLDS = {
    /** Minimum identical operation repetitions within a trace to flag a loop */
    LOOP_MIN_REPETITIONS: 5,
    /** Minimum call count to same AI endpoint within analysis window (cross-trace) */
    AI_ENDPOINT_CALL_THRESHOLD: 10,
    /** Span depth triggering DEEP_RECURSION signal */
    MAX_SPAN_DEPTH: 20,
    /** CPU % to flag saturation */
    CPU_SATURATION_PCT: 85,
    /** Memory growth rate (MB/min) to flag a leak */
    MEMORY_GROWTH_RATE_MB_MIN: 50,
    /** Minimum error rate (0–1) causing a retry storm */
    ERROR_RATE_STORM: 0.4,
    /** Trace duration (ms) considered a long-running trace */
    LONG_TRACE_MS: 30_000,
    /** Min fan-out factor to flag SUB_TASK_EXPLOSION */
    SUBTASK_FANOUT: 8,
};
// ── Main Detector ─────────────────────────────────────────────────────────────
export function detectRunawaySignals(ctx) {
    const signals = [];
    if (ctx.traces && ctx.traces.length > 0) {
        signals.push(...detectFromTraces(ctx.traces));
    }
    if (ctx.metrics && ctx.metrics.length > 0) {
        signals.push(...detectFromMetrics(ctx.metrics));
    }
    // Alert-level heuristics run ONLY when there is no trace data to analyse.
    // Running them alongside trace results causes the same signal to be raised
    // twice (once with evidence-backed HIGH confidence, once with heuristic MEDIUM),
    // which then gets deduplicated but wastes cycles and inflates false-positives
    // when both conditions happen to match independently.
    const hasTraceData = (ctx.traces?.length ?? 0) > 0;
    if (!hasTraceData) {
        signals.push(...detectFromAlertHeuristics(ctx));
    }
    return deduplicateSignals(signals);
}
// ── Trace-based Detection ─────────────────────────────────────────────────────
function detectFromTraces(traces) {
    const signals = [];
    const allSpans = traces.flatMap((t) => t.spans);
    // 1. Recursive API Loop — identical operation names repeated many times
    const opFrequency = countBy(allSpans, (s) => `${s.serviceName}::${s.operationName}`);
    for (const [opKey, count] of Object.entries(opFrequency)) {
        if (count >= THRESHOLDS.LOOP_MIN_REPETITIONS) {
            signals.push({
                signal: RunawaySignal.RECURSIVE_API_LOOP,
                confidence: count >= THRESHOLDS.LOOP_MIN_REPETITIONS * 3 ? "HIGH" : "MEDIUM",
                evidence: `Operation "${opKey}" called ${count} times across ${traces.length} trace(s). Likely infinite loop.`,
                costImpact: count >= 50 ? "CRITICAL" : "HIGH",
            });
        }
    }
    // 2. LLM Token Burn — calls to known AI endpoints
    const aiCalls = allSpans.filter((s) => (s.http?.url && isAIEndpoint(s.http.url)) ||
        (s.destination && isAIEndpoint(s.destination)) ||
        isAIEndpoint(s.operationName));
    if (aiCalls.length >= THRESHOLDS.AI_ENDPOINT_CALL_THRESHOLD) {
        const endpoints = [...new Set(aiCalls.map((s) => s.http?.url ?? s.destination ?? s.operationName))];
        signals.push({
            signal: RunawaySignal.LLM_TOKEN_BURN,
            confidence: "HIGH",
            evidence: `${aiCalls.length} calls to AI/LLM endpoints detected: ${endpoints.slice(0, 3).join(", ")}`,
            costImpact: "CRITICAL",
        });
    }
    // 3. Deep Recursion — span tree depth
    for (const trace of traces) {
        const depth = computeMaxSpanDepth(trace.spans);
        if (depth > THRESHOLDS.MAX_SPAN_DEPTH) {
            signals.push({
                signal: RunawaySignal.DEEP_RECURSION,
                confidence: depth > THRESHOLDS.MAX_SPAN_DEPTH * 2 ? "HIGH" : "MEDIUM",
                evidence: `Trace ${trace.traceId} has call-stack depth of ${depth} spans (threshold: ${THRESHOLDS.MAX_SPAN_DEPTH}).`,
                costImpact: "HIGH",
            });
        }
    }
    // 4. Sub-task Explosion — excessive children per span
    const childCount = countBy(allSpans, (s) => s.parentId ?? "__root__");
    for (const [parentId, children] of Object.entries(childCount)) {
        if (children >= THRESHOLDS.SUBTASK_FANOUT) {
            signals.push({
                signal: RunawaySignal.SUB_TASK_EXPLOSION,
                confidence: children >= THRESHOLDS.SUBTASK_FANOUT * 2 ? "HIGH" : "MEDIUM",
                evidence: `Span ${parentId} spawned ${children} child spans — indicates agentic sub-task explosion.`,
                costImpact: "HIGH",
            });
        }
    }
    // 5. Error Retry Storm — high error rate within traces
    const errorCount = allSpans.filter((s) => s.error).length;
    const errorRate = allSpans.length > 0 ? errorCount / allSpans.length : 0;
    if (errorRate >= THRESHOLDS.ERROR_RATE_STORM && errorCount >= 5) {
        signals.push({
            signal: RunawaySignal.ERROR_RETRY_STORM,
            confidence: errorRate >= 0.7 ? "HIGH" : "MEDIUM",
            evidence: `${(errorRate * 100).toFixed(1)}% of ${allSpans.length} spans are erroneous (${errorCount} errors). Possible retry storm.`,
            costImpact: "HIGH",
        });
    }
    // 6. Long-running traces
    const longTraces = traces.filter((t) => t.duration >= THRESHOLDS.LONG_TRACE_MS);
    if (longTraces.length > 0) {
        // Avoid spread-into-Math.max which causes a stack overflow for large arrays
        const maxDuration = longTraces.reduce((m, t) => (t.duration > m ? t.duration : m), 0);
        signals.push({
            signal: RunawaySignal.LONG_RUNNING_TRACE,
            confidence: maxDuration >= THRESHOLDS.LONG_TRACE_MS * 3 ? "HIGH" : "MEDIUM",
            evidence: `${longTraces.length} trace(s) exceeded ${THRESHOLDS.LONG_TRACE_MS / 1000}s. Longest: ${(maxDuration / 1000).toFixed(1)}s.`,
            costImpact: "MODERATE",
        });
    }
    return signals;
}
// ── Metric-based Detection ────────────────────────────────────────────────────
function detectFromMetrics(metrics) {
    const signals = [];
    for (const metric of metrics) {
        const values = metric.dataPoints.map((d) => d.value);
        if (values.length === 0)
            continue;
        const latest = values[values.length - 1];
        const avg = average(values);
        // CPU Saturation
        if (metric.metricId.toLowerCase().includes("cpu") &&
            latest >= THRESHOLDS.CPU_SATURATION_PCT) {
            signals.push({
                signal: RunawaySignal.CPU_SATURATION,
                confidence: latest >= 95 ? "HIGH" : "MEDIUM",
                evidence: `CPU at ${latest.toFixed(1)}% (avg ${avg.toFixed(1)}%) for entity ${metric.entityId}. Indicates hot loop.`,
                costImpact: latest >= 95 ? "CRITICAL" : "HIGH",
            });
        }
        // Memory Leak — monotonically increasing
        if (metric.metricId.toLowerCase().includes("mem")) {
            const growthRatePerMin = estimateGrowthRate(metric.dataPoints);
            if (growthRatePerMin >= THRESHOLDS.MEMORY_GROWTH_RATE_MB_MIN) {
                signals.push({
                    signal: RunawaySignal.MEMORY_LEAK,
                    confidence: growthRatePerMin >= THRESHOLDS.MEMORY_GROWTH_RATE_MB_MIN * 3 ? "HIGH" : "MEDIUM",
                    evidence: `Memory growing at ~${growthRatePerMin.toFixed(0)} MB/min. Possible unbounded context accumulation.`,
                    costImpact: "HIGH",
                });
            }
        }
    }
    return signals;
}
// ── Alert Heuristic Detection (no trace data) ─────────────────────────────────
function detectFromAlertHeuristics(ctx) {
    const signals = [];
    const alert = ctx.alert;
    const titleLower = (alert.title ?? "").toLowerCase();
    const problemLower = (alert.problem ?? "").toLowerCase();
    const combined = `${titleLower} ${problemLower}`;
    const aiKeywords = [
        "llm", "gpt", "claude", "gemini", "bedrock", "openai", "anthropic",
        "agent", "chat completion", "inference", "token", "embedding",
        "langchain", "langgraph", "autogen", "crewai", "llamaindex",
    ];
    const loopKeywords = [
        "loop", "recursive", "infinite", "cycl", "repeated", "retry",
        "tight loop", "spin", "runaway",
    ];
    const costKeywords = ["quota", "rate limit", "throttl", "exceeded", "burst"];
    const hasAIKeyword = aiKeywords.some((k) => combined.includes(k));
    const hasLoopKeyword = loopKeywords.some((k) => combined.includes(k));
    const hasCostKeyword = costKeywords.some((k) => combined.includes(k));
    if (hasAIKeyword && hasLoopKeyword) {
        signals.push({
            signal: RunawaySignal.RECURSIVE_API_LOOP,
            confidence: "MEDIUM",
            evidence: `Alert title/problem contains AI + loop keywords: "${alert.title}".`,
            costImpact: "HIGH",
        });
    }
    if (hasAIKeyword && hasCostKeyword) {
        signals.push({
            signal: RunawaySignal.LLM_TOKEN_BURN,
            confidence: "MEDIUM",
            evidence: `Alert mentions AI endpoint with quota/rate-limit issues: "${alert.title}".`,
            costImpact: "CRITICAL",
        });
    }
    // High CPU alert without trace data
    if (combined.includes("cpu") && alert.severity >= 10 && !ctx.traces?.length) {
        signals.push({
            signal: RunawaySignal.CPU_SATURATION,
            confidence: "MEDIUM",
            evidence: `Critical CPU alert with no trace data. Manual trace investigation recommended.`,
            costImpact: "HIGH",
        });
    }
    return signals;
}
// ── Helpers ───────────────────────────────────────────────────────────────────
function countBy(arr, keyFn) {
    const result = {};
    for (const item of arr) {
        const k = keyFn(item);
        result[k] = (result[k] ?? 0) + 1;
    }
    return result;
}
function computeMaxSpanDepth(spans) {
    const childToParent = new Map();
    for (const span of spans) {
        if (span.parentId)
            childToParent.set(span.spanId, span.parentId);
    }
    let maxDepth = 0;
    for (const span of spans) {
        let depth = 0;
        let currentId = span.spanId;
        const visited = new Set();
        while (currentId && !visited.has(currentId)) {
            visited.add(currentId);
            currentId = childToParent.get(currentId);
            depth++;
        }
        if (depth > maxDepth)
            maxDepth = depth;
    }
    return maxDepth;
}
function average(values) {
    if (values.length === 0)
        return 0;
    return values.reduce((a, b) => a + b, 0) / values.length;
}
function estimateGrowthRate(dataPoints) {
    if (dataPoints.length < 2)
        return 0;
    const sorted = [...dataPoints].sort((a, b) => a.timestamp - b.timestamp);
    const first = sorted[0];
    const last = sorted[sorted.length - 1];
    const deltaMs = last.timestamp - first.timestamp;
    if (deltaMs <= 0)
        return 0;
    const deltaValue = last.value - first.value;
    // Convert to MB/min assuming value is in bytes
    const deltaValueMB = deltaValue / (1024 * 1024);
    const deltaMin = deltaMs / 60_000;
    return deltaValueMB / deltaMin;
}
function deduplicateSignals(signals) {
    const seen = new Map();
    for (const sig of signals) {
        const existing = seen.get(sig.signal);
        if (!existing || confidenceRank(sig.confidence) > confidenceRank(existing.confidence)) {
            seen.set(sig.signal, sig);
        }
    }
    return [...seen.values()];
}
function confidenceRank(c) {
    return c === "HIGH" ? 3 : c === "MEDIUM" ? 2 : 1;
}
