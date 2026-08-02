// ─────────────────────────────────────────────────────────────────────────────
//  Shared type definitions for the Instana AIOps MCP Server
// ─────────────────────────────────────────────────────────────────────────────
// ── Detection Engine Types ────────────────────────────────────────────────────
export var RunawaySignal;
(function (RunawaySignal) {
    /** Multiple identical spans / HTTP calls in rapid succession */
    RunawaySignal["RECURSIVE_API_LOOP"] = "RECURSIVE_API_LOOP";
    /** Exponential sub-task fan-out */
    RunawaySignal["SUB_TASK_EXPLOSION"] = "SUB_TASK_EXPLOSION";
    /** CPU continuously pegged near 100 % */
    RunawaySignal["CPU_SATURATION"] = "CPU_SATURATION";
    /** Memory growing monotonically without GC */
    RunawaySignal["MEMORY_LEAK"] = "MEMORY_LEAK";
    /** Repeated identical payloads to LLM endpoints */
    RunawaySignal["LLM_TOKEN_BURN"] = "LLM_TOKEN_BURN";
    /** Error rate > threshold causing retry avalanche */
    RunawaySignal["ERROR_RETRY_STORM"] = "ERROR_RETRY_STORM";
    /** Span depth > threshold indicating deep recursion */
    RunawaySignal["DEEP_RECURSION"] = "DEEP_RECURSION";
    /** Single trace with abnormal duration */
    RunawaySignal["LONG_RUNNING_TRACE"] = "LONG_RUNNING_TRACE";
})(RunawaySignal || (RunawaySignal = {}));
