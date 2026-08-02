// ─────────────────────────────────────────────────────────────────────────────
//  Shared type definitions for the Instana AIOps MCP Server
// ─────────────────────────────────────────────────────────────────────────────

// ── Instana Alert Payload ────────────────────────────────────────────────────

export interface InstanaAlertPayload {
  /** Instana event/issue ID */
  id: string;
  /** Human-readable title */
  title: string;
  /** ISO 8601 timestamp when the event started */
  startTime: string;
  /** ISO 8601 timestamp when the event ended (absent if still open) */
  endTime?: string;
  /** Event type: ISSUE | INCIDENT | CHANGE */
  type: "ISSUE" | "INCIDENT" | "CHANGE" | string;
  /** Severity: 5 = warning, 10 = critical */
  severity: number;
  /** Text description / problem message */
  problem?: string;
  /** Affected entity snapshot */
  entity?: {
    entityId?: string;
    entityType?: string;
    label?: string;
    host?: string;
    namespace?: string;
    podName?: string;
    containerName?: string;
    serviceId?: string;
    serviceName?: string;
  };
  /** Raw metric snapshots embedded in the alert */
  metrics?: Record<string, number | string>;
  /** Trace IDs associated with the alert */
  traceIds?: string[];
  /** Any additional context Instana includes */
  [key: string]: unknown;
}

// ── Instana API Response Shapes ───────────────────────────────────────────────

export interface InstanaTrace {
  traceId: string;
  duration: number;        // ms
  timestamp: number;       // epoch ms
  services: string[];
  spans: InstanaSpan[];
  erroneous: boolean;
}

export interface InstanaSpan {
  spanId: string;
  parentId?: string;
  traceId: string;
  serviceName: string;
  operationName: string;
  timestamp: number;
  duration: number;         // ms
  error: boolean;
  tags?: Record<string, string | number | boolean>;
  /** HTTP attributes if this is an HTTP call */
  http?: {
    url?: string;
    method?: string;
    status?: number;
    params?: string;
  };
  /** External call details (e.g. calls to LLM endpoints) */
  destination?: string;
}

export interface InstanaMetricDataPoint {
  timestamp: number;
  value: number;
}

export interface InstanaMetricResult {
  metricId: string;
  entityId: string;
  label?: string;
  unit?: string;
  dataPoints: InstanaMetricDataPoint[];
}

export interface InstanaEvent {
  id: string;
  title: string;
  severity: number;
  startTime: number;
  endTime?: number;
  entityId?: string;
  entityType?: string;
  problem?: string;
  type: string;
}

// ── Detection Engine Types ────────────────────────────────────────────────────

export enum RunawaySignal {
  /** Multiple identical spans / HTTP calls in rapid succession */
  RECURSIVE_API_LOOP = "RECURSIVE_API_LOOP",
  /** Exponential sub-task fan-out */
  SUB_TASK_EXPLOSION = "SUB_TASK_EXPLOSION",
  /** CPU continuously pegged near 100 % */
  CPU_SATURATION = "CPU_SATURATION",
  /** Memory growing monotonically without GC */
  MEMORY_LEAK = "MEMORY_LEAK",
  /** Repeated identical payloads to LLM endpoints */
  LLM_TOKEN_BURN = "LLM_TOKEN_BURN",
  /** Error rate > threshold causing retry avalanche */
  ERROR_RETRY_STORM = "ERROR_RETRY_STORM",
  /** Span depth > threshold indicating deep recursion */
  DEEP_RECURSION = "DEEP_RECURSION",
  /** Single trace with abnormal duration */
  LONG_RUNNING_TRACE = "LONG_RUNNING_TRACE",
}

export interface DetectedSignal {
  signal: RunawaySignal;
  confidence: "LOW" | "MEDIUM" | "HIGH";
  evidence: string;
  /** Estimated additional cost contribution (qualitative) */
  costImpact: "NEGLIGIBLE" | "MODERATE" | "HIGH" | "CRITICAL";
}

export interface AnalysisContext {
  alert: InstanaAlertPayload;
  traces?: InstanaTrace[];
  metrics?: InstanaMetricResult[];
  events?: InstanaEvent[];
}

// ── Incident Report ───────────────────────────────────────────────────────────

export type Severity = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export interface RemediationAction {
  priority: number;
  action: string;
  command?: string;
  rationale: string;
  estimatedImpact: string;
}

export interface IncidentReport {
  /** Unique report ID (derived from alert ID + timestamp) */
  reportId: string;
  generatedAt: string;

  // ── Summary ────────────────────────────────────────────────────────────────
  isRunawayAI: boolean;
  confidence: "LOW" | "MEDIUM" | "HIGH";
  severity: Severity;
  title: string;
  summary: string;

  // ── Root Cause ─────────────────────────────────────────────────────────────
  rootCauseAssessment: {
    primarySignal: RunawaySignal | "UNDETERMINED";
    allSignals: DetectedSignal[];
    explanation: string;
  };

  // ── Entity ─────────────────────────────────────────────────────────────────
  affectedEntity: {
    type: string;
    name: string;
    host?: string;
    namespace?: string;
    serviceId?: string;
  };

  // ── FinOps Impact ──────────────────────────────────────────────────────────
  finopsImpact: {
    overallRisk: "NEGLIGIBLE" | "MODERATE" | "HIGH" | "CRITICAL";
    details: string[];
    estimatedTokenBurnRate?: string;
    estimatedComputeCost?: string;
  };

  // ── Remediation ────────────────────────────────────────────────────────────
  remediationActions: RemediationAction[];

  // ── Evidence ───────────────────────────────────────────────────────────────
  evidence: {
    alertId: string;
    traceCount: number;
    metricSnapshots: number;
    keyObservations: string[];
  };
}
