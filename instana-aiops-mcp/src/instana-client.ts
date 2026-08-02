// ─────────────────────────────────────────────────────────────────────────────
//  Instana REST API Client
//  Docs: https://instana.github.io/openapi/
// ─────────────────────────────────────────────────────────────────────────────

import type {
  InstanaTrace,
  InstanaMetricResult,
  InstanaEvent,
  InstanaMetricDataPoint,
} from "./types.js";

export interface InstanaClientConfig {
  baseUrl: string;     // e.g. https://my-tenant.instana.io
  apiToken: string;    // Instana API token with read permissions
  timeoutMs?: number;
}

// ── Known LLM / AI provider endpoint patterns ─────────────────────────────────
const AI_ENDPOINT_PATTERNS: RegExp[] = [
  /openai\.com\/v\d+\/(chat\/completions|completions|embeddings)/i,
  /api\.anthropic\.com\/v\d+\/messages/i,
  /generativelanguage\.googleapis\.com/i,
  /bedrock\.amazonaws\.com/i,
  /cognitiveservices\.azure\.com/i,
  /aiplatform\.googleapis\.com/i,
  /api\.cohere\.ai/i,
  /api\.mistral\.ai/i,
  /huggingface\.co\/api/i,
  /together\.ai\/v\d+/i,
  /llm|language[_-]?model|inference|chat[_-]?completion/i,
];

export function isAIEndpoint(url: string): boolean {
  return AI_ENDPOINT_PATTERNS.some((pattern) => pattern.test(url));
}

// ── HTTP helper ───────────────────────────────────────────────────────────────

async function instanaFetch<T>(
  config: InstanaClientConfig,
  path: string,
  options: {
    method?: "GET" | "POST" | "PUT" | "DELETE";
    body?: unknown;
    queryParams?: Record<string, string | number | boolean>;
  } = {}
): Promise<T> {
  const { method = "GET", body, queryParams } = options;

  let url = `${config.baseUrl.replace(/\/$/, "")}${path}`;
  if (queryParams && Object.keys(queryParams).length > 0) {
    const qs = new URLSearchParams(
      Object.entries(queryParams).map(([k, v]) => [k, String(v)])
    );
    url += `?${qs.toString()}`;
  }

  const headers: Record<string, string> = {
    Authorization: `apiToken ${config.apiToken}`,
    "Content-Type": "application/json",
    Accept: "application/json",
  };

  const controller = new AbortController();
  const timeoutId = setTimeout(
    () => controller.abort(),
    config.timeoutMs ?? 30_000
  );

  try {
    const response = await fetch(url, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
      signal: controller.signal,
    });

    if (!response.ok) {
      const text = await response.text().catch(() => "");
      throw new Error(
        `Instana API ${method} ${path} → HTTP ${response.status}: ${text}`
      );
    }

    return (await response.json()) as T;
  } finally {
    clearTimeout(timeoutId);
  }
}

// ── Public Client ─────────────────────────────────────────────────────────────

export class InstanaClient {
  constructor(private readonly config: InstanaClientConfig) {}

  /**
   * Fetch a specific trace by ID.
   */
  async getTrace(traceId: string): Promise<InstanaTrace> {
    const raw = await instanaFetch<Record<string, unknown>>(
      this.config,
      `/api/application-monitoring/v2/analyze/traces/${traceId}`
    );
    return normalizeTrace(raw);
  }

  /**
   * Query traces for an entity over a time window.
   * windowMs defaults to 10 minutes.
   */
  async queryTraces(params: {
    entityId?: string;
    serviceName?: string;
    tagFilters?: Array<{ name: string; value: string }>;
    windowMs?: number;
    maxResults?: number;
  }): Promise<InstanaTrace[]> {
    const to = Date.now();

    const body: Record<string, unknown> = {
      timeFrame: { to, windowSize: params.windowMs ?? 10 * 60 * 1000 },
      pagination: { retrievalSize: params.maxResults ?? 50 },
      order: { by: "DURATION", direction: "DESC" },
    };

    if (params.tagFilters && params.tagFilters.length > 0) {
      body["tagFilterExpression"] = {
        type: "EXPRESSION",
        logicalOperator: "AND",
        elements: params.tagFilters.map((f) => ({
          type: "TAG_FILTER",
          name: f.name,
          operator: "EQUALS",
          value: f.value,
        })),
      };
    }

    const raw = await instanaFetch<{ items: Record<string, unknown>[] }>(
      this.config,
      "/api/application-monitoring/v2/analyze/traces",
      { method: "POST", body }
    );

    return (raw.items ?? []).map(normalizeTrace);
  }

  /**
   * Fetch infrastructure metrics for an entity (e.g. CPU, memory, network).
   */
  async getMetrics(params: {
    entityId: string;
    entityType?: string;
    metrics: string[];
    windowMs?: number;
    rollup?: number;
  }): Promise<InstanaMetricResult[]> {
    const to = Date.now();
    const windowMs = params.windowMs ?? 10 * 60 * 1000;

    const body = {
      timeFrame: { to, windowSize: windowMs },
      rollup: params.rollup ?? 60_000,
      metrics: params.metrics.map((m) => ({ metric: m, aggregation: "MEAN" })),
      snapshotIds: [params.entityId],
      type: params.entityType ?? "host",
    };

    const raw = await instanaFetch<{
      items: Array<{ snapshotId: string; label?: string; metrics: Record<string, Array<[number, number]>> }>;
    }>(this.config, "/api/infrastructure-monitoring/v2/metrics", {
      method: "POST",
      body,
    });

    const results: InstanaMetricResult[] = [];
    for (const item of raw.items ?? []) {
      for (const [metricId, dataRaw] of Object.entries(item.metrics ?? {})) {
        const dataPoints: InstanaMetricDataPoint[] = (dataRaw ?? []).map(
          ([ts, val]) => ({ timestamp: ts, value: val })
        );
        results.push({
          metricId,
          entityId: item.snapshotId,
          label: item.label,
          dataPoints,
        });
      }
    }
    return results;
  }

  /**
   * Retrieve recent events/issues for an entity.
   */
  async getEvents(params: {
    entityId?: string;
    windowMs?: number;
    maxResults?: number;
  }): Promise<InstanaEvent[]> {
    const to = Date.now();
    const from = to - (params.windowMs ?? 30 * 60 * 1000);
    const qp: Record<string, string | number | boolean> = {
      from,
      to,
      pageSize: params.maxResults ?? 25,
      sort: "severity",
    };
    if (params.entityId) qp["relatedEntityId"] = params.entityId;

    const raw = await instanaFetch<{
      data: Array<Record<string, unknown>>;
    }>(this.config, "/api/events", { queryParams: qp });

    return (raw.data ?? []).map(normalizeEvent);
  }

  /**
   * Fetch spans for a trace (flattened view).
   */
  async getSpans(traceId: string): Promise<InstanaTrace["spans"]> {
    const trace = await this.getTrace(traceId);
    return trace.spans;
  }
}

// ── Normalizers ───────────────────────────────────────────────────────────────

function normalizeTrace(raw: Record<string, unknown>): InstanaTrace {
  const spans = Array.isArray(raw["spans"])
    ? (raw["spans"] as Record<string, unknown>[]).map(normalizeSpan)
    : [];

  return {
    traceId: String(raw["traceId"] ?? raw["id"] ?? ""),
    duration: Number(raw["duration"] ?? 0),
    timestamp: Number(raw["timestamp"] ?? raw["startTime"] ?? 0),
    services: Array.isArray(raw["services"])
      ? (raw["services"] as string[])
      : [],
    spans,
    erroneous: Boolean(raw["erroneous"] ?? raw["error"] ?? false),
  };
}

function normalizeSpan(raw: Record<string, unknown>): import("./types.js").InstanaSpan {
  const http = raw["http"] as Record<string, unknown> | undefined;
  return {
    spanId: String(raw["spanId"] ?? raw["id"] ?? ""),
    parentId: raw["parentId"] != null ? String(raw["parentId"]) : undefined,
    traceId: String(raw["traceId"] ?? ""),
    serviceName: String(raw["service"] ?? raw["serviceName"] ?? "unknown"),
    operationName: String(raw["operationName"] ?? raw["name"] ?? ""),
    timestamp: Number(raw["timestamp"] ?? 0),
    duration: Number(raw["duration"] ?? 0),
    error: Boolean(raw["error"] ?? raw["erroneous"] ?? false),
    tags:
      typeof raw["tags"] === "object" && raw["tags"] !== null
        ? (raw["tags"] as Record<string, string | number | boolean>)
        : undefined,
    http: http
      ? {
          url: http["url"] != null ? String(http["url"]) : undefined,
          method: http["method"] != null ? String(http["method"]) : undefined,
          status: http["status"] != null ? Number(http["status"]) : undefined,
          params: http["params"] != null ? String(http["params"]) : undefined,
        }
      : undefined,
    destination:
      raw["destination"] != null ? String(raw["destination"]) : undefined,
  };
}

function normalizeEvent(raw: Record<string, unknown>): InstanaEvent {
  return {
    id: String(raw["id"] ?? ""),
    title: String(raw["title"] ?? raw["problem"] ?? ""),
    severity: Number(raw["severity"] ?? 0),
    startTime: Number(raw["startTime"] ?? raw["start"] ?? 0),
    endTime:
      raw["endTime"] != null ? Number(raw["endTime"]) : undefined,
    entityId:
      raw["entityId"] != null ? String(raw["entityId"]) : undefined,
    entityType:
      raw["entityType"] != null ? String(raw["entityType"]) : undefined,
    problem:
      raw["problem"] != null ? String(raw["problem"]) : undefined,
    type: String(raw["type"] ?? "ISSUE"),
  };
}
