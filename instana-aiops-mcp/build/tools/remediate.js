// ─────────────────────────────────────────────────────────────────────────────
//  Tool: remediate
//  Executes or generates remediation commands for a runaway AI incident
// ─────────────────────────────────────────────────────────────────────────────
import { z } from "zod";
export function registerRemediateTool(server) {
    server.registerTool("remediate", {
        description: "Generate or describe remediation actions for a detected runaway AI incident. " +
            "Provide the entity details and detected signal type, and this tool will output " +
            "a step-by-step runbook tailored to the specific environment (Kubernetes, Docker, etc.). " +
            "Does NOT execute commands automatically — outputs the commands for human review and approval.",
        inputSchema: z.object({
            signal_type: z
                .enum([
                "RECURSIVE_API_LOOP",
                "LLM_TOKEN_BURN",
                "SUB_TASK_EXPLOSION",
                "CPU_SATURATION",
                "MEMORY_LEAK",
                "ERROR_RETRY_STORM",
                "DEEP_RECURSION",
                "LONG_RUNNING_TRACE",
            ])
                .describe("The primary runaway signal type detected."),
            entity_name: z
                .string()
                .describe("Name of the affected Pod, Deployment, or Container."),
            namespace: z
                .string()
                .optional()
                .describe("Kubernetes namespace. Default: 'default'."),
            environment: z
                .enum(["kubernetes", "docker", "vm", "serverless"])
                .optional()
                .describe("Target environment type. Default: 'kubernetes'."),
            severity: z
                .enum(["LOW", "MEDIUM", "HIGH", "CRITICAL"])
                .optional()
                .describe("Incident severity to calibrate response aggressiveness."),
        }),
    }, async ({ signal_type, entity_name, namespace, environment, severity }) => {
        const ns = namespace ?? "default";
        const env = environment ?? "kubernetes";
        const sev = severity ?? "HIGH";
        const runbook = buildRunbook(signal_type, entity_name, ns, env, sev);
        return { content: [{ type: "text", text: runbook }] };
    });
}
// ── Runbook Generator ─────────────────────────────────────────────────────────
/**
 * Strip characters that could break out of shell arguments or YAML values
 * when the entity/namespace name is interpolated into generated commands.
 * Kubernetes names are restricted to [a-z0-9-] by the API server, so this
 * allowlist is safe and mirrors the upstream constraint.
 */
function sanitizeK8sName(raw) {
    return raw.replace(/[^a-zA-Z0-9._/-]/g, "").slice(0, 253);
}
function buildRunbook(signal, entity, namespace, env, severity) {
    // Sanitise caller-supplied names before embedding them in shell commands.
    // Even though this tool does not execute commands, an unsanitised name would
    // produce a runbook with embedded shell metacharacters that could cause harm
    // when an operator copies-and-runs the output without inspection.
    const safeEntity = sanitizeK8sName(entity);
    const safeNs = sanitizeK8sName(namespace);
    const k8s = env === "kubernetes";
    const urgent = severity === "CRITICAL" || severity === "HIGH";
    const header = [
        `# 🚨 Remediation Runbook`,
        `**Signal:** \`${signal}\`  |  **Entity:** \`${safeEntity}\`  |  **Severity:** ${severity}`,
        k8s ? `**Namespace:** \`${safeNs}\`` : "",
        "",
        `> ⚠️ **Human approval required before executing.** Review each step carefully.`,
        "",
    ].filter(Boolean).join("\n");
    const runbooks = {
        RECURSIVE_API_LOOP: [
            `## Step 1 — Verify the Loop`,
            k8s ? `\`\`\`bash\nkubectl logs -n ${safeNs} -l app=${safeEntity} --tail=100 | grep -E "(loop|retry|repeat|calling)"\n\`\`\`` : `\`\`\`bash\ndocker logs ${safeEntity} --tail=100 | grep -E "(loop|retry|repeat)"\n\`\`\``,
            "",
            `## Step 2 — Immediate Containment`,
            urgent ? `${k8s ? `\`\`\`bash\n# Scale down to 0 replicas to stop the loop\nkubectl scale deployment/${safeEntity} --replicas=0 -n ${safeNs}\n\`\`\`` : `\`\`\`bash\ndocker stop ${safeEntity}\n\`\`\``}` : `${k8s ? `\`\`\`bash\n# Restart (rolling) to clear loop state\nkubectl rollout restart deployment/${safeEntity} -n ${safeNs}\n\`\`\`` : `\`\`\`bash\ndocker restart ${safeEntity}\n\`\`\``}`,
            "",
            `## Step 3 — Apply Rate Limiting`,
            k8s ? `\`\`\`yaml\n# Apply NetworkPolicy to limit egress to AI endpoints\napiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: ${safeEntity}-ai-ratelimit\n  namespace: ${safeNs}\nspec:\n  podSelector:\n    matchLabels:\n      app: ${safeEntity}\n  policyTypes: [Egress]\n  egress:\n  - to: []  # Block all until loop is fixed\n\`\`\`` : "",
            "",
            `## Step 4 — Resume with Fix`,
            `Implement a \`max_iterations\` or \`max_depth\` guard in the agent loop before re-deploying.`,
            k8s ? `\`\`\`bash\n# Re-enable after code fix\nkubectl scale deployment/${safeEntity} --replicas=1 -n ${safeNs}\n\`\`\`` : "",
        ].join("\n"),
        LLM_TOKEN_BURN: [
            `## Step 1 — Capture Current Token Usage`,
            `Check your LLM provider dashboard for real-time token consumption.`,
            `- OpenAI: https://platform.openai.com/usage`,
            `- Anthropic: https://console.anthropic.com/settings/usage`,
            `- AWS Bedrock: CloudWatch → Bedrock → InvocationMetrics`,
            "",
            `## Step 2 — Hard Stop on LLM Traffic`,
            urgent ? `${k8s ? `\`\`\`bash\n# Scale to zero — stops all LLM calls immediately\nkubectl scale deployment/${safeEntity} --replicas=0 -n ${safeNs}\n\`\`\`` : `\`\`\`bash\ndocker stop ${safeEntity}\n\`\`\``}` : `${k8s ? `\`\`\`bash\nkubectl rollout restart deployment/${safeEntity} -n ${safeNs}\n\`\`\`` : `\`\`\`bash\ndocker restart ${safeEntity}\n\`\`\``}`,
            "",
            `## Step 3 — Set Provider-Level Spend Guard`,
            `- Set a **hard spending limit** on your LLM provider account to cap blast radius.`,
            `- Consider adding a **prompt cache** layer (e.g. Redis with semantic similarity check).`,
            "",
            `## Step 4 — Implement Token Budget in Code`,
            "```python\n# Add to your agent configuration\nmax_tokens_per_run = 50_000  # hard limit\ntoken_counter = TokenCounter(limit=max_tokens_per_run)\n# Agent raises BudgetExceededError when limit hit\n```",
            "",
            `## Step 5 — Re-deploy with Budget Controls`,
            k8s ? `\`\`\`bash\nkubectl scale deployment/${safeEntity} --replicas=1 -n ${safeNs}\n\`\`\`` : `\`\`\`bash\ndocker start ${safeEntity}\n\`\`\``,
        ].join("\n"),
        SUB_TASK_EXPLOSION: [
            `## Step 1 — Stop the Orchestrator`,
            k8s ? `\`\`\`bash\nkubectl scale deployment/${safeEntity} --replicas=0 -n ${safeNs}\n\`\`\`` : `\`\`\`bash\ndocker stop ${safeEntity}\n\`\`\``,
            "",
            `## Step 2 — Drain the Task Queue`,
            `If using a message queue (RabbitMQ, Kafka, SQS), purge the backlog:`,
            "```bash\n# RabbitMQ example\nrabbitmqadmin purge queue name=agent-task-queue\n```",
            "",
            `## Step 3 — Add Concurrency + Depth Limits`,
            "```python\n# LangGraph / CrewAI / AutoGen pattern\nmax_subtasks = 5        # max parallel sub-agents\nmax_depth = 3           # max recursion depth\n```",
            "",
            `## Step 4 — Re-deploy`,
            k8s ? `\`\`\`bash\nkubectl scale deployment/${safeEntity} --replicas=1 -n ${safeNs}\nkubectl rollout status deployment/${safeEntity} -n ${safeNs}\n\`\`\`` : `\`\`\`bash\ndocker start ${safeEntity}\n\`\`\``,
        ].join("\n"),
        CPU_SATURATION: [
            `## Step 1 — Confirm CPU Profile`,
            k8s ? `\`\`\`bash\nkubectl top pod -n ${safeNs} -l app=${safeEntity}\n\`\`\`` : `\`\`\`bash\ndocker stats ${safeEntity} --no-stream\n\`\`\``,
            "",
            `## Step 2 — Restart to Break the Hot Loop`,
            k8s ? `\`\`\`bash\nkubectl rollout restart deployment/${safeEntity} -n ${safeNs}\n\`\`\`` : `\`\`\`bash\ndocker restart ${safeEntity}\n\`\`\``,
            "",
            `## Step 3 — Apply Resource Limits (prevent recurrence)`,
            k8s ? `\`\`\`bash\nkubectl set resources deployment/${safeEntity} \\\n  --requests=cpu=500m \\\n  --limits=cpu=2000m \\\n  -n ${safeNs}\n\`\`\`` : `\`\`\`bash\ndocker update --cpus="2.0" ${safeEntity}\n\`\`\``,
            "",
            `## Step 4 — Monitor Post-Restart`,
            k8s ? `\`\`\`bash\nwatch -n 5 kubectl top pod -n ${safeNs} -l app=${safeEntity}\n\`\`\`` : "",
        ].join("\n"),
        MEMORY_LEAK: [
            `## Step 1 — Capture Heap Dump (Before Restart)`,
            k8s
                ? `\`\`\`bash\n# For JVM-based services\nPOD=$(kubectl get pod -n ${safeNs} -l app=${safeEntity} -o jsonpath='{.items[0].metadata.name}')\nkubectl exec $POD -n ${safeNs} -- jmap -dump:format=b,file=/tmp/heap.hprof 1\nkubectl cp ${safeNs}/$POD:/tmp/heap.hprof ./heap-dump-$(date +%s).hprof\n\`\`\``
                : `\`\`\`bash\n# Node.js heap dump\ndocker exec ${safeEntity} node -e "const v8 = require('v8'); v8.writeHeapSnapshot()"\n\`\`\``,
            "",
            `## Step 2 — Restart to Free Memory`,
            k8s ? `\`\`\`bash\nkubectl rollout restart deployment/${safeEntity} -n ${safeNs}\n\`\`\`` : `\`\`\`bash\ndocker restart ${safeEntity}\n\`\`\``,
            "",
            `## Step 3 — Add Memory Limits + Liveness Probe`,
            k8s ? `\`\`\`yaml\nresources:\n  limits:\n    memory: "2Gi"\nlivenessProbe:\n  exec:\n    command: ["/bin/sh", "-c", "cat /proc/meminfo | grep MemAvailable | awk '{print ($2 > 102400)}'  | grep 1"]\n  periodSeconds: 30\n\`\`\`` : "",
        ].join("\n"),
        ERROR_RETRY_STORM: [
            `## Step 1 — Temporarily Disable Retries`,
            `Deploy a configuration change to set max_retries=0 or enable a kill-switch feature flag.`,
            "",
            `## Step 2 — Restart Affected Service`,
            k8s ? `\`\`\`bash\nkubectl rollout restart deployment/${safeEntity} -n ${safeNs}\n\`\`\`` : `\`\`\`bash\ndocker restart ${safeEntity}\n\`\`\``,
            "",
            `## Step 3 — Implement Exponential Backoff`,
            "```python\nimport time, random\ndef retry_with_backoff(fn, max_retries=5):\n    for i in range(max_retries):\n        try:\n            return fn()\n        except Exception:\n            if i == max_retries - 1:\n                raise\n            time.sleep((2 ** i) + random.random())\n```",
        ].join("\n"),
        DEEP_RECURSION: [
            `## Step 1 — Identify the Recursion Path`,
            `Review the longest trace in Instana UI — look for repeated span operation names.`,
            "",
            `## Step 2 — Add Recursion Guard to Agent Code`,
            "```python\ndef agent_think(state, depth=0, max_depth=10):\n    if depth >= max_depth:\n        raise RecursionLimitError(f'Max depth {max_depth} exceeded')\n    # ... agent logic ...\n    return agent_think(new_state, depth + 1, max_depth)\n```",
            "",
            `## Step 3 — Restart if Stack is Exhausted`,
            k8s ? `\`\`\`bash\nkubectl rollout restart deployment/${safeEntity} -n ${safeNs}\n\`\`\`` : `\`\`\`bash\ndocker restart ${safeEntity}\n\`\`\``,
        ].join("\n"),
        LONG_RUNNING_TRACE: [
            `## Step 1 — Identify the Stalled Operation`,
            `Use Instana's trace view to find the span with the largest duration.`,
            "",
            `## Step 2 — Add Deadline / Timeout`,
            "```python\nimport asyncio\ntry:\n    result = await asyncio.wait_for(agent.run(task), timeout=30.0)\nexcept asyncio.TimeoutError:\n    logger.error('Agent task exceeded 30s deadline')\n    raise\n```",
            "",
            `## Step 3 — Restart if Stuck`,
            k8s ? `\`\`\`bash\nkubectl delete pod -n ${safeNs} -l app=${safeEntity} --grace-period=5\n\`\`\`` : `\`\`\`bash\ndocker restart -t 5 ${safeEntity}\n\`\`\``,
        ].join("\n"),
    };
    const body = runbooks[signal] ?? `No specific runbook available for signal: ${signal}.`;
    const footer = [
        "",
        "---",
        `## Post-Incident Actions`,
        `1. **Document** this incident in your runbook / postmortem tracker.`,
        `2. **Add an Instana Smart Alert** with a call-rate threshold on \`${safeEntity}\` to auto-detect recurrence.`,
        `3. **Review agent code** for missing loop guards, token budgets, and recursion limits.`,
        `4. **FinOps Review** — audit LLM provider invoices for the incident window and file for chargeback if applicable.`,
    ].join("\n");
    return [header, body, footer].join("\n");
}
