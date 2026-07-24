/**
 * Claude Code PreToolUse adapter.
 *
 * Claude Code pipes a JSON payload on stdin describing the tool call that
 * is ABOUT to happen. We extract the text that would hit disk (or the
 * shell), run all registered rules, and act on the strongest configured
 * action among the findings:
 *   - block → exit 2; stderr is fed back to Claude, the call is denied
 *   - ask   → exit 0 with a JSON permissionDecision:"ask" payload, so
 *             Claude Code shows the user a confirmation prompt
 *   - warn  → allowed, but recorded in the audit log
 *
 * Every decision (including plain allows) is appended to the local
 * flight recorder (.leakless/audit.jsonl) unless audit is disabled.
 *
 * Design decision: fail-open. If the payload is malformed or anything
 * throws, we allow the call — a broken guard must not brick the user's
 * whole workflow. leakless is an early-warning layer, not the only line
 * of defense.
 */
import type { Finding, RuleAction, ScanTarget } from "./types.js";
import { isExcluded, loadConfig } from "./config.js";
import { RULES } from "./rules/index.js";
import { appendAudit } from "./audit.js";

interface HookPayload {
  tool_name?: string;
  tool_input?: Record<string, unknown>;
  cwd?: string;
}

/** Pull the to-be-written text(s) out of a tool call. */
export function extractTargets(
  toolName: string,
  toolInput: Record<string, unknown>,
): ScanTarget[] {
  const str = (v: unknown): string => (typeof v === "string" ? v : "");
  const filePath = str(toolInput["file_path"]) || str(toolInput["notebook_path"]);

  switch (toolName) {
    case "Write":
      return [
        { text: str(toolInput["content"]), source: filePath, filePath, kind: "file" },
      ];
    case "Edit":
      return [
        { text: str(toolInput["new_string"]), source: filePath, filePath, kind: "file" },
      ];
    case "MultiEdit": {
      const edits = Array.isArray(toolInput["edits"]) ? toolInput["edits"] : [];
      return edits.map((e: unknown) => ({
        text: str((e as Record<string, unknown>)?.["new_string"]),
        source: filePath,
        filePath,
        kind: "file" as const,
      }));
    }
    case "NotebookEdit":
      return [
        { text: str(toolInput["new_source"]), source: filePath, filePath, kind: "file" },
      ];
    case "Bash":
      return [{ text: str(toolInput["command"]), source: "Bash command", kind: "command" }];
    default:
      return [];
  }
}

export interface HookResult {
  decision: "allow" | "deny" | "ask" | "warn";
  /** Convenience: decision === "deny". */
  block: boolean;
  message?: string;
}

const ALLOW: HookResult = { decision: "allow", block: false };

/** Pure core, exported for tests: payload JSON in, verdict out. */
export function runHook(input: string, projectDirOverride?: string): HookResult {
  let payload: HookPayload;
  try {
    payload = JSON.parse(input) as HookPayload;
  } catch {
    return ALLOW; // fail-open on malformed input
  }

  const toolName = payload.tool_name ?? "";
  const toolInput = payload.tool_input ?? {};
  const projectDir =
    projectDirOverride ??
    process.env["CLAUDE_PROJECT_DIR"] ??
    payload.cwd ??
    process.cwd();

  const config = loadConfig(projectDir);
  if (!config.enabled) return ALLOW;
  if (toolName === "Bash" && !config.scanBashCommands) return ALLOW;

  const grouped: Record<Exclude<RuleAction, "off">, Finding[]> = {
    block: [],
    ask: [],
    warn: [],
  };
  const targets = extractTargets(toolName, toolInput);
  for (const target of targets) {
    if (!target.text) continue;
    if (target.filePath && isExcluded(target.filePath, config, projectDir)) {
      continue;
    }
    for (const rule of RULES) {
      const configured = config.rules[rule.id];
      if (configured === "off") continue;
      for (const f of rule.check(target, config, { projectDir })) {
        const action = configured ?? f.severity ?? "block";
        grouped[action].push(f);
      }
    }
  }

  const all = [...grouped.block, ...grouped.ask, ...grouped.warn];
  const decision: HookResult["decision"] =
    grouped.block.length > 0
      ? "deny"
      : grouped.ask.length > 0
        ? "ask"
        : grouped.warn.length > 0
          ? "warn"
          : "allow";

  if (config.audit) {
    appendAudit(projectDir, {
      ts: new Date().toISOString(),
      tool: toolName,
      source: targets[0]?.source ?? "",
      decision,
      findings: all.map((f) => ({
        ruleId: f.ruleId,
        patternId: f.patternId,
        line: f.line,
        snippet: f.snippet,
      })),
    });
  }

  if (decision === "allow") return ALLOW;
  const relevant =
    decision === "deny"
      ? grouped.block
      : decision === "ask"
        ? grouped.ask
        : grouped.warn;
  return {
    decision,
    block: decision === "deny",
    message: formatMessage(toolName, decision, relevant),
  };
}

function formatMessage(
  toolName: string,
  decision: HookResult["decision"],
  findings: Finding[],
): string {
  const source = findings[0]?.source ?? "";
  const verb =
    decision === "deny"
      ? "blocked"
      : decision === "ask"
        ? "wants confirmation for"
        : "warns about";
  const lines = findings.map(
    (f) => `  line ${f.line}: ${f.description} -> "${f.snippet}" [${f.patternId}]`,
  );
  const onlyExfil = findings.every((f) => f.ruleId === "exfiltration");
  const onlyCommands = findings.every((f) => f.ruleId === "dangerous-command");
  const advice = onlyExfil
    ? [
        `This command would send data to an external host. If it is`,
        `intentional, add the host to "allowedHosts" or set`,
        `"rules": { "exfiltration": "off" } in .leakless/config.json.`,
      ]
    : onlyCommands
      ? [
          `This command matches a dangerous pattern. Review it carefully before`,
          `proceeding, or tune "rules" in .leakless/config.json.`,
        ]
      : [
        `Never write real secrets into files or commands. Reference them via`,
        `environment variables (e.g. process.env.MY_KEY) or a secrets manager.`,
        `If this is a false positive, add the value or a regex to "allowlist"`,
        `in .leakless/config.json, or exclude the path via "exclude".`,
      ];
  return [
    `leakless ${verb} this ${toolName} call.`,
    ``,
    `Target: ${source}`,
    ...lines,
    ``,
    ...advice,
  ].join("\n");
}

async function readStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) {
    chunks.push(chunk as Buffer);
  }
  return Buffer.concat(chunks).toString("utf8");
}

export async function main(): Promise<void> {
  try {
    const input = await readStdin();
    const result = runHook(input);
    if (result.decision === "deny") {
      process.stderr.write(result.message ?? "leakless: blocked");
      process.exit(2);
    }
    if (result.decision === "ask") {
      process.stdout.write(
        JSON.stringify({
          hookSpecificOutput: {
            hookEventName: "PreToolUse",
            permissionDecision: "ask",
            permissionDecisionReason:
              result.message ?? "leakless: confirmation required",
          },
        }),
      );
    }
    process.exit(0);
  } catch {
    process.exit(0); // fail-open
  }
}
