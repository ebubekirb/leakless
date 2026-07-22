/**
 * Claude Code PreToolUse adapter.
 *
 * Claude Code pipes a JSON payload on stdin describing the tool call that
 * is ABOUT to happen. We extract the text that would hit disk (or the
 * shell), run all registered rules, and:
 *   - exit 0  → tool call proceeds silently
 *   - exit 2  → tool call is BLOCKED; stderr is fed back to Claude
 *
 * Design decision: fail-open. If the payload is malformed or anything
 * throws, we allow the call — a broken guard must not brick the user's
 * whole workflow. leakless is an early-warning layer, not the only line
 * of defense.
 */
import type { Finding, ScanTarget } from "./types.js";
import { isExcluded, loadConfig } from "./config.js";
import { RULES } from "./rules/index.js";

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
      return [{ text: str(toolInput["content"]), source: filePath, filePath }];
    case "Edit":
      return [{ text: str(toolInput["new_string"]), source: filePath, filePath }];
    case "MultiEdit": {
      const edits = Array.isArray(toolInput["edits"]) ? toolInput["edits"] : [];
      return edits.map((e: unknown) => ({
        text: str((e as Record<string, unknown>)?.["new_string"]),
        source: filePath,
        filePath,
      }));
    }
    case "NotebookEdit":
      return [{ text: str(toolInput["new_source"]), source: filePath, filePath }];
    case "Bash":
      return [{ text: str(toolInput["command"]), source: "Bash command" }];
    default:
      return [];
  }
}

export interface HookResult {
  block: boolean;
  message?: string;
}

/** Pure core, exported for tests: payload JSON in, verdict out. */
export function runHook(input: string, projectDirOverride?: string): HookResult {
  let payload: HookPayload;
  try {
    payload = JSON.parse(input) as HookPayload;
  } catch {
    return { block: false }; // fail-open on malformed input
  }

  const toolName = payload.tool_name ?? "";
  const toolInput = payload.tool_input ?? {};
  const projectDir =
    projectDirOverride ??
    process.env["CLAUDE_PROJECT_DIR"] ??
    payload.cwd ??
    process.cwd();

  const config = loadConfig(projectDir);
  if (!config.enabled) return { block: false };
  if (toolName === "Bash" && !config.scanBashCommands) return { block: false };

  const findings: Finding[] = [];
  for (const target of extractTargets(toolName, toolInput)) {
    if (!target.text) continue;
    if (target.filePath && isExcluded(target.filePath, config, projectDir)) {
      continue;
    }
    for (const rule of RULES) {
      findings.push(...rule.check(target, config));
    }
  }

  if (findings.length === 0) return { block: false };
  return { block: true, message: formatMessage(toolName, findings) };
}

function formatMessage(toolName: string, findings: Finding[]): string {
  const source = findings[0]?.source ?? "";
  const lines = findings.map(
    (f) => `  line ${f.line}: ${f.description} -> "${f.snippet}" [${f.patternId}]`,
  );
  return [
    `leakless blocked this ${toolName} call: potential secret detected.`,
    ``,
    `Target: ${source}`,
    ...lines,
    ``,
    `Never write real secrets into files or commands. Reference them via`,
    `environment variables (e.g. process.env.MY_KEY) or a secrets manager.`,
    `If this is a false positive, add the value or a regex to "allowlist"`,
    `in .leakless/config.json, or exclude the path via "exclude".`,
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
    if (result.block) {
      process.stderr.write(result.message ?? "leakless: blocked");
      process.exit(2);
    }
    process.exit(0);
  } catch {
    process.exit(0); // fail-open
  }
}
