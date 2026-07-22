import { appendFileSync, mkdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { CONFIG_DIR } from "./config.js";
import type { Finding } from "./types.js";

/**
 * Flight recorder: one JSONL line per hook decision, local only
 * (.leakless/audit.jsonl). `leakless report` summarizes it.
 */

export const AUDIT_FILE = "audit.jsonl";

export interface AuditEntry {
  /** ISO-8601 timestamp. */
  ts: string;
  tool: string;
  source: string;
  decision: "allow" | "deny" | "ask" | "warn";
  findings: Array<Pick<Finding, "ruleId" | "patternId" | "line" | "snippet">>;
}

export function appendAudit(projectDir: string, entry: AuditEntry): void {
  try {
    const dir = join(projectDir, CONFIG_DIR);
    mkdirSync(dir, { recursive: true });
    appendFileSync(join(dir, AUDIT_FILE), JSON.stringify(entry) + "\n");
  } catch {
    // The flight recorder must never break the flight.
  }
}

export function readAudit(projectDir: string): AuditEntry[] {
  let text: string;
  try {
    text = readFileSync(join(projectDir, CONFIG_DIR, AUDIT_FILE), "utf8");
  } catch {
    return [];
  }
  const entries: AuditEntry[] = [];
  for (const line of text.split("\n")) {
    if (!line.trim()) continue;
    try {
      entries.push(JSON.parse(line) as AuditEntry);
    } catch {
      // skip corrupt lines
    }
  }
  return entries;
}
