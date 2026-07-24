/**
 * Core types. The scanner and rules only depend on these abstractions,
 * never on Claude Code specifics — that keeps the door open for other
 * agent integrations (Cursor, Copilot) later.
 */

/** A piece of text about to be written/executed by the agent. */
export interface ScanTarget {
  /** The text that is about to hit disk or the shell. */
  text: string;
  /** Human-readable origin, e.g. a file path or "Bash command". */
  source: string;
  /** Set when the target is a file write; used for exclude matching. */
  filePath?: string;
  /** What kind of tool call produced this target. */
  kind?: "file" | "command";
}

/** A single suspected secret. */
export interface Finding {
  ruleId: string;
  patternId: string;
  description: string;
  /** 1-based line number inside the scanned text. */
  line: number;
  /** Redacted preview of the matched value — never the full secret. */
  snippet: string;
  source: string;
  /**
   * When set, overrides the rule-level action for THIS finding — used by
   * tiered rules (e.g. exfiltration) that emit both block and ask findings.
   * Ignored when config pins the rule's action.
   */
  severity?: "block" | "ask" | "warn";
}

export interface EntropyConfig {
  /** Minimum Shannon entropy (bits/char) for generic high-entropy matches. */
  threshold: number;
  /** Minimum candidate length for entropy-gated matches. */
  minLength: number;
}

/** What happens when a rule produces findings. */
export type RuleAction = "block" | "ask" | "warn" | "off";

export interface LeaklessConfig {
  enabled: boolean;
  /** Also scan Bash tool commands, not just file writes. */
  scanBashCommands: boolean;
  /** Glob patterns for file paths that are never scanned. */
  exclude: string[];
  /** Literal values or regexes (as strings) that are never flagged. */
  allowlist: string[];
  entropy: EntropyConfig;
  /**
   * Files whose values are fingerprinted as known secrets (relative to
   * the project dir, KEY=VALUE format). The agent can never write these
   * values — in any encoding — anywhere else.
   */
  secretSources: string[];
  /**
   * Glob patterns for files whose content is sensitive when sent
   * off-machine. Union with secretSources for exfiltration checks.
   */
  sensitiveFiles: string[];
  /**
   * Hosts treated as internal/safe (exact or dotted-suffix match), in
   * addition to localhost and private ranges. Suppresses exfiltration
   * findings for your own API hosts.
   */
  allowedHosts: string[];
  /** Append every hook decision to .leakless/audit.jsonl (flight recorder). */
  audit: boolean;
  /** Per-rule action; unlisted rules default to "block". */
  rules: Record<string, RuleAction>;
}

/** Extra context handed to rules alongside the target. */
export interface RuleContext {
  projectDir: string;
}

/**
 * Plugin surface. Rules implement this interface and get registered in
 * rules/index.ts.
 */
export interface Rule {
  id: string;
  description: string;
  check(target: ScanTarget, config: LeaklessConfig, ctx: RuleContext): Finding[];
}
