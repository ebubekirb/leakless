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
}

export interface EntropyConfig {
  /** Minimum Shannon entropy (bits/char) for generic high-entropy matches. */
  threshold: number;
  /** Minimum candidate length for entropy-gated matches. */
  minLength: number;
}

export interface LeaklessConfig {
  enabled: boolean;
  /** Also scan Bash tool commands, not just file writes. */
  scanBashCommands: boolean;
  /** Glob patterns for file paths that are never scanned. */
  exclude: string[];
  /** Literal values or regexes (as strings) that are never flagged. */
  allowlist: string[];
  entropy: EntropyConfig;
}

/**
 * Plugin surface. v1 ships a single rule (secret-scan); future rules
 * implement this interface and get registered in rules/index.ts.
 */
export interface Rule {
  id: string;
  description: string;
  check(target: ScanTarget, config: LeaklessConfig): Finding[];
}
