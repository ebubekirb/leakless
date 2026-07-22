import type { Finding, Rule } from "../types.js";

/**
 * Dangerous-command guard. Applies only to Bash targets. Defaults to
 * the "ask" action (see config.rules) — these patterns are sometimes
 * legitimate, so the user confirms instead of being hard-blocked.
 */

interface CommandPattern {
  id: string;
  description: string;
  regex: RegExp;
}

export const DANGEROUS_COMMANDS: CommandPattern[] = [
  {
    id: "rm-recursive-critical",
    description: "Recursive force delete of root or home",
    regex:
      /\brm\s+(?:-[a-zA-Z]+\s+)+(?:\/(?:\s|$)|\/\*|~\/?(?:\s|$)|\$HOME(?:\s|$))/,
  },
  {
    id: "curl-pipe-shell",
    description: "Remote script piped straight into a shell",
    regex: /\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:bash|sh|zsh)\b/,
  },
  {
    id: "git-force-push",
    description: "Force push (history rewrite on the remote)",
    regex: /\bgit\s+push\b(?=[^\n]*(?:--force\b(?!-with-lease)|\s-f\b))/,
  },
  {
    id: "chmod-world-writable",
    description: "World-writable permissions (chmod 777)",
    regex: /\bchmod\b[^\n]*\b777\b/,
  },
  {
    id: "dd-to-device",
    description: "Raw write to a block device",
    regex: /\bdd\b[^\n]*\bof=\/dev\//,
  },
  {
    id: "mkfs",
    description: "Filesystem format command",
    regex: /\bmkfs(?:\.\w+)?\b/,
  },
  {
    id: "fork-bomb",
    description: "Fork bomb",
    regex: /:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;/,
  },
  {
    id: "sql-drop",
    description: "SQL DROP DATABASE/TABLE",
    regex: /\bDROP\s+(?:DATABASE|TABLE)\b/i,
  },
];

export const dangerousCommandRule: Rule = {
  id: "dangerous-command",
  description: "Flag shell commands with destructive or risky patterns",
  check(target) {
    if (target.kind !== "command") return [];
    const findings: Finding[] = [];
    const lines = target.text.split(/\r?\n/);
    lines.forEach((line, index) => {
      for (const pattern of DANGEROUS_COMMANDS) {
        const match = pattern.regex.exec(line);
        if (match) {
          findings.push({
            ruleId: "dangerous-command",
            patternId: pattern.id,
            description: pattern.description,
            line: index + 1,
            // Commands are not secrets — show what matched (truncated).
            snippet: line.trim().slice(0, 60),
            source: target.source,
          });
        }
      }
    });
    return findings;
  },
};
