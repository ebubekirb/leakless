import { readFileSync } from "node:fs";
import { join } from "node:path";
import type { Finding, LeaklessConfig, Rule } from "../types.js";
import { isPlaceholder } from "../scanner/allowlist.js";
import { redact } from "../scanner/index.js";

/**
 * Known-secret fingerprinting.
 *
 * Patterns catch secrets that *look like* secrets. This rule catches
 * YOUR actual secrets: values read from the project's secret sources
 * (.env & friends) are matched literally — and in base64/hex/url-encoded
 * form — against everything the agent tries to write or run. Format-
 * independent, zero false positives, resistant to "encode it first"
 * bypasses. Nothing is persisted: sources are re-read locally per run.
 */

interface Fingerprint {
  /** Literal string to search for (the value or an encoding of it). */
  needle: string;
  /** e.g. "AWS_SECRET_ACCESS_KEY from .env (base64)" */
  label: string;
}

const MIN_VALUE_LENGTH = 8;

/** Parse KEY=VALUE lines; strips comments, `export ` and quotes. */
export function parseEnv(text: string): Map<string, string> {
  const out = new Map<string, string>();
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const eq = line.indexOf("=");
    if (eq <= 0) continue;
    const key = line.slice(0, eq).trim().replace(/^export\s+/, "");
    let value = line.slice(eq + 1).trim();
    if (
      (value.startsWith('"') && value.endsWith('"')) ||
      (value.startsWith("'") && value.endsWith("'"))
    ) {
      value = value.slice(1, -1);
    }
    if (key && value) out.set(key, value);
  }
  return out;
}

export function buildFingerprints(
  projectDir: string,
  config: LeaklessConfig,
): Fingerprint[] {
  const out: Fingerprint[] = [];
  for (const source of config.secretSources) {
    let text: string;
    try {
      text = readFileSync(join(projectDir, source), "utf8");
    } catch {
      continue;
    }
    for (const [key, value] of parseEnv(text)) {
      if (value.length < MIN_VALUE_LENGTH) continue;
      if (isPlaceholder(value)) continue;
      const variants: Array<[string, string]> = [
        [value, ""],
        [Buffer.from(value).toString("base64"), " (base64)"],
        [Buffer.from(value).toString("hex"), " (hex)"],
      ];
      const url = encodeURIComponent(value);
      if (url !== value) variants.push([url, " (url-encoded)"]);
      for (const [needle, encoding] of variants) {
        out.push({ needle, label: `${key} from ${source}${encoding}` });
      }
    }
  }
  return out;
}

// One build per project dir per process: the hook is one-shot, and a CLI
// scan over thousands of files should not re-read .env for each one.
const cache = new Map<string, Fingerprint[]>();

export const knownSecretRule: Rule = {
  id: "known-secret",
  description:
    "Block the project's actual secrets (from .env etc.) from being written anywhere else, in any encoding",
  check(target, config, ctx) {
    // Writing to a secret source itself is fine — that's where secrets live.
    if (
      target.filePath &&
      config.secretSources.some((s) => target.filePath!.endsWith(s))
    ) {
      return [];
    }
    let fps = cache.get(ctx.projectDir);
    if (!fps) {
      fps = buildFingerprints(ctx.projectDir, config);
      cache.set(ctx.projectDir, fps);
    }
    if (fps.length === 0) return [];

    const findings: Finding[] = [];
    const lines = target.text.split(/\r?\n/);
    lines.forEach((line, index) => {
      for (const fp of fps) {
        if (line.includes(fp.needle)) {
          findings.push({
            ruleId: "known-secret",
            patternId: "known-secret",
            description: `Known secret ${fp.label}`,
            line: index + 1,
            snippet: redact(fp.needle),
            source: target.source,
          });
        }
      }
    });
    return findings;
  },
};
