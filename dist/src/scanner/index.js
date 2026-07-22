import { SECRET_PATTERNS } from "./patterns.js";
import { shannonEntropy } from "./entropy.js";
import { isAllowlisted, isPlaceholder } from "./allowlist.js";
/** Redact a matched value: keep a short prefix, never echo the secret. */
export function redact(value) {
    const prefix = value.slice(0, 4);
    return `${prefix}… (${value.length} chars)`;
}
/**
 * Scan one piece of text (file content about to be written, or a shell
 * command about to run) and return all suspected secrets.
 */
export function scanTarget(target, config) {
    const findings = [];
    const lines = target.text.split(/\r?\n/);
    lines.forEach((line, index) => {
        for (const pattern of SECRET_PATTERNS) {
            pattern.regex.lastIndex = 0;
            for (const match of line.matchAll(pattern.regex)) {
                const value = match[pattern.secretGroup ?? 0];
                if (!value)
                    continue;
                if (isPlaceholder(value))
                    continue;
                if (isAllowlisted(value, config.allowlist))
                    continue;
                if (pattern.entropyGate) {
                    if (value.length < config.entropy.minLength)
                        continue;
                    if (shannonEntropy(value) < config.entropy.threshold)
                        continue;
                }
                findings.push({
                    ruleId: "secret-scan",
                    patternId: pattern.id,
                    description: pattern.description,
                    line: index + 1,
                    snippet: redact(value),
                    source: target.source,
                });
            }
        }
    });
    return dedupe(findings);
}
/** One finding per (line, value-span) — overlapping patterns collapse to the first. */
function dedupe(findings) {
    const seen = new Set();
    return findings.filter((f) => {
        const key = `${f.line}:${f.snippet}`;
        if (seen.has(key))
            return false;
        seen.add(key);
        return true;
    });
}
