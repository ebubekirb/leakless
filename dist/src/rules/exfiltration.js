import { analyzeCommand } from "../scanner/command.js";
import { buildFingerprints } from "./known-secret.js";
import { shannonEntropy } from "../scanner/entropy.js";
import { redact } from "../scanner/index.js";
import { globToRegExp } from "../config.js";
/**
 * Exfiltration guard. Applies only to Bash targets. Tiered by per-finding
 * severity:
 *   - block: a sensitive file or a known secret would leave for an external host
 *   - ask:   upload to a public paste service, or a secret-looking inline value
 * Ordinary API traffic (no sensitive payload, ordinary host) yields nothing.
 */
const MIN_ENTROPY_LEN = 20;
const ENTROPY_THRESHOLD = 4.0;
function isSensitiveFile(path, config) {
    const norm = path.replace(/^~\//, "").replace(/^\.\//, "");
    const base = norm.split("/").pop();
    const globs = [...config.sensitiveFiles, ...config.secretSources];
    return globs.some((g) => {
        const re = globToRegExp(g);
        return re.test(path) || re.test(norm) || re.test(base);
    });
}
/** Highest-entropy whitespace word in the text, if it clears the gate. */
function highEntropyToken(text) {
    for (const word of text.split(/\s+/)) {
        if (word.length >= MIN_ENTROPY_LEN &&
            shannonEntropy(word) >= ENTROPY_THRESHOLD) {
            return word;
        }
    }
    return null;
}
export const exfiltrationRule = {
    id: "exfiltration",
    description: "Block secrets and sensitive files from being sent to external hosts",
    check(target, config, ctx) {
        if (target.kind !== "command")
            return [];
        const analysis = analyzeCommand(target.text, {
            allowedHosts: config.allowedHosts,
        });
        if (!analysis.outboundToExternal && !analysis.suspiciousHost)
            return [];
        const host = analysis.externalHosts[0] ??
            analysis.suspiciousHost ??
            "an external host";
        const findings = [];
        // BLOCK: sensitive file leaving the machine.
        const sensitive = analysis.fileRefs.find((f) => isSensitiveFile(f, config));
        if (sensitive && analysis.outboundToExternal) {
            findings.push({
                ruleId: "exfiltration",
                patternId: "exfiltration:sensitive-file",
                description: `would send "${sensitive.split("/").pop()}" to ${host}`,
                line: 1,
                snippet: sensitive.split("/").pop(),
                source: target.source,
                severity: "block",
            });
        }
        // BLOCK: a known .env secret inline in the payload.
        if (analysis.outboundToExternal) {
            const fps = buildFingerprints(ctx.projectDir, config);
            const joined = analysis.inlineData.join("\n");
            const hit = fps.find((fp) => joined.includes(fp.needle));
            if (hit) {
                findings.push({
                    ruleId: "exfiltration",
                    patternId: "exfiltration:known-secret",
                    description: `would send known secret ${hit.label} to ${host}`,
                    line: 1,
                    snippet: redact(hit.needle),
                    source: target.source,
                    severity: "block",
                });
            }
        }
        // Emit ASK findings only if nothing already blocked (block wins per host).
        if (findings.length === 0) {
            if (analysis.suspiciousHost) {
                findings.push({
                    ruleId: "exfiltration",
                    patternId: "exfiltration:paste-service",
                    description: `uploads data to ${analysis.suspiciousHost}, a public paste/transfer service`,
                    line: 1,
                    snippet: analysis.suspiciousHost,
                    source: target.source,
                    severity: "ask",
                });
            }
            else if (analysis.outboundToExternal) {
                const token = highEntropyToken(analysis.inlineData.join(" "));
                if (token) {
                    findings.push({
                        ruleId: "exfiltration",
                        patternId: "exfiltration:high-entropy",
                        description: `sends a secret-looking value to ${host}`,
                        line: 1,
                        snippet: redact(token),
                        source: target.source,
                        severity: "ask",
                    });
                }
            }
        }
        return findings;
    },
};
