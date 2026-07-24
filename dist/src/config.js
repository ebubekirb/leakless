import { readFileSync } from "node:fs";
import { join, relative, isAbsolute } from "node:path";
export const CONFIG_DIR = ".leakless";
export const CONFIG_FILE = "config.json";
export const DEFAULT_CONFIG = {
    enabled: true,
    scanBashCommands: true,
    exclude: ["**/node_modules/**", "**/.git/**", `${CONFIG_DIR}/**`],
    allowlist: [],
    entropy: {
        threshold: 4.0,
        minLength: 20,
    },
    secretSources: [".env", ".env.local", ".env.development", ".env.production"],
    sensitiveFiles: [
        "**/*.pem", "**/*.key", "**/*.p12", "**/*.pfx", "**/*.keystore",
        "**/*.jks", "**/id_rsa*", "**/id_ed25519*", "**/id_ecdsa*",
        "**/.ssh/**", "**/.aws/**", "**/.config/gcloud/**", "**/.npmrc",
        "**/.env*",
    ],
    allowedHosts: [],
    audit: true,
    rules: {
        "secret-scan": "block",
        "known-secret": "block",
        "dangerous-command": "ask",
    },
};
/**
 * Load `.leakless/config.json` from the project directory and merge it
 * over the defaults. Missing file or invalid JSON falls back to defaults —
 * leakless must keep working even with no config at all.
 */
export function loadConfig(projectDir) {
    let raw;
    try {
        raw = JSON.parse(readFileSync(join(projectDir, CONFIG_DIR, CONFIG_FILE), "utf8"));
    }
    catch {
        return { ...DEFAULT_CONFIG };
    }
    if (typeof raw !== "object" || raw === null)
        return { ...DEFAULT_CONFIG };
    const user = raw;
    return {
        enabled: user.enabled ?? DEFAULT_CONFIG.enabled,
        scanBashCommands: user.scanBashCommands ?? DEFAULT_CONFIG.scanBashCommands,
        exclude: Array.isArray(user.exclude) ? user.exclude : DEFAULT_CONFIG.exclude,
        allowlist: Array.isArray(user.allowlist)
            ? user.allowlist
            : DEFAULT_CONFIG.allowlist,
        entropy: {
            threshold: user.entropy?.threshold ?? DEFAULT_CONFIG.entropy.threshold,
            minLength: user.entropy?.minLength ?? DEFAULT_CONFIG.entropy.minLength,
        },
        secretSources: Array.isArray(user.secretSources)
            ? user.secretSources
            : DEFAULT_CONFIG.secretSources,
        sensitiveFiles: Array.isArray(user.sensitiveFiles)
            ? user.sensitiveFiles
            : DEFAULT_CONFIG.sensitiveFiles,
        allowedHosts: Array.isArray(user.allowedHosts)
            ? user.allowedHosts
            : DEFAULT_CONFIG.allowedHosts,
        audit: user.audit ?? DEFAULT_CONFIG.audit,
        rules: { ...DEFAULT_CONFIG.rules, ...(user.rules ?? {}) },
    };
}
/**
 * Minimal glob to RegExp translation supporting "**", "*" and "?".
 * Intentionally tiny: leakless has zero runtime dependencies.
 */
export function globToRegExp(glob) {
    let re = "";
    let i = 0;
    while (i < glob.length) {
        const c = glob[i];
        if (c === "*") {
            if (glob[i + 1] === "*") {
                if (glob[i + 2] === "/") {
                    re += "(?:.*/)?"; // "**/" matches zero or more path segments
                    i += 3;
                }
                else {
                    re += ".*"; // "**"
                    i += 2;
                }
            }
            else {
                re += "[^/]*"; // "*" stays within one path segment
                i += 1;
            }
        }
        else if (c === "?") {
            re += "[^/]";
            i += 1;
        }
        else {
            re += c.replace(/[.+^${}()|[\]\\]/g, "\\$&");
            i += 1;
        }
    }
    return new RegExp(`^${re}$`);
}
/** True when a file path matches any exclude glob (relative to project). */
export function isExcluded(filePath, config, projectDir) {
    let rel = isAbsolute(filePath) ? relative(projectDir, filePath) : filePath;
    rel = rel.replaceAll("\\", "/");
    return config.exclude.some((glob) => globToRegExp(glob).test(rel));
}
