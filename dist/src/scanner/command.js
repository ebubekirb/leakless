/**
 * Heuristic shell-command analyzer for the exfiltration rule. Not a full
 * shell parser — it recognizes the outbound channels in scope (curl, wget,
 * nc, scp, rsync) and extracts the host(s), file references and inline data
 * they carry. Pure, zero dependencies, unit-tested in isolation.
 */
/** Public paste / transfer / request-capture services → ASK tier. */
const PASTE_HOSTS = [
    "transfer.sh", "0x0.st", "termbin.com", "ix.io", "sprunge.us",
    "pastebin.com", "paste.ee", "hastebin.com", "dpaste.com", "dpaste.org",
    "file.io", "gofile.io", "bashupload.com", "oshi.at", "ttm.sh", "clbin.com",
    "envs.sh", "webhook.site", "requestbin.com", "pipedream.net", "ngrok.io",
    "ngrok-free.app", "requestcatcher.com", "beeceptor.com",
];
const basename = (t) => t.split("/").pop().toLowerCase();
/** Split a command into tokens, respecting single/double quotes. */
export function tokenize(cmd) {
    const tokens = [];
    let cur = "";
    let quote = null;
    let inWord = false;
    for (let i = 0; i < cmd.length; i++) {
        const ch = cmd[i];
        if (quote) {
            if (ch === quote)
                quote = null;
            else
                cur += ch;
        }
        else if (ch === '"' || ch === "'") {
            quote = ch;
            inWord = true;
        }
        else if (/\s/.test(ch)) {
            if (inWord) {
                tokens.push(cur);
                cur = "";
                inWord = false;
            }
        }
        else {
            cur += ch;
            inWord = true;
        }
    }
    if (inWord)
        tokens.push(cur);
    return tokens;
}
/** Classify a host as local (never exfiltration) or external. */
export function classifyHost(host, allowedHosts) {
    const h = host.toLowerCase().replace(/^\[|\]$/g, "");
    if (h === "localhost" ||
        h === "0.0.0.0" ||
        h === "::1" ||
        h.endsWith(".local") ||
        h.endsWith(".localhost") ||
        h.endsWith(".internal") ||
        h.endsWith(".test")) {
        return "local";
    }
    if (/^127\./.test(h))
        return "local";
    if (/^10\./.test(h))
        return "local";
    if (/^192\.168\./.test(h))
        return "local";
    if (/^172\.(1[6-9]|2\d|3[01])\./.test(h))
        return "local";
    if (/^169\.254\./.test(h))
        return "local";
    for (const a of allowedHosts) {
        const al = a.toLowerCase();
        if (h === al || h.endsWith("." + al))
            return "local";
    }
    return "external";
}
function suspicious(host) {
    const h = host.toLowerCase();
    for (const s of PASTE_HOSTS) {
        if (h === s || h.endsWith("." + s))
            return s;
    }
    return null;
}
function hostOfUrl(token) {
    const m = /^https?:\/\/([^/:\s]+)/i.exec(token);
    return m ? m[1].toLowerCase() : null;
}
export function analyzeCommand(cmd, opts) {
    const tokens = tokenize(cmd);
    const externalHosts = new Set();
    const fileRefs = [];
    const inlineData = [];
    let suspiciousHost = null;
    let hasDataIntent = false;
    let hasRemoteTarget = false;
    const names = new Set(tokens.map(basename));
    const usingCurl = names.has("curl");
    const usingWget = names.has("wget");
    const usingNc = names.has("nc") || names.has("netcat") || names.has("ncat");
    const usingScp = names.has("scp");
    const usingRsync = names.has("rsync");
    const hasOutboundTool = usingCurl || usingWget || usingNc || usingScp || usingRsync;
    const noteHost = (host) => {
        const sus = suspicious(host);
        if (sus && !suspiciousHost)
            suspiciousHost = sus;
        if (classifyHost(host, opts.allowedHosts) === "external") {
            externalHosts.add(host);
        }
    };
    // Hosts from http(s) URL tokens.
    for (const t of tokens) {
        const host = hostOfUrl(t);
        if (host)
            noteHost(host);
    }
    // curl / wget data + upload flags.
    if (usingCurl || usingWget) {
        for (let i = 0; i < tokens.length; i++) {
            const t = tokens[i];
            const next = tokens[i + 1];
            const dataFlag = [
                "-d", "--data", "--data-raw", "--data-binary", "--data-urlencode",
                "-F", "--form", "--post-data", "--body-data",
            ].includes(t);
            const uploadFlag = ["-T", "--upload-file", "--post-file", "--body-file"]
                .includes(t);
            if (dataFlag) {
                hasDataIntent = true;
                if (next !== undefined) {
                    if (next.startsWith("@")) {
                        if (next !== "@-")
                            fileRefs.push(next.slice(1));
                    }
                    else {
                        inlineData.push(next);
                    }
                }
            }
            else if (uploadFlag) {
                hasDataIntent = true;
                if (next !== undefined)
                    fileRefs.push(next);
            }
            else if (/^--(data|data-raw|data-binary|post-data)=/.test(t)) {
                hasDataIntent = true;
                const val = t.slice(t.indexOf("=") + 1);
                if (val.startsWith("@")) {
                    if (val !== "@-")
                        fileRefs.push(val.slice(1));
                }
                else {
                    inlineData.push(val);
                }
            }
        }
    }
    // Files fed via `cat/tail/head FILE | <outbound>`, `< FILE`, `dd if=FILE`.
    if (hasOutboundTool) {
        for (let i = 0; i < tokens.length; i++) {
            const t = tokens[i];
            const name = basename(t);
            const next = tokens[i + 1];
            if ((name === "cat" || name === "tail" || name === "head") &&
                next !== undefined &&
                !next.startsWith("-")) {
                fileRefs.push(next);
            }
            else if (t === "<" && next !== undefined) {
                fileRefs.push(next);
            }
            else if (t.startsWith("<") && t.length > 1) {
                fileRefs.push(t.slice(1));
            }
            else if (t.startsWith("if=")) {
                fileRefs.push(t.slice(3));
            }
        }
    }
    // nc / netcat / ncat remote endpoint.
    if (usingNc) {
        const idx = tokens.findIndex((t) => ["nc", "netcat", "ncat"].includes(basename(t)));
        for (let j = idx + 1; j < tokens.length; j++) {
            const t = tokens[j];
            if (t.startsWith("-"))
                continue;
            if (/^[\w.-]+$/.test(t)) {
                noteHost(t.toLowerCase());
                if (classifyHost(t, opts.allowedHosts) === "external") {
                    hasRemoteTarget = true;
                }
                break;
            }
        }
    }
    // scp / rsync remote target + local source file(s).
    if (usingScp || usingRsync) {
        for (const t of tokens) {
            const m = /^(?:[^@\s]+@)?([A-Za-z0-9.-]+):(?!\/\/)/.exec(t);
            if (m) {
                const host = m[1].toLowerCase();
                noteHost(host);
                if (classifyHost(host, opts.allowedHosts) === "external") {
                    hasRemoteTarget = true;
                }
            }
        }
        for (let i = 1; i < tokens.length; i++) {
            const t = tokens[i];
            if (t.startsWith("-") || t.includes(":") || t.startsWith("/dev"))
                continue;
            fileRefs.push(t);
        }
    }
    const outboundToExternal = hasOutboundTool &&
        externalHosts.size > 0 &&
        (hasDataIntent || hasRemoteTarget || fileRefs.length > 0);
    return {
        outboundToExternal,
        externalHosts: [...externalHosts],
        fileRefs,
        inlineData,
        suspiciousHost,
    };
}
