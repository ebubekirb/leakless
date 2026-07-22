import { appendFileSync, mkdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { CONFIG_DIR } from "./config.js";
/**
 * Flight recorder: one JSONL line per hook decision, local only
 * (.leakless/audit.jsonl). `leakless report` summarizes it.
 */
export const AUDIT_FILE = "audit.jsonl";
export function appendAudit(projectDir, entry) {
    try {
        const dir = join(projectDir, CONFIG_DIR);
        mkdirSync(dir, { recursive: true });
        appendFileSync(join(dir, AUDIT_FILE), JSON.stringify(entry) + "\n");
    }
    catch {
        // The flight recorder must never break the flight.
    }
}
export function readAudit(projectDir) {
    let text;
    try {
        text = readFileSync(join(projectDir, CONFIG_DIR, AUDIT_FILE), "utf8");
    }
    catch {
        return [];
    }
    const entries = [];
    for (const line of text.split("\n")) {
        if (!line.trim())
            continue;
        try {
            entries.push(JSON.parse(line));
        }
        catch {
            // skip corrupt lines
        }
    }
    return entries;
}
