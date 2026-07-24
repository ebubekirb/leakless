import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DEFAULT_CONFIG, globToRegExp, isExcluded, loadConfig, } from "../src/config.js";
describe("globToRegExp", () => {
    test("** crosses directories, * stays in a segment", () => {
        assert.ok(globToRegExp("**/node_modules/**").test("a/b/node_modules/c.js"));
        assert.ok(globToRegExp("**/node_modules/**").test("node_modules/c.js"));
        assert.ok(globToRegExp("**/*.md").test("docs/deep/readme.md"));
        assert.ok(globToRegExp("*.md").test("readme.md"));
        assert.ok(!globToRegExp("*.md").test("docs/readme.md"));
    });
    test("escapes regex metacharacters in literals", () => {
        assert.ok(globToRegExp(".leakless/**").test(".leakless/config.json"));
        assert.ok(!globToRegExp(".leakless/**").test("xleakless/config.json"));
    });
});
describe("isExcluded", () => {
    test("matches absolute paths relative to the project dir", () => {
        const cfg = { ...DEFAULT_CONFIG, exclude: ["docs/**"] };
        assert.ok(isExcluded("/proj/docs/notes.md", cfg, "/proj"));
        assert.ok(!isExcluded("/proj/src/notes.md", cfg, "/proj"));
    });
});
describe("loadConfig", () => {
    test("returns defaults when no config file exists", () => {
        const dir = mkdtempSync(join(tmpdir(), "leakless-"));
        assert.deepEqual(loadConfig(dir), DEFAULT_CONFIG);
    });
    test("merges partial user config over defaults", () => {
        const dir = mkdtempSync(join(tmpdir(), "leakless-"));
        mkdirSync(join(dir, ".leakless"));
        writeFileSync(join(dir, ".leakless", "config.json"), JSON.stringify({ allowlist: ["FOO"], entropy: { threshold: 4.5 } }));
        const cfg = loadConfig(dir);
        assert.deepEqual(cfg.allowlist, ["FOO"]);
        assert.equal(cfg.entropy.threshold, 4.5);
        assert.equal(cfg.entropy.minLength, DEFAULT_CONFIG.entropy.minLength);
        assert.equal(cfg.enabled, true);
    });
    test("falls back to defaults on invalid JSON", () => {
        const dir = mkdtempSync(join(tmpdir(), "leakless-"));
        mkdirSync(join(dir, ".leakless"));
        writeFileSync(join(dir, ".leakless", "config.json"), "{not json");
        assert.deepEqual(loadConfig(dir), DEFAULT_CONFIG);
    });
});
describe("config: firewall fields", () => {
    test("defaults include sensitiveFiles and allowedHosts", () => {
        assert.ok(Array.isArray(DEFAULT_CONFIG.sensitiveFiles));
        assert.ok(DEFAULT_CONFIG.sensitiveFiles.includes("**/.env*"));
        assert.deepEqual(DEFAULT_CONFIG.allowedHosts, []);
    });
    test("user allowedHosts overrides default", () => {
        const dir = mkdtempSync(join(tmpdir(), "leakless-cfg-"));
        mkdirSync(join(dir, ".leakless"));
        writeFileSync(join(dir, ".leakless", "config.json"), JSON.stringify({ allowedHosts: ["acme.com"] }));
        const cfg = loadConfig(dir);
        assert.deepEqual(cfg.allowedHosts, ["acme.com"]);
        // untouched fields keep defaults
        assert.ok(cfg.sensitiveFiles.includes("**/.env*"));
    });
});
