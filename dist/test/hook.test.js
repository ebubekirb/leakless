import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { runHook } from "../src/hook.js";
// All keys below are synthetic — format-valid but fake.
const FAKE_AWS_KEY = "AKIAQ2F3G7H8J9K1L0MN";
const CLI = fileURLToPath(new URL("../src/cli.js", import.meta.url));
function projectDir() {
    return mkdtempSync(join(tmpdir(), "leakless-proj-"));
}
/** Run the compiled hook exactly the way Claude Code would. */
function invokeHook(payload, dir) {
    return spawnSync(process.execPath, [CLI, "hook"], {
        input: typeof payload === "string" ? payload : JSON.stringify(payload),
        encoding: "utf8",
        env: { ...process.env, CLAUDE_PROJECT_DIR: dir },
    });
}
describe("hook process (end-to-end)", () => {
    test("blocks a Write containing an AWS key with exit code 2", () => {
        const dir = projectDir();
        const res = invokeHook({
            tool_name: "Write",
            tool_input: {
                file_path: join(dir, "src/config.ts"),
                content: `export const key = "${FAKE_AWS_KEY}";\n`,
            },
            cwd: dir,
        }, dir);
        assert.equal(res.status, 2);
        assert.match(res.stderr, /AWS Access Key ID/);
        assert.match(res.stderr, /line 1/);
        // The secret itself must never be echoed back.
        assert.ok(!res.stderr.includes(FAKE_AWS_KEY));
    });
    test("allows a clean Write with exit code 0", () => {
        const dir = projectDir();
        const res = invokeHook({
            tool_name: "Write",
            tool_input: {
                file_path: join(dir, "src/hello.ts"),
                content: 'console.log("hello world");\n',
            },
            cwd: dir,
        }, dir);
        assert.equal(res.status, 0);
    });
    test("blocks a Bash command exporting a secret", () => {
        const dir = projectDir();
        const res = invokeHook({
            tool_name: "Bash",
            tool_input: {
                command: 'export AWS_SECRET_ACCESS_KEY="wJalrXUtnFEMI/K7MDENG/bPxRfiCYzR9kQ2mLp1"',
            },
            cwd: dir,
        }, dir);
        assert.equal(res.status, 2);
        assert.match(res.stderr, /Bash/);
    });
    test("fails open (exit 0) on malformed input", () => {
        const dir = projectDir();
        const res = invokeHook("this is not json", dir);
        assert.equal(res.status, 0);
    });
    test("respects exclude globs from .leakless/config.json", () => {
        const dir = projectDir();
        mkdirSync(join(dir, ".leakless"), { recursive: true });
        writeFileSync(join(dir, ".leakless", "config.json"), JSON.stringify({ exclude: ["docs/**"] }));
        const res = invokeHook({
            tool_name: "Write",
            tool_input: {
                file_path: join(dir, "docs/example.md"),
                content: `key: ${FAKE_AWS_KEY}\n`,
            },
            cwd: dir,
        }, dir);
        assert.equal(res.status, 0);
    });
});
describe("runHook (unit)", () => {
    test("blocks Edit new_string containing a GitHub token", () => {
        const dir = projectDir();
        const result = runHook(JSON.stringify({
            tool_name: "Edit",
            tool_input: {
                file_path: join(dir, "a.ts"),
                old_string: "TODO",
                new_string: 'const t = "ghp_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8";',
            },
        }), dir);
        assert.equal(result.block, true);
        assert.match(result.message, /GitHub token/);
    });
    test("does not scan tools it does not know", () => {
        const dir = projectDir();
        const result = runHook(JSON.stringify({
            tool_name: "Read",
            tool_input: { file_path: "/etc/hosts" },
        }), dir);
        assert.equal(result.block, false);
    });
    test("respects enabled=false", () => {
        const dir = projectDir();
        mkdirSync(join(dir, ".leakless"), { recursive: true });
        writeFileSync(join(dir, ".leakless", "config.json"), JSON.stringify({ enabled: false }));
        const result = runHook(JSON.stringify({
            tool_name: "Write",
            tool_input: { file_path: join(dir, "x.ts"), content: FAKE_AWS_KEY },
        }), dir);
        assert.equal(result.block, false);
    });
});
