import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
// Synthetic (fake) but format-valid AWS key.
const FAKE_AWS_KEY = "AKIAQ2F3G7H8J9K1L0MN";
const CLI = fileURLToPath(new URL("../src/cli.js", import.meta.url));
function runScan(args, cwd) {
    return spawnSync(process.execPath, [CLI, "scan", ...args], {
        cwd,
        encoding: "utf8",
    });
}
describe("scan command (directory mode)", () => {
    test("recursively finds leaks, prunes excluded dirs, skips binaries", () => {
        const dir = mkdtempSync(join(tmpdir(), "leakless-scan-"));
        // leak in a nested source file — must be found
        mkdirSync(join(dir, "src", "deep"), { recursive: true });
        writeFileSync(join(dir, "src", "deep", "leaky.txt"), `key = "${FAKE_AWS_KEY}"\n`);
        // leak in a dotfile — must be found (dotfiles are scanned)
        writeFileSync(join(dir, ".env"), `AWS_ACCESS_KEY_ID=${FAKE_AWS_KEY}\n`);
        // leak inside node_modules — must be pruned by default excludes
        mkdirSync(join(dir, "node_modules", "pkg"), { recursive: true });
        writeFileSync(join(dir, "node_modules", "pkg", "index.js"), `key = "${FAKE_AWS_KEY}"\n`);
        // binary file containing the key bytes — must be skipped and reported
        writeFileSync(join(dir, "img.bin"), Buffer.concat([Buffer.from([0, 1, 2, 0]), Buffer.from(FAKE_AWS_KEY)]));
        const res = runScan(["."], dir);
        assert.equal(res.status, 1);
        assert.match(res.stdout, /src\/deep\/leaky\.txt:1/);
        assert.match(res.stdout, /\.env:1/);
        assert.ok(!res.stdout.includes("node_modules"));
        assert.ok(!res.stdout.includes("img.bin"));
        assert.match(res.stdout, /skipped 1 binary\/large file/);
        // 3 findings: secret-scan on .env and leaky.txt, plus known-secret
        // (the .env value is fingerprinted and spotted again in leaky.txt).
        assert.match(res.stdout, /3 potential secret\(s\) found/);
    });
    test("clean directory exits 0", () => {
        const dir = mkdtempSync(join(tmpdir(), "leakless-scan-"));
        mkdirSync(join(dir, "src"));
        writeFileSync(join(dir, "src", "ok.ts"), 'console.log("hello");\n');
        const res = runScan(["."], dir);
        assert.equal(res.status, 0);
        assert.match(res.stdout, /no secrets found/);
    });
    test("still accepts explicit file paths", () => {
        const dir = mkdtempSync(join(tmpdir(), "leakless-scan-"));
        writeFileSync(join(dir, "one.txt"), `key = "${FAKE_AWS_KEY}"\n`);
        const res = runScan(["one.txt"], dir);
        assert.equal(res.status, 1);
        assert.match(res.stdout, /one\.txt:1/);
    });
});
