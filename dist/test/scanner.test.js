import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { scanTarget } from "../src/scanner/index.js";
import { shannonEntropy } from "../src/scanner/entropy.js";
import { isPlaceholder } from "../src/scanner/allowlist.js";
import { DEFAULT_CONFIG } from "../src/config.js";
// NOTE: every "secret" in this file is synthetic — format-valid but fake.
const cfg = DEFAULT_CONFIG;
function scan(text) {
    return scanTarget({ text, source: "test.txt" }, cfg);
}
describe("shannonEntropy", () => {
    test("zero for empty and single-char strings", () => {
        assert.equal(shannonEntropy(""), 0);
        assert.equal(shannonEntropy("aaaaaaaa"), 0);
    });
    test("high for random-looking strings, low for natural language", () => {
        assert.ok(shannonEntropy("wJalrXUtnFEMI/K7MDENG/bPxRfiCYzR9kQ2mLp1") > 4.0);
        assert.ok(shannonEntropy("this is a simple test sentence") < 4.0);
    });
});
describe("structural patterns", () => {
    test("detects AWS Access Key ID", () => {
        const findings = scan('const key = "AKIAQ2F3G7H8J9K1L0MN";');
        assert.equal(findings.length, 1);
        assert.equal(findings[0].patternId, "aws-access-key-id");
        assert.equal(findings[0].line, 1);
    });
    test("detects GitHub token", () => {
        const findings = scan("token: ghp_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8");
        assert.equal(findings.length, 1);
        assert.equal(findings[0].patternId, "github-token");
    });
    test("detects Stripe live key", () => {
        // Assembled at runtime so GitHub push protection doesn't flag the
        // literal in this file — the scanner still sees the joined string.
        const stripeKey = ["sk_live", "a1B2c3D4e5F6g7H8i9J0k1L2"].join("_");
        const findings = scan(`STRIPE_KEY=${stripeKey}`);
        assert.ok(findings.some((f) => f.patternId === "stripe-live-key"));
    });
    test("detects PEM private key header", () => {
        const findings = scan("-----BEGIN RSA PRIVATE KEY-----");
        assert.equal(findings.length, 1);
        assert.equal(findings[0].patternId, "private-key-block");
    });
    test("reports correct line numbers", () => {
        const findings = scan('a\nb\nkey = "AKIAQ2F3G7H8J9K1L0MN"\n');
        assert.equal(findings[0].line, 3);
    });
    test("redacts the matched value in the snippet", () => {
        const findings = scan('key = "AKIAQ2F3G7H8J9K1L0MN"');
        assert.ok(!findings[0].snippet.includes("AKIAQ2F3G7H8J9K1L0MN"));
        assert.ok(findings[0].snippet.startsWith("AKIA"));
    });
});
describe("contextual patterns (context + entropy)", () => {
    test("detects AWS secret access key next to aws context", () => {
        const findings = scan("AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYzR9kQ2mLp1");
        assert.ok(findings.some((f) => f.patternId === "aws-secret-access-key"));
    });
    test("detects generic high-entropy assignment", () => {
        const findings = scan('DB_PASSWORD="p8fK2mQ9xR4vT7wZ1nB6"');
        assert.ok(findings.some((f) => f.patternId === "generic-high-entropy"));
    });
    test("ignores low-entropy values even in secret context", () => {
        const findings = scan('password = "aaaabbbbccccddddeeeeffff"');
        assert.equal(findings.length, 0);
    });
    test("ignores short values below minLength", () => {
        const findings = scan('password = "shortvalue123456"');
        assert.equal(findings.length, 0);
    });
    test("ignores a 40-char base64 blob with no secret context", () => {
        const findings = scan("hash: wJalrXUtnFEMI/K7MDENG/bPxRfiCYzR9kQ2mLp1");
        assert.equal(findings.length, 0);
    });
});
describe("false-positive suppression", () => {
    test("AWS docs example key is treated as a placeholder", () => {
        assert.equal(scan("AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE").length, 0);
    });
    test("template variables are not flagged", () => {
        assert.equal(scan('token = "${SUPER_SECRET_TOKEN_VALUE}"').length, 0);
    });
    test("env references are not flagged", () => {
        assert.equal(scan("const apiKey = process.env.API_KEY;").length, 0);
    });
    test("allowlisted values are not flagged", () => {
        const custom = { ...cfg, allowlist: ["AKIAQ2F3G7H8J9K1L0MN"] };
        const findings = scanTarget({ text: 'key = "AKIAQ2F3G7H8J9K1L0MN"', source: "t" }, custom);
        assert.equal(findings.length, 0);
    });
    test("isPlaceholder catches common dummy shapes", () => {
        assert.ok(isPlaceholder("AKIAIOSFODNN7EXAMPLE"));
        assert.ok(isPlaceholder("your_api_key_goes_here"));
        assert.ok(isPlaceholder("xxxxxxxxxxxxxxxxxxxx"));
        assert.ok(!isPlaceholder("wJalrXUtnFEMI/K7MDENG/bPxRfiCYzR9kQ2mLp1"));
    });
});
describe("fixtures", () => {
    const fixture = (name) => readFileSync(fileURLToPath(new URL(`../../test/fixtures/${name}`, import.meta.url)), "utf8");
    test("leaky.env produces findings for both AWS key types", () => {
        const findings = scan(fixture("leaky.env"));
        const ids = findings.map((f) => f.patternId);
        assert.ok(ids.includes("aws-access-key-id"));
        assert.ok(ids.includes("aws-secret-access-key"));
    });
    test("clean.env produces no findings", () => {
        assert.equal(scan(fixture("clean.env")).length, 0);
    });
});
