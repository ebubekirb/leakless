#!/usr/bin/env node
/**
 * leakless CLI.
 *
 *   leakless init          install config + register the Claude Code hook
 *   leakless hook          run as a PreToolUse hook (reads JSON on stdin)
 *   leakless scan <files>  scan files manually (handy for CI / testing)
 */
import {
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import type { LeaklessConfig } from "./types.js";
import {
  CONFIG_DIR,
  CONFIG_FILE,
  DEFAULT_CONFIG,
  isExcluded,
  loadConfig,
} from "./config.js";
import { scanTarget } from "./scanner/index.js";
import { main as hookMain } from "./hook.js";

const HOOK_COMMAND = "npx --no-install leakless hook";
const HOOK_MATCHER = "Write|Edit|MultiEdit|NotebookEdit|Bash";

function init(projectDir: string): void {
  // 1. Write .leakless/config.json (never overwrite an existing one).
  const configDir = join(projectDir, CONFIG_DIR);
  const configPath = join(configDir, CONFIG_FILE);
  if (existsSync(configPath)) {
    console.log(`kept existing ${CONFIG_DIR}/${CONFIG_FILE}`);
  } else {
    mkdirSync(configDir, { recursive: true });
    writeFileSync(configPath, JSON.stringify(DEFAULT_CONFIG, null, 2) + "\n");
    console.log(`created ${CONFIG_DIR}/${CONFIG_FILE}`);
  }

  // 2. Register the PreToolUse hook in .claude/settings.json (idempotent).
  const claudeDir = join(projectDir, ".claude");
  const settingsPath = join(claudeDir, "settings.json");
  let settings: Record<string, unknown> = {};
  if (existsSync(settingsPath)) {
    try {
      settings = JSON.parse(readFileSync(settingsPath, "utf8"));
    } catch {
      console.error(
        `error: ${settingsPath} exists but is not valid JSON - fix it and re-run init.`,
      );
      process.exit(1);
    }
  }

  const hooks = (settings["hooks"] ??= {}) as Record<string, unknown>;
  const preToolUse = (hooks["PreToolUse"] ??= []) as Array<unknown>;
  const alreadyInstalled = JSON.stringify(preToolUse).includes("leakless hook");
  if (alreadyInstalled) {
    console.log("hook already registered in .claude/settings.json");
  } else {
    preToolUse.push({
      matcher: HOOK_MATCHER,
      hooks: [{ type: "command", command: HOOK_COMMAND, timeout: 10 }],
    });
    mkdirSync(claudeDir, { recursive: true });
    writeFileSync(settingsPath, JSON.stringify(settings, null, 2) + "\n");
    console.log("registered PreToolUse hook in .claude/settings.json");
  }

  console.log(
    "\nleakless is active. Claude Code will now be blocked from writing" +
      "\nsecrets to files or running them in Bash commands." +
      "\nRestart your Claude Code session so the new hook is picked up.",
  );
}

/** Files larger than this are skipped (and reported) — not worth scanning. */
const MAX_FILE_SIZE = 5 * 1024 * 1024;

/** NUL byte in the first 8 KiB → treat as binary, skip. */
function isBinary(buf: Buffer): boolean {
  const len = Math.min(buf.length, 8192);
  for (let i = 0; i < len; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}

/**
 * Expand a path argument into scannable files. Directories are walked
 * recursively; excluded directories (node_modules, .git, …) are pruned
 * before descending, so `leakless scan .` stays fast.
 */
function collectFiles(
  path: string,
  config: LeaklessConfig,
  projectDir: string,
  out: string[],
): void {
  const st = statSync(path, { throwIfNoEntry: false });
  if (!st) {
    out.push(path); // let the read step report the error
    return;
  }
  if (st.isFile()) {
    out.push(path);
    return;
  }
  if (!st.isDirectory()) return;
  for (const entry of readdirSync(path, { withFileTypes: true })) {
    const full = join(path, entry.name);
    if (entry.isDirectory()) {
      // Probe with a child path: "**/node_modules/**" only matches paths
      // *inside* the dir, so test as if a file lived in it.
      if (isExcluded(join(full, "_"), config, projectDir)) continue;
      collectFiles(full, config, projectDir, out);
    } else if (entry.isFile() && !isExcluded(full, config, projectDir)) {
      out.push(full);
    }
  }
}

function scanFiles(paths: string[], projectDir: string): void {
  const config = loadConfig(projectDir);
  const files: string[] = [];
  for (const path of paths) {
    collectFiles(path, config, projectDir, files);
  }

  let total = 0;
  let skipped = 0;
  for (const path of files) {
    let buf: Buffer;
    try {
      buf = readFileSync(path);
    } catch (err) {
      console.error(`cannot read ${path}: ${(err as Error).message}`);
      process.exitCode = 1;
      continue;
    }
    if (buf.length > MAX_FILE_SIZE || isBinary(buf)) {
      skipped++;
      continue;
    }
    const text = buf.toString("utf8");
    const findings = scanTarget({ text, source: path, filePath: path }, config);
    for (const f of findings) {
      console.log(`${path}:${f.line}  ${f.description}  "${f.snippet}" [${f.patternId}]`);
    }
    total += findings.length;
  }

  console.log(
    `\nscanned ${files.length - skipped} file(s)` +
      (skipped > 0 ? `, skipped ${skipped} binary/large file(s)` : ""),
  );
  if (total > 0) {
    console.log(`${total} potential secret(s) found.`);
    process.exit(1);
  }
  console.log("no secrets found.");
}

const [, , command, ...rest] = process.argv;

switch (command) {
  case "init":
    init(process.cwd());
    break;
  case "hook":
    await hookMain();
    break;
  case "scan":
    if (rest.length === 0) {
      console.error("usage: leakless scan <file-or-directory...>");
      process.exit(1);
    }
    scanFiles(rest, process.cwd());
    break;
  default:
    console.log(
      [
        "leakless - pre-execution secret guard for Claude Code",
        "",
        "usage:",
        "  leakless init          install config and register the PreToolUse hook",
        "  leakless hook          run as a hook (reads Claude Code JSON on stdin)",
        "  leakless scan <paths>   scan files or directories recursively",
      ].join("\n"),
    );
    process.exit(command ? 1 : 0);
}
