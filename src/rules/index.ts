import type { Rule } from "../types.js";
import { secretScanRule } from "./secret-scan.js";
import { knownSecretRule } from "./known-secret.js";
import { dangerousCommandRule } from "./dangerous-command.js";
import { exfiltrationRule } from "./exfiltration.js";

/**
 * Rule registry — the plugin point. Future rules get implemented as
 * `Rule` objects and appended here. Per-rule actions (block/ask/warn/off)
 * come from config.rules, keyed by rule id.
 */
export const RULES: Rule[] = [
  secretScanRule,
  knownSecretRule,
  dangerousCommandRule,
  exfiltrationRule,
];
