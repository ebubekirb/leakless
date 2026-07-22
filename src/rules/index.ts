import type { Rule } from "../types.js";
import { secretScanRule } from "./secret-scan.js";

/**
 * Rule registry — the plugin point. Future rules (e.g. dangerous-command,
 * pii-scan) get implemented as `Rule` objects and appended here.
 */
export const RULES: Rule[] = [secretScanRule];
