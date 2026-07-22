import type { Rule } from "../types.js";
import { scanTarget } from "../scanner/index.js";

/**
 * v1's single rule: block tool calls whose content looks like it contains
 * a real credential. Thin wrapper over the scanner so the rule registry
 * stays uniform when more rules arrive.
 */
export const secretScanRule: Rule = {
  id: "secret-scan",
  description: "Detect secrets/credentials in content before it is written or executed",
  check: (target, config) => scanTarget(target, config),
};
