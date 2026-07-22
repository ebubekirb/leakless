/**
 * Secret patterns, two kinds:
 *
 * 1. Structural — the token format itself is distinctive (AWS "AKIA…",
 *    GitHub "ghp_…"). Matching the shape is enough; no entropy gate.
 * 2. Contextual — the value has no distinctive prefix (AWS secret access
 *    key, generic `API_KEY="…"` assignments). These require both a
 *    secret-ish context AND a high-entropy value (`entropyGate: true`),
 *    because either signal alone would drown in false positives.
 *
 * All regexes carry the `g` flag (required by String.matchAll) and are
 * applied line by line so findings get accurate line numbers.
 */
export interface SecretPattern {
  id: string;
  description: string;
  regex: RegExp;
  /** Capture group index holding the secret value (default: whole match). */
  secretGroup?: number;
  /** Require Shannon entropy above config threshold on the secret value. */
  entropyGate?: boolean;
}

export const SECRET_PATTERNS: SecretPattern[] = [
  {
    id: "aws-access-key-id",
    description: "AWS Access Key ID",
    regex: /\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b/g,
  },
  {
    id: "aws-secret-access-key",
    description: "AWS Secret Access Key (context + entropy)",
    regex:
      /(?:aws|secret)[\w.-]{0,30}[:=]\s*["']?([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])/gi,
    secretGroup: 1,
    entropyGate: true,
  },
  {
    id: "github-token",
    description: "GitHub token",
    regex: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b/g,
  },
  {
    id: "gitlab-token",
    description: "GitLab personal access token",
    regex: /\bglpat-[A-Za-z0-9_-]{20,}\b/g,
  },
  {
    id: "stripe-live-key",
    description: "Stripe live API key",
    regex: /\b[sr]k_live_[A-Za-z0-9]{20,}\b/g,
  },
  {
    id: "gcp-api-key",
    description: "Google Cloud API key",
    regex: /\bAIza[0-9A-Za-z_-]{35}\b/g,
  },
  {
    id: "slack-token",
    description: "Slack token",
    regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
  },
  {
    id: "openai-api-key",
    description: "OpenAI API key",
    regex: /\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}\b|\bsk-[A-Za-z0-9]{48}\b/g,
  },
  {
    id: "anthropic-api-key",
    description: "Anthropic API key",
    regex: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g,
  },
  {
    id: "npm-token",
    description: "npm access token",
    regex: /\bnpm_[A-Za-z0-9]{36}\b/g,
  },
  {
    id: "private-key-block",
    description: "Private key block (PEM)",
    regex:
      /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/g,
  },
  {
    id: "jwt",
    description: "JSON Web Token",
    regex:
      /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
  },
  {
    id: "generic-high-entropy",
    description: "High-entropy value assigned to a secret-like name",
    regex:
      /(?:secret|token|passwd|password|api[_-]?key|apikey|auth|credential|private[_-]?key)[\w.-]{0,20}["']?\s*[:=]\s*["']([^"'\s]{16,})["']/gi,
    secretGroup: 1,
    entropyGate: true,
  },
];
