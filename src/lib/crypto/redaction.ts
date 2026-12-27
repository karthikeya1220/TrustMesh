const SECRET_PATTERNS: RegExp[] = [
  /sk-or-v1-[A-Za-z0-9_-]{12,}/g,
  /eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g,
  /sb_secret_[A-Za-z0-9_-]{8,}/g,
  /Bearer\s+[A-Za-z0-9._-]+/gi,
];

/**
 * Formats a SHA-256 hex fingerprint for concise display without implying secret exposure.
 */
export function formatKeyFingerprint(fingerprintHex: string): string {
  const normalized = fingerprintHex.trim().toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(normalized)) {
    throw new Error("Invalid SHA-256 key fingerprint format");
  }
  return `${normalized.slice(0, 8)}:${normalized.slice(8, 16)}:${normalized.slice(56, 64)}`;
}

/**
 * Redacts common bearer tokens, OpenRouter keys, JWTs, and Supabase secret keys from logs or errors.
 */
export function redactSensitiveText(input: string): string {
  return SECRET_PATTERNS.reduce(
    (output, pattern) => output.replace(pattern, "[REDACTED]"),
    input
  );
}
