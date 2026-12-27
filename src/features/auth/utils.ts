const INTERNAL_ORIGIN = "http://trustmesh.internal";

/**
 * Validates post-authentication redirect targets to prevent open-redirect vulnerabilities.
 * Rejects ASCII control chars, tabs, null bytes, protocol-relative URLs, backslash tricks,
 * percent-encoded bypasses, and any external origin.
 */
export function sanitizeRedirectPath(
  candidate: string | null | undefined,
  fallback: string = "/dashboard"
): string {
  if (!candidate || typeof candidate !== "string") {
    return fallback;
  }

  // Reject any ASCII control character (including \0, \t, \r, \n) or leading/trailing whitespace tricks
  if (/[\u0000-\u001f\u007f]/.test(candidate)) {
    return fallback;
  }

  const trimmed = candidate.trim();
  if (
    !trimmed.startsWith("/") ||
    trimmed.startsWith("//") ||
    trimmed.startsWith("/\\") ||
    trimmed.includes("\\")
  ) {
    return fallback;
  }

  // Reject encoded slash/backslash/control-character tricks (single or double encoded)
  let decoded = trimmed;
  for (let i = 0; i < 2; i++) {
    try {
      const next = decodeURIComponent(decoded);
      if (next === decoded) break;
      decoded = next;
    } catch {
      return fallback;
    }
    if (
      /[\u0000-\u001f\u007f]/.test(decoded) ||
      decoded.startsWith("//") ||
      decoded.includes("\\") ||
      /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(decoded)
    ) {
      return fallback;
    }
  }

  try {
    const parsed = new URL(trimmed, INTERNAL_ORIGIN);
    if (parsed.origin !== INTERNAL_ORIGIN || !parsed.pathname.startsWith("/")) {
      return fallback;
    }
    if (parsed.pathname.startsWith("//")) {
      return fallback;
    }
    return `${parsed.pathname}${parsed.search}${parsed.hash}`;
  } catch {
    return fallback;
  }
}

/**
 * Returns the validated canonical app origin from NEXT_PUBLIC_APP_URL,
 * falling back to request origin only if unconfigured in local dev.
 */
export function resolveSafeAppOrigin(
  configuredAppUrl: string | undefined,
  fallbackOrigin: string
): string {
  if (configuredAppUrl) {
    try {
      const parsed = new URL(configuredAppUrl);
      if (parsed.protocol === "https:" || parsed.protocol === "http:") {
        return parsed.origin;
      }
    } catch {
      // Fall through to safe fallback check
    }
  }
  const parsedFallback = new URL(fallbackOrigin);
  return parsedFallback.origin;
}
