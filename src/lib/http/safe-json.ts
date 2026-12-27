export const DEFAULT_MAX_JSON_BODY_BYTES = 16 * 1024; // 16 KiB

export type SafeJsonResult =
  | { ok: true; data: unknown }
  | { ok: false; status: 400 | 413 | 415; code: string; message: string };

/**
 * Reads and parses a JSON request body with a strict byte limit before JSON.parse().
 * Prevents oversized body allocation DoS even when Content-Length is omitted or spoofed.
 */
export async function readBoundedJsonBody(
  request: Request,
  maxBytes: number = DEFAULT_MAX_JSON_BODY_BYTES
): Promise<SafeJsonResult> {
  const contentType = request.headers.get("content-type") ?? "";
  if (!contentType.toLowerCase().includes("application/json")) {
    return {
      ok: false,
      status: 415,
      code: "UNSUPPORTED_MEDIA_TYPE",
      message: "Content-Type must be application/json",
    };
  }

  const contentLengthHeader = request.headers.get("content-length");
  if (contentLengthHeader) {
    const declared = Number(contentLengthHeader);
    if (Number.isFinite(declared) && declared > maxBytes) {
      return {
        ok: false,
        status: 413,
        code: "PAYLOAD_TOO_LARGE",
        message: `Request body exceeds maximum size of ${maxBytes} bytes`,
      };
    }
  }

  if (!request.body) {
    return {
      ok: false,
      status: 400,
      code: "INVALID_JSON",
      message: "Request body is required",
    };
  }

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        await reader.cancel();
        return {
          ok: false,
          status: 413,
          code: "PAYLOAD_TOO_LARGE",
          message: `Request body exceeds maximum size of ${maxBytes} bytes`,
        };
      }
      chunks.push(value);
    }
  } catch {
    return {
      ok: false,
      status: 400,
      code: "INVALID_BODY",
      message: "Unable to read request body",
    };
  }

  const combined = Buffer.concat(chunks, totalBytes).toString("utf8");
  try {
    return { ok: true, data: JSON.parse(combined) as unknown };
  } catch {
    return {
      ok: false,
      status: 400,
      code: "INVALID_JSON",
      message: "Request body must be valid JSON",
    };
  }
}
