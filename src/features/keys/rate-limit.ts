interface Bucket {
  timestamps: number[];
}

export interface RateLimitDecision {
  allowed: boolean;
  retryAfterSeconds: number;
}

/**
 * Bounded in-memory sliding-window rate limiter for single-instance protection.
 * WARNING: In-memory state is NOT shared across processes or serverless instances
 * and is NOT suitable for multi-instance production deployment. Multi-instance
 * deployments must enforce throttling via a shared store (e.g., Redis/Upstash).
 */
export class SlidingWindowRateLimiter {
  private readonly buckets = new Map<string, Bucket>();
  private readonly maxKeys: number;
  private readonly evictOldestWhenFull: boolean;

  constructor(
    maxKeys: number = 10_000,
    options?: { evictOldestWhenFull?: boolean }
  ) {
    this.maxKeys = maxKeys;
    this.evictOldestWhenFull = options?.evictOldestWhenFull ?? false;
  }

  get size(): number {
    return this.buckets.size;
  }

  check(
    key: string,
    limit: number,
    windowMs: number,
    nowMs: number = Date.now()
  ): RateLimitDecision {
    const existing = this.buckets.get(key);
    if (!existing && this.buckets.size >= this.maxKeys) {
      this.prune(windowMs, nowMs);
      if (this.buckets.size >= this.maxKeys) {
        if (this.evictOldestWhenFull) {
          // Prefer evicting oldest resource bucket over denying unrelated users
          while (this.buckets.size >= this.maxKeys) {
            const oldestKey = this.buckets.keys().next().value;
            if (oldestKey === undefined) break;
            this.buckets.delete(oldestKey);
          }
        } else {
          // Global limiter fails closed when genuinely exhausted
          return {
            allowed: false,
            retryAfterSeconds: Math.max(1, Math.ceil(windowMs / 1000)),
          };
        }
      }
    }

    const cutoff = nowMs - windowMs;
    const recent = existing
      ? existing.timestamps.filter((ts) => ts > cutoff)
      : [];

    if (recent.length >= limit) {
      const oldest = recent[0] ?? nowMs;
      const retryAfterSeconds = Math.max(
        1,
        Math.ceil((oldest + windowMs - nowMs) / 1000)
      );
      this.buckets.set(key, { timestamps: recent });
      return { allowed: false, retryAfterSeconds };
    }

    recent.push(nowMs);
    this.buckets.set(key, { timestamps: recent });
    return { allowed: true, retryAfterSeconds: 0 };
  }

  reset(): void {
    this.buckets.clear();
  }

  private prune(windowMs: number, nowMs: number): void {
    const cutoff = nowMs - windowMs;
    for (const [k, bucket] of this.buckets) {
      const alive = bucket.timestamps.filter((ts) => ts > cutoff);
      if (alive.length === 0) {
        this.buckets.delete(k);
      } else {
        bucket.timestamps = alive;
      }
    }
  }
}

export const KEY_RATE_LIMIT_WINDOW_MS = 60_000;
export const KEY_REG_USER_GLOBAL_LIMIT = 20;
export const KEY_REG_RESOURCE_LIMIT = 10;
export const KEY_POP_USER_GLOBAL_LIMIT = 30;
export const KEY_POP_RESOURCE_LIMIT = 15;

export interface KeyRateLimiterPair {
  global: SlidingWindowRateLimiter;
  resource: SlidingWindowRateLimiter;
}

// Separate capacities prevent per-resource churn from ever starving global per-user limits.
export const keyGlobalRateLimiter = new SlidingWindowRateLimiter(10_000, {
  evictOldestWhenFull: false,
});
export const keyResourceRateLimiter = new SlidingWindowRateLimiter(20_000, {
  evictOldestWhenFull: true,
});

/**
 * Enforces a global per-verified-user bucket BEFORE the per-resource bucket so
 * rotating agentId/keyId values cannot bypass throttling or starve unrelated users.
 */
export function checkKeyEndpointRateLimit(
  params: {
    kind: "register" | "verify";
    userId: string;
    resourceId: string;
    nowMs?: number;
  },
  limiters: KeyRateLimiterPair = {
    global: keyGlobalRateLimiter,
    resource: keyResourceRateLimiter,
  }
): RateLimitDecision {
  const globalKey =
    params.kind === "register"
      ? `key_reg_global:${params.userId}`
      : `key_pop_global:${params.userId}`;
  const globalLimit =
    params.kind === "register"
      ? KEY_REG_USER_GLOBAL_LIMIT
      : KEY_POP_USER_GLOBAL_LIMIT;

  const globalDecision = limiters.global.check(
    globalKey,
    globalLimit,
    KEY_RATE_LIMIT_WINDOW_MS,
    params.nowMs
  );
  if (!globalDecision.allowed) {
    return globalDecision;
  }

  const resourceKey =
    params.kind === "register"
      ? `key_reg:${params.userId}:${params.resourceId}`
      : `key_pop:${params.userId}:${params.resourceId}`;
  const resourceLimit =
    params.kind === "register"
      ? KEY_REG_RESOURCE_LIMIT
      : KEY_POP_RESOURCE_LIMIT;

  return limiters.resource.check(
    resourceKey,
    resourceLimit,
    KEY_RATE_LIMIT_WINDOW_MS,
    params.nowMs
  );
}
