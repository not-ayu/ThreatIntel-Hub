const WINDOW_MS = 60_000;
const MAX_TRACKED_IPS = 10_000;

interface FailureWindow {
  count: number;
  expiresAt: number;
}

export function createLoginFailureLimiter(
  maxAttempts: number,
  now: () => number = Date.now,
) {
  const failures = new Map<string, FailureWindow>();

  function current(ip: string): FailureWindow | undefined {
    const entry = failures.get(ip);
    if (entry && entry.expiresAt <= now()) {
      failures.delete(ip);
      return undefined;
    }
    return entry;
  }

  return {
    isLimited(ip: string): boolean {
      return (current(ip)?.count ?? 0) >= maxAttempts;
    },
    recordFailure(ip: string): void {
      const entry = current(ip);
      if (entry) {
        entry.count += 1;
        return;
      }
      if (failures.size >= MAX_TRACKED_IPS) {
        const oldestIp = failures.keys().next().value;
        if (oldestIp !== undefined) failures.delete(oldestIp);
      }
      failures.set(ip, { count: 1, expiresAt: now() + WINDOW_MS });
    },
    reset(ip: string): void {
      failures.delete(ip);
    },
  };
}
