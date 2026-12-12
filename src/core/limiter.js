// Self-imposed rate limiting.
//
// A scanner that fires requests as fast as it can is indistinguishable from a
// small denial of service, and it gets the operator's IP blocked. Every request
// Mirsad makes goes through a limiter: a fixed minimum gap between request
// starts plus a cap on how many requests are in flight at once.

/**
 * @param {{requestsPerSecond?: number, concurrency?: number, sleepImpl?: (ms: number) => Promise<void>}} [options]
 */
export function createLimiter(options = {}) {
  const requestsPerSecond = Math.min(20, Math.max(0.2, Number(options.requestsPerSecond) || 2));
  const concurrency = Math.min(8, Math.max(1, Math.floor(Number(options.concurrency) || 2)));
  const gapMs = Math.ceil(1000 / requestsPerSecond);
  const sleep =
    options.sleepImpl ||
    ((ms) => new Promise((resolve) => setTimeout(resolve, ms)));

  let lastStart = 0;
  let active = 0;
  /** @type {(() => void)[]} */
  const waiting = [];
  /** @type {{requests: number, failures: number, skipped: number}} */
  const stats = { requests: 0, failures: 0, skipped: 0 };

  const release = () => {
    active -= 1;
    const next = waiting.shift();
    if (next) next();
  };

  /**
   * Run one unit of network work under the limiter.
   * @template T
   * @param {() => Promise<T>} task
   * @returns {Promise<T>}
   */
  async function run(task) {
    if (active >= concurrency) {
      await new Promise((resolve) => waiting.push(/** @type {() => void} */ (resolve)));
    }
    active += 1;
    try {
      const now = Date.now();
      const wait = lastStart + gapMs - now;
      if (wait > 0) await sleep(wait);
      lastStart = Date.now();
      stats.requests += 1;
      return await task();
    } catch (error) {
      stats.failures += 1;
      throw error;
    } finally {
      release();
    }
  }

  return { run, stats, requestsPerSecond, concurrency, gapMs };
}

export const __testing = { createLimiter };
