package gg.centralcorp.authguard.core;

import java.util.Iterator;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Thread-safe replay protection cache storing {@code jti -> expiresAtEpochSec}.
 */
public final class ReplayCache {

    public static final int DEFAULT_PRUNE_THRESHOLD = 4096;
    public static final int DEFAULT_MAX_ENTRIES = 65536;
    private static final long PRUNE_COOLDOWN_SEC = 5L;

    private final ConcurrentHashMap<String, Long> seen = new ConcurrentHashMap<String, Long>();
    private final int pruneThreshold;
    private final int maxEntries;
    private final AtomicLong lastPruneEpochSec = new AtomicLong(Long.MIN_VALUE);

    public ReplayCache() {
        this(DEFAULT_PRUNE_THRESHOLD, DEFAULT_MAX_ENTRIES);
    }

    public ReplayCache(int pruneThreshold) {
        this(pruneThreshold, Math.max(DEFAULT_MAX_ENTRIES, Math.max(16, pruneThreshold) * 4));
    }

    public ReplayCache(int pruneThreshold, int maxEntries) {
        this.pruneThreshold = Math.max(16, pruneThreshold);
        this.maxEntries = Math.max(this.pruneThreshold, maxEntries);
    }

    /**
     * Atomically records {@code jti} if it has not been consumed yet (or its prior entry expired).
     *
     * @return {@code true} if newly consumed, {@code false} if this {@code jti} is a replay or
     *         the cache is full at {@code maxEntries}
     */
    public boolean consumeIfNew(String jti, long expiresAtEpochSec, long nowEpochSec) {
        if (jti == null || jti.trim().isEmpty()) {
            return false;
        }
        String key = jti.trim();
        if (seen.size() >= pruneThreshold) {
            pruneWithCooldown(nowEpochSec);
        }

        while (true) {
            Long existing = seen.get(key);
            if (existing != null) {
                if (existing.longValue() < nowEpochSec) {
                    if (seen.replace(key, existing, Long.valueOf(expiresAtEpochSec))) {
                        return true;
                    }
                    continue;
                }
                return false;
            }

            if (seen.size() >= maxEntries) {
                pruneWithCooldown(nowEpochSec);
                if (seen.size() >= maxEntries) {
                    return false;
                }
            }

            Long prev = seen.putIfAbsent(key, Long.valueOf(expiresAtEpochSec));
            if (prev == null) {
                return true;
            }
            if (prev.longValue() < nowEpochSec) {
                if (seen.replace(key, prev, Long.valueOf(expiresAtEpochSec))) {
                    return true;
                }
                continue;
            }
            return false;
        }
    }

    private void pruneWithCooldown(long nowEpochSec) {
        long prev = lastPruneEpochSec.get();
        if (prev != Long.MIN_VALUE && nowEpochSec >= prev && (nowEpochSec - prev) < PRUNE_COOLDOWN_SEC) {
            return;
        }
        if (lastPruneEpochSec.compareAndSet(prev, nowEpochSec)) {
            prune(nowEpochSec);
        }
    }

    public int prune(long nowEpochSec) {
        int removed = 0;
        Iterator<Map.Entry<String, Long>> it = seen.entrySet().iterator();
        while (it.hasNext()) {
            Map.Entry<String, Long> entry = it.next();
            if (entry.getValue().longValue() < nowEpochSec) {
                if (seen.remove(entry.getKey(), entry.getValue())) {
                    removed++;
                }
            }
        }
        return removed;
    }

    public int size() {
        return seen.size();
    }

    public int getMaxEntries() {
        return maxEntries;
    }

    public void clear() {
        seen.clear();
        lastPruneEpochSec.set(Long.MIN_VALUE);
    }
}
