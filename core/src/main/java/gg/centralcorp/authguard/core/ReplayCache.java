package gg.centralcorp.authguard.core;

import java.util.Iterator;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Thread-safe replay protection cache storing {@code jti -> expiresAtEpochSec}.
 */
public final class ReplayCache {

    public static final int DEFAULT_PRUNE_THRESHOLD = 4096;

    private final ConcurrentHashMap<String, Long> seen = new ConcurrentHashMap<String, Long>();
    private final int pruneThreshold;

    public ReplayCache() {
        this(DEFAULT_PRUNE_THRESHOLD);
    }

    public ReplayCache(int pruneThreshold) {
        this.pruneThreshold = Math.max(16, pruneThreshold);
    }

    /**
     * Atomically records {@code jti} if it has not been consumed yet (or its prior entry expired).
     *
     * @return {@code true} if newly consumed, {@code false} if this {@code jti} is a replay
     */
    public boolean consumeIfNew(String jti, long expiresAtEpochSec, long nowEpochSec) {
        if (jti == null || jti.trim().isEmpty()) {
            return false;
        }
        String key = jti.trim();
        if (seen.size() >= pruneThreshold) {
            prune(nowEpochSec);
        }

        while (true) {
            Long existing = seen.putIfAbsent(key, Long.valueOf(expiresAtEpochSec));
            if (existing == null) {
                return true;
            }
            if (existing.longValue() < nowEpochSec) {
                if (seen.replace(key, existing, Long.valueOf(expiresAtEpochSec))) {
                    return true;
                }
                continue;
            }
            return false;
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

    public void clear() {
        seen.clear();
    }
}
