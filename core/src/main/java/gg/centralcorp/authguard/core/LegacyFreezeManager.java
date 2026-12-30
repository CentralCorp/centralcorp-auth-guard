package gg.centralcorp.authguard.core;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Thread-safe pure Java 8 state tracker for post-login ("freeze while authenticating") adapters
 * such as Paper, BungeeCord, Forge 1.7.10, and Forge 1.12.2.
 *
 * <p>Players remain frozen from joining until {@link #markAuthenticated(UUID)} is called after
 * cryptographic verification succeeds, or until they are disconnected on failure/timeout.
 */
public final class LegacyFreezeManager {

    private final ConcurrentHashMap<UUID, PendingAuthState> pending = new ConcurrentHashMap<UUID, PendingAuthState>();
    private final Set<UUID> authenticated = ConcurrentHashMap.newKeySet();

    /**
     * Marks a player as pending authentication and freezes them until verified or timed out.
     * Any previous authenticated session entry for the same UUID is cleared defensively.
     */
    public PendingAuthState beginPending(
            UUID uuid,
            String username,
            AuthProtocol.Challenge challenge,
            long timeoutMs,
            long nowMs
    ) {
        if (uuid == null) {
            throw new IllegalArgumentException("uuid must not be null");
        }
        if (challenge == null) {
            throw new IllegalArgumentException("challenge must not be null");
        }
        long safeTimeout = Math.max(0L, timeoutMs);
        long deadlineMs = (nowMs >= 0L && safeTimeout > Long.MAX_VALUE - nowMs)
                ? Long.MAX_VALUE
                : nowMs + safeTimeout;
        PendingAuthState state = new PendingAuthState(challenge, deadlineMs, username, nowMs);
        authenticated.remove(uuid);
        pending.put(uuid, state);
        return state;
    }

    /**
     * Atomically claims the right to submit an authentication response for the player's active
     * pending challenge. Returns {@code true} only for the first caller.
     */
    public boolean tryClaimSubmission(UUID uuid) {
        if (uuid == null) {
            return false;
        }
        PendingAuthState state = pending.get(uuid);
        return state != null && state.tryClaimSubmission();
    }

    /**
     * Returns {@code true} while the player is awaiting authentication and has not been verified.
     */
    public boolean isFrozen(UUID uuid) {
        if (uuid == null) {
            return false;
        }
        return pending.containsKey(uuid);
    }

    /**
     * Returns {@code true} if the player completed authentication in the current session.
     */
    public boolean isAuthenticated(UUID uuid) {
        if (uuid == null) {
            return false;
        }
        return authenticated.contains(uuid);
    }

    /**
     * Marks the player as authenticated, removing them from the pending freeze map.
     *
     * @return {@code true} if the player had an active pending state that was transitioned
     */
    public boolean markAuthenticated(UUID uuid) {
        if (uuid == null) {
            return false;
        }
        PendingAuthState removed = pending.remove(uuid);
        if (removed != null) {
            authenticated.add(uuid);
            return true;
        }
        return false;
    }

    /**
     * Cleans up all state for a disconnected player (both pending and authenticated).
     */
    public PendingAuthState remove(UUID uuid) {
        if (uuid == null) {
            return null;
        }
        authenticated.remove(uuid);
        return pending.remove(uuid);
    }

    /**
     * Returns the active pending authentication state for the player, or {@code null} if none.
     */
    public PendingAuthState getPending(UUID uuid) {
        if (uuid == null) {
            return null;
        }
        return pending.get(uuid);
    }

    /**
     * Returns UUIDs of all pending players whose authentication deadline has passed at {@code nowMs}.
     * Does not remove entries so callers can kick players cleanly and call {@link #remove(UUID)}.
     */
    public List<UUID> findTimedOut(long nowMs) {
        List<UUID> expired = new ArrayList<UUID>();
        for (Map.Entry<UUID, PendingAuthState> entry : pending.entrySet()) {
            PendingAuthState state = entry.getValue();
            if (state != null && state.isExpired(nowMs)) {
                expired.add(entry.getKey());
            }
        }
        return expired;
    }

    /**
     * Returns the number of currently frozen pending players.
     */
    public int getPendingCount() {
        return pending.size();
    }

    /**
     * Returns the number of currently tracked authenticated players.
     */
    public int getAuthenticatedCount() {
        return authenticated.size();
    }

    /**
     * Clears all pending and authenticated entries (for plugin/server shutdown).
     */
    public void clear() {
        pending.clear();
        authenticated.clear();
    }

    /**
     * Immutable state associated with a player awaiting Auth-Guard verification.
     */
    public static final class PendingAuthState {
        private final AuthProtocol.Challenge challenge;
        private final long deadlineMs;
        private final String username;
        private final long startedAtMs;
        private final AtomicBoolean submissionClaimed = new AtomicBoolean(false);

        public PendingAuthState(AuthProtocol.Challenge challenge, long deadlineMs, String username, long startedAtMs) {
            if (challenge == null) {
                throw new IllegalArgumentException("challenge must not be null");
            }
            this.challenge = challenge;
            this.deadlineMs = deadlineMs;
            this.username = username != null ? username : "";
            this.startedAtMs = startedAtMs;
        }

        public AuthProtocol.Challenge getChallenge() {
            return challenge;
        }

        public long getDeadlineMs() {
            return deadlineMs;
        }

        public String getUsername() {
            return username;
        }

        public long getStartedAtMs() {
            return startedAtMs;
        }

        public boolean isExpired(long nowMs) {
            return nowMs >= deadlineMs;
        }

        /**
         * Atomically marks this pending authentication challenge as having received a response.
         *
         * @return {@code true} only for the first submission
         */
        public boolean tryClaimSubmission() {
            return submissionClaimed.compareAndSet(false, true);
        }
    }
}
