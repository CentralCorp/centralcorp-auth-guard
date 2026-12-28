package gg.centralcorp.authguard.core;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Properties;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

public class LegacyFreezeManagerTest {

    @Test
    void testFreezeUnfreezeAndPendingState() {
        LegacyFreezeManager manager = new LegacyFreezeManager();
        UUID player = UUID.randomUUID();
        AuthProtocol.Challenge ch = new AuthProtocol.Challenge("nonce-1", "survival", "strict");

        assertFalse(manager.isFrozen(player));
        assertFalse(manager.isAuthenticated(player));
        assertNull(manager.getPending(player));

        LegacyFreezeManager.PendingAuthState state = manager.beginPending(player, "Riptiaz", ch, 8000L, 1000L);
        assertTrue(manager.isFrozen(player));
        assertFalse(manager.isAuthenticated(player));
        assertEquals(1, manager.getPendingCount());
        assertEquals(0, manager.getAuthenticatedCount());
        assertSame(ch, state.getChallenge());
        assertEquals("Riptiaz", state.getUsername());
        assertEquals(1000L, state.getStartedAtMs());
        assertEquals(9000L, state.getDeadlineMs());
        assertFalse(state.isExpired(8999L));
        assertTrue(state.isExpired(9000L));
        assertSame(state, manager.getPending(player));

        assertTrue(manager.markAuthenticated(player));
        assertFalse(manager.isFrozen(player));
        assertTrue(manager.isAuthenticated(player));
        assertNull(manager.getPending(player));
        assertEquals(0, manager.getPendingCount());
        assertEquals(1, manager.getAuthenticatedCount());

        // Second markAuthenticated returns false because player is no longer pending
        assertFalse(manager.markAuthenticated(player));
    }

    @Test
    void testReLoginClearsPreviousAuthentication() {
        LegacyFreezeManager manager = new LegacyFreezeManager();
        UUID player = UUID.randomUUID();
        AuthProtocol.Challenge ch1 = new AuthProtocol.Challenge("nonce-1", "lobby", "strict");
        AuthProtocol.Challenge ch2 = new AuthProtocol.Challenge("nonce-2", "lobby", "strict");

        manager.beginPending(player, "Alice", ch1, 5000L, 100L);
        assertTrue(manager.markAuthenticated(player));
        assertTrue(manager.isAuthenticated(player));

        // Re-login puts player back into frozen state
        manager.beginPending(player, "Alice", ch2, 5000L, 200L);
        assertTrue(manager.isFrozen(player));
        assertFalse(manager.isAuthenticated(player));
        assertEquals("nonce-2", manager.getPending(player).getChallenge().getNonceHex());
    }

    @Test
    void testFindTimedOutAndDisconnectCleanup() {
        LegacyFreezeManager manager = new LegacyFreezeManager();
        UUID p1 = UUID.randomUUID();
        UUID p2 = UUID.randomUUID();
        UUID p3 = UUID.randomUUID();

        AuthProtocol.Challenge ch = new AuthProtocol.Challenge("n", "srv", "strict");
        manager.beginPending(p1, "Early", ch, 2000L, 1000L);   // deadline 3000
        manager.beginPending(p2, "Exact", ch, 3000L, 1000L);   // deadline 4000
        manager.beginPending(p3, "Later", ch, 8000L, 1000L);   // deadline 9000

        assertTrue(manager.findTimedOut(2999L).isEmpty());

        List<UUID> at3000 = manager.findTimedOut(3000L);
        assertEquals(1, at3000.size());
        assertTrue(at3000.contains(p1));

        List<UUID> at4000 = manager.findTimedOut(4000L);
        assertEquals(2, at4000.size());
        assertTrue(at4000.contains(p1));
        assertTrue(at4000.contains(p2));
        assertFalse(at4000.contains(p3));

        // Disconnecting p1 cleans up pending entry
        LegacyFreezeManager.PendingAuthState removed = manager.remove(p1);
        assertNotNull(removed);
        assertEquals("Early", removed.getUsername());
        assertFalse(manager.isFrozen(p1));
        assertEquals(1, manager.findTimedOut(4000L).size());

        // Authenticating p2 removes it from timeout candidates
        assertTrue(manager.markAuthenticated(p2));
        assertTrue(manager.findTimedOut(5000L).isEmpty());
        assertTrue(manager.isAuthenticated(p2));

        // Disconnecting authenticated player clears authenticated state
        assertNull(manager.remove(p2));
        assertFalse(manager.isAuthenticated(p2));

        // clear() wipes remaining entries
        manager.clear();
        assertEquals(0, manager.getPendingCount());
        assertEquals(0, manager.getAuthenticatedCount());
        assertFalse(manager.isFrozen(p3));
    }

    @Test
    void testNullAndOverflowSafety() {
        LegacyFreezeManager manager = new LegacyFreezeManager();
        AuthProtocol.Challenge ch = new AuthProtocol.Challenge("n", "srv", "strict");

        assertThrows(IllegalArgumentException.class, () -> manager.beginPending(null, "u", ch, 1000L, 0L));
        assertThrows(IllegalArgumentException.class, () -> manager.beginPending(UUID.randomUUID(), "u", null, 1000L, 0L));

        assertFalse(manager.isFrozen(null));
        assertFalse(manager.isAuthenticated(null));
        assertFalse(manager.markAuthenticated(null));
        assertNull(manager.remove(null));
        assertNull(manager.getPending(null));

        UUID player = UUID.randomUUID();
        LegacyFreezeManager.PendingAuthState overflow = manager.beginPending(player, null, ch, Long.MAX_VALUE, 100L);
        assertEquals(Long.MAX_VALUE, overflow.getDeadlineMs());
        assertEquals("", overflow.getUsername());
        assertFalse(overflow.isExpired(Long.MAX_VALUE - 1L));
    }

    @Test
    void testConcurrentAccessConsistency() throws Exception {
        final LegacyFreezeManager manager = new LegacyFreezeManager();
        final int players = 200;
        final List<UUID> uuids = new ArrayList<UUID>(players);
        for (int i = 0; i < players; i++) {
            uuids.add(UUID.randomUUID());
        }

        final ExecutorService pool = Executors.newFixedThreadPool(8);
        final CountDownLatch start = new CountDownLatch(1);
        final AtomicInteger authWon = new AtomicInteger(0);
        List<Future<?>> futures = new ArrayList<Future<?>>();

        try {
            for (int i = 0; i < players; i++) {
                final UUID id = uuids.get(i);
                final int idx = i;
                futures.add(pool.submit(() -> {
                    try {
                        start.await();
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        return;
                    }
                    AuthProtocol.Challenge ch = new AuthProtocol.Challenge("nonce-" + idx, "srv", "strict");
                    manager.beginPending(id, "Player" + idx, ch, 5000L, 1000L);
                    if (idx % 2 == 0) {
                        if (manager.markAuthenticated(id)) {
                            authWon.incrementAndGet();
                        }
                    } else {
                        manager.findTimedOut(10000L);
                        manager.remove(id);
                    }
                }));
            }

            start.countDown();
            for (Future<?> f : futures) {
                f.get(10, TimeUnit.SECONDS);
            }

            assertEquals(players / 2, authWon.get());
            assertEquals(0, manager.getPendingCount());
            assertEquals(players / 2, manager.getAuthenticatedCount());

            // Race markAuthenticated on a single player across 16 threads: exactly one must win
            final UUID contested = UUID.randomUUID();
            manager.clear();
            manager.beginPending(contested, "Racer", new AuthProtocol.Challenge("n", "s", "strict"), 5000L, 0L);
            final CountDownLatch raceStart = new CountDownLatch(1);
            final AtomicInteger winners = new AtomicInteger(0);
            List<Future<?>> racers = new ArrayList<Future<?>>();
            for (int t = 0; t < 16; t++) {
                racers.add(pool.submit(() -> {
                    try {
                        raceStart.await();
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        return;
                    }
                    if (manager.markAuthenticated(contested)) {
                        winners.incrementAndGet();
                    }
                }));
            }
            raceStart.countDown();
            for (Future<?> f : racers) {
                f.get(10, TimeUnit.SECONDS);
            }
            assertEquals(1, winners.get());
            assertFalse(manager.isFrozen(contested));
            assertTrue(manager.isAuthenticated(contested));
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void testAuthTimeoutSecondsConfig() {
        assertEquals(8, AuthGuardConfig.defaults().getAuthTimeoutSeconds());

        Properties p = new Properties();
        p.setProperty("auth_timeout_seconds", "15");
        assertEquals(15, AuthGuardConfig.fromProperties(p).getAuthTimeoutSeconds());

        p.setProperty("auth_timeout_seconds", "0");
        assertEquals(1, AuthGuardConfig.fromProperties(p).getAuthTimeoutSeconds());

        AuthGuardConfig fromJson = AuthGuardConfig.fromJson("{\"auth_timeout_seconds\":12}");
        assertEquals(12, fromJson.getAuthTimeoutSeconds());
    }
}
