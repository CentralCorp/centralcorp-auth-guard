package gg.centralcorp.authguard.bungeecord;

import gg.centralcorp.authguard.adapter.AdapterBootstrap;
import gg.centralcorp.authguard.core.AuthGuardConfig;
import gg.centralcorp.authguard.core.AuthProtocol;
import gg.centralcorp.authguard.core.LegacyFreezeManager;
import gg.centralcorp.authguard.core.ServerAuthVerifier;
import gg.centralcorp.authguard.core.VerificationResult;
import net.md_5.bungee.api.chat.TextComponent;
import net.md_5.bungee.api.connection.ProxiedPlayer;
import net.md_5.bungee.api.event.ChatEvent;
import net.md_5.bungee.api.event.PlayerDisconnectEvent;
import net.md_5.bungee.api.event.PluginMessageEvent;
import net.md_5.bungee.api.event.PostLoginEvent;
import net.md_5.bungee.api.event.ServerConnectEvent;
import net.md_5.bungee.api.event.ServerConnectedEvent;
import net.md_5.bungee.api.plugin.Listener;
import net.md_5.bungee.api.plugin.Plugin;
import net.md_5.bungee.api.scheduler.ScheduledTask;
import net.md_5.bungee.event.EventHandler;
import net.md_5.bungee.event.EventPriority;

import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * BungeeCord plugin for CentralCorp Auth-Guard v1 ({@code cc-ag-v1}).
 *
 * <p>Starts a {@link LegacyFreezeManager} pending session on {@link PostLoginEvent}, blocks chat,
 * commands, and non-initial server transfers while unauthenticated, sends {@code CHALLENGE} on
 * {@code centralcorp:auth} once the player enters a backend connection, verifies {@code RESPONSE}
 * asynchronously via {@link ServerAuthVerifier}, and disconnects on failure or timeout.
 */
public final class CentralCorpAuthGuardBungee extends Plugin implements Listener {

    private final LegacyFreezeManager freezeManager = new LegacyFreezeManager();

    private ServerAuthVerifier verifier;
    private ExecutorService executor;
    private ScheduledTask timeoutTask;

    @Override
    public void onEnable() {
        this.verifier = AdapterBootstrap.createVerifier(
                getDataFolder().toPath(),
                msg -> getLogger().info(msg),
                msg -> getLogger().warning(msg)
        );
        this.executor = AdapterBootstrap.createVerificationExecutor(4);

        getProxy().registerChannel(AuthProtocol.CHANNEL_MODERN);
        getProxy().getPluginManager().registerListener(this, this);

        this.timeoutTask = getProxy().getScheduler().schedule(
                this,
                this::sweepTimedOutPlayers,
                1L,
                1L,
                TimeUnit.SECONDS
        );

        getLogger().info("[CentralCorp Auth-Guard] BungeeCord plugin enabled on "
                + AuthProtocol.CHANNEL_MODERN
                + " (mode=" + verifier.getConfig().getMode()
                + ", authTimeoutSeconds=" + verifier.getConfig().getAuthTimeoutSeconds() + ").");
    }

    @Override
    public void onDisable() {
        if (timeoutTask != null) {
            timeoutTask.cancel();
            timeoutTask = null;
        }
        getProxy().unregisterChannel(AuthProtocol.CHANNEL_MODERN);
        freezeManager.clear();
        if (executor != null) {
            executor.shutdownNow();
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onPostLogin(PostLoginEvent event) {
        AuthGuardConfig cfg = verifier.getConfig();
        if (cfg.getMode() == AuthGuardConfig.Mode.OFF) {
            return;
        }
        ProxiedPlayer player = event.getPlayer();
        AuthProtocol.Challenge challenge = verifier.createChallenge();
        long timeoutMs = cfg.getAuthTimeoutSeconds() * 1000L;
        freezeManager.beginPending(player.getUniqueId(), player.getName(), challenge, timeoutMs, System.currentTimeMillis());
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onServerConnected(ServerConnectedEvent event) {
        ProxiedPlayer player = event.getPlayer();
        UUID uuid = player.getUniqueId();
        LegacyFreezeManager.PendingAuthState pending = freezeManager.getPending(uuid);
        if (pending == null) {
            return;
        }
        AuthProtocol.Challenge challenge = pending.getChallenge();
        byte[] challengeBytes = AuthProtocol.encodeChallenge(
                challenge.getNonceHex(),
                challenge.getServerId(),
                challenge.getMode()
        );
        getProxy().getScheduler().schedule(this, () -> {
            if (!player.isConnected() || !freezeManager.isFrozen(uuid)) {
                return;
            }
            player.sendData(AuthProtocol.CHANNEL_MODERN, challengeBytes);
        }, 500L, TimeUnit.MILLISECONDS);
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onServerConnect(ServerConnectEvent event) {
        ProxiedPlayer player = event.getPlayer();
        if (player == null || !freezeManager.isFrozen(player.getUniqueId())) {
            return;
        }
        // Allow initial backend join (required to deliver PLAY-state plugin messages); block switching.
        if (event.getReason() != ServerConnectEvent.Reason.JOIN_PROXY) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onChat(ChatEvent event) {
        if (!(event.getSender() instanceof ProxiedPlayer)) {
            return;
        }
        ProxiedPlayer player = (ProxiedPlayer) event.getSender();
        if (freezeManager.isFrozen(player.getUniqueId())) {
            event.setCancelled(true);
        }
    }

    @EventHandler
    public void onPluginMessage(PluginMessageEvent event) {
        if (!AuthProtocol.CHANNEL_MODERN.equals(event.getTag())) {
            return;
        }
        if (!(event.getSender() instanceof ProxiedPlayer)) {
            return;
        }
        ProxiedPlayer player = (ProxiedPlayer) event.getSender();
        UUID uuid = player.getUniqueId();
        LegacyFreezeManager.PendingAuthState pending = freezeManager.getPending(uuid);
        if (pending == null) {
            return;
        }

        // Prevent unauthenticated clients from forwarding spoofed auth frames to backend servers.
        event.setCancelled(true);

        AuthGuardConfig cfg = verifier.getConfig();
        AuthProtocol.Response response;
        try {
            response = AuthProtocol.decodeResponse(event.getData());
        } catch (IllegalArgumentException e) {
            getLogger().warning("[CentralCorp Auth-Guard] Malformed response from '" + player.getName() + "': " + e.getMessage());
            finishVerification(player, VerificationResult.deny("malformed_packet", cfg.formatKickMessage("malformed_packet", player.getName())));
            return;
        }

        final String username = player.getName();
        final String claimedUuid = uuid.toString();
        final String playerIp = extractIp(player.getSocketAddress());
        final AuthProtocol.Challenge challenge = pending.getChallenge();

        executor.execute(() -> {
            VerificationResult result = verifier.verifyResponse(challenge, username, claimedUuid, playerIp, response);
            finishVerification(player, result);
        });
    }

    @EventHandler
    public void onDisconnect(PlayerDisconnectEvent event) {
        if (event.getPlayer() != null) {
            freezeManager.remove(event.getPlayer().getUniqueId());
        }
    }

    private void finishVerification(ProxiedPlayer player, VerificationResult result) {
        UUID uuid = player.getUniqueId();
        if (!player.isConnected() || !freezeManager.isFrozen(uuid)) {
            return;
        }

        String wireMessage = result.isOk()
                ? result.getMessage()
                : AuthGuardConfig.ensureNonEmptyMessage(
                        result.getMessage(),
                        verifier.getConfig().formatKickMessage(result.getCode(), player.getName())
                );
        byte[] resultPacket = AuthProtocol.encodeResult(result.isOk(), result.getCode(), wireMessage);
        try {
            player.sendData(AuthProtocol.CHANNEL_MODERN, resultPacket);
        } catch (Exception ignored) {
            // Connection may already be closing
        }

        if (result.isOk()) {
            freezeManager.markAuthenticated(uuid);
            getLogger().info("[CentralCorp Auth-Guard] Verified '" + player.getName()
                    + "' (code=" + result.getCode() + ", offline=" + result.isOfflineVerified() + ").");
        } else {
            freezeManager.remove(uuid);
            safeDisconnect(player, result.getCode(), wireMessage);
        }
    }

    private void sweepTimedOutPlayers() {
        AuthGuardConfig cfg = verifier.getConfig();
        List<UUID> expired = freezeManager.findTimedOut(System.currentTimeMillis());
        for (UUID uuid : expired) {
            ProxiedPlayer player = getProxy().getPlayer(uuid);
            if (player == null || !player.isConnected()) {
                freezeManager.remove(uuid);
                continue;
            }
            if (cfg.getMode() == AuthGuardConfig.Mode.PERMISSIVE) {
                freezeManager.markAuthenticated(uuid);
                getLogger().info("[CentralCorp Auth-Guard] Allowing '" + player.getName()
                        + "' after auth timeout (PERMISSIVE).");
                continue;
            }
            freezeManager.remove(uuid);
            safeDisconnect(player, "missing_ticket_timeout", cfg.formatKickMessage("missing_ticket_timeout", player.getName()));
        }
    }

    private void safeDisconnect(ProxiedPlayer player, String code, String rawReason) {
        String reason = AuthGuardConfig.ensureNonEmptyMessage(
                rawReason,
                verifier.getConfig().formatKickMessage(code, player.getName())
        );
        getLogger().warning("[CentralCorp Auth-Guard] Denied '" + player.getName()
                + "' (code=" + code + ", reason='" + reason + "').");
        if (player.isConnected()) {
            player.disconnect(TextComponent.fromLegacyText(reason));
        }
    }

    private static String extractIp(SocketAddress addr) {
        if (addr instanceof InetSocketAddress) {
            InetSocketAddress inet = (InetSocketAddress) addr;
            if (inet.getAddress() != null) {
                return inet.getAddress().getHostAddress();
            }
        }
        return null;
    }
}
