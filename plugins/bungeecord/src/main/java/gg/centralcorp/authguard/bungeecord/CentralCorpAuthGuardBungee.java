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
 * Universal BungeeCord / Waterfall plugin (1.7.10 through 26.x, Java 8+) for
 * CentralCorp Auth-Guard v1 ({@code cc-ag-v1}).
 *
 * <p>Automatically selects {@code cc_auth} for Minecraft 1.7.x-1.12.2 clients
 * (protocol &lt; 393) and {@code centralcorp:auth} for Minecraft 1.13+ clients (protocol &gt;= 393).
 */
public final class CentralCorpAuthGuardBungee extends Plugin implements Listener {

    /** Minecraft 1.13 protocol version (first version requiring namespaced plugin channels). */
    private static final int PROTOCOL_1_13 = 393;

    private final LegacyFreezeManager freezeManager = new LegacyFreezeManager();

    private ServerAuthVerifier verifier;
    private ExecutorService executor;
    private ScheduledTask timeoutTask;
    private boolean modernRegistered;
    private boolean legacyRegistered;

    @Override
    public void onEnable() {
        this.verifier = AdapterBootstrap.createVerifier(
                getDataFolder().toPath(),
                msg -> getLogger().info(msg),
                msg -> getLogger().warning(msg)
        );
        this.executor = AdapterBootstrap.createVerificationExecutor(4);

        this.modernRegistered = tryRegisterChannel(AuthProtocol.CHANNEL_MODERN);
        this.legacyRegistered = tryRegisterChannel(AuthProtocol.CHANNEL_LEGACY);
        getProxy().getPluginManager().registerListener(this, this);

        this.timeoutTask = getProxy().getScheduler().schedule(
                this,
                this::sweepTimedOutPlayers,
                1L,
                1L,
                TimeUnit.SECONDS
        );

        getLogger().info("[CentralCorp Auth-Guard] BungeeCord plugin enabled (modern="
                + modernRegistered + " [" + AuthProtocol.CHANNEL_MODERN + "]"
                + ", legacy=" + legacyRegistered + " [" + AuthProtocol.CHANNEL_LEGACY + "]"
                + ", mode=" + verifier.getConfig().getMode()
                + ", authTimeoutSeconds=" + verifier.getConfig().getAuthTimeoutSeconds() + ").");
    }

    @Override
    public void onDisable() {
        if (timeoutTask != null) {
            timeoutTask.cancel();
            timeoutTask = null;
        }
        if (modernRegistered) {
            try {
                getProxy().unregisterChannel(AuthProtocol.CHANNEL_MODERN);
            } catch (Exception ignored) {
                // Ignore
            }
        }
        if (legacyRegistered) {
            try {
                getProxy().unregisterChannel(AuthProtocol.CHANNEL_LEGACY);
            } catch (Exception ignored) {
                // Ignore
            }
        }
        freezeManager.clear();
        if (executor != null) {
            executor.shutdownNow();
        }
    }

    private boolean tryRegisterChannel(String channel) {
        try {
            getProxy().registerChannel(channel);
            return true;
        } catch (Exception e) {
            getLogger().warning("[CentralCorp Auth-Guard] Could not register channel '" + channel + "': " + e.getMessage());
            return false;
        }
    }

    private String channelForPlayer(ProxiedPlayer player) {
        int proto = PROTOCOL_1_13;
        try {
            if (player.getPendingConnection() != null) {
                proto = player.getPendingConnection().getVersion();
            }
        } catch (Exception ignored) {
            proto = PROTOCOL_1_13;
        }
        if (proto < PROTOCOL_1_13 && legacyRegistered) {
            return AuthProtocol.CHANNEL_LEGACY;
        }
        if (modernRegistered) {
            return AuthProtocol.CHANNEL_MODERN;
        }
        return AuthProtocol.CHANNEL_LEGACY;
    }

    private boolean isAuthChannel(String tag) {
        return AuthProtocol.CHANNEL_MODERN.equals(tag) || AuthProtocol.CHANNEL_LEGACY.equals(tag);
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
        final ProxiedPlayer player = event.getPlayer();
        final UUID uuid = player.getUniqueId();
        LegacyFreezeManager.PendingAuthState pending = freezeManager.getPending(uuid);
        if (pending == null) {
            return;
        }
        final String channel = channelForPlayer(player);
        AuthProtocol.Challenge challenge = pending.getChallenge();
        final byte[] challengeBytes = AuthProtocol.encodeChallenge(
                challenge.getNonceHex(),
                challenge.getServerId(),
                challenge.getMode()
        );
        getProxy().getScheduler().schedule(this, new Runnable() {
            @Override
            public void run() {
                if (!player.isConnected() || !freezeManager.isFrozen(uuid)) {
                    return;
                }
                player.sendData(channel, challengeBytes);
            }
        }, 500L, TimeUnit.MILLISECONDS);
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onServerConnect(ServerConnectEvent event) {
        ProxiedPlayer player = event.getPlayer();
        if (player == null || !freezeManager.isFrozen(player.getUniqueId())) {
            return;
        }
        // Allow initial backend join (player.getServer() == null); block switching while unauthenticated.
        if (player.getServer() != null) {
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
        final String tag = event.getTag();
        if (!isAuthChannel(tag)) {
            return;
        }
        if (!(event.getSender() instanceof ProxiedPlayer)) {
            return;
        }
        // Prevent clients from forwarding spoofed auth frames to backend servers even when not pending.
        event.setCancelled(true);

        final ProxiedPlayer player = (ProxiedPlayer) event.getSender();
        UUID uuid = player.getUniqueId();
        LegacyFreezeManager.PendingAuthState pending = freezeManager.getPending(uuid);
        if (pending == null || !pending.tryClaimSubmission()) {
            return;
        }

        AuthGuardConfig cfg = verifier.getConfig();
        final AuthProtocol.Response response;
        try {
            response = AuthProtocol.decodeResponse(event.getData());
        } catch (IllegalArgumentException e) {
            getLogger().warning("[CentralCorp Auth-Guard] Malformed response from '" + player.getName() + "': " + e.getMessage());
            finishVerification(player, tag, VerificationResult.deny("malformed_packet", cfg.formatKickMessage("malformed_packet", player.getName())));
            return;
        }

        final String username = player.getName();
        final String claimedUuid = uuid.toString();
        @SuppressWarnings("deprecation")
        final String playerIp = extractIp(player.getAddress());
        final AuthProtocol.Challenge challenge = pending.getChallenge();

        try {
            executor.execute(new Runnable() {
                @Override
                public void run() {
                    VerificationResult result = verifier.verifyResponse(challenge, username, claimedUuid, playerIp, response);
                    finishVerification(player, tag, result);
                }
            });
        } catch (java.util.concurrent.RejectedExecutionException e) {
            getLogger().warning("[CentralCorp Auth-Guard] Verification executor saturated; denying '" + username + "'.");
            finishVerification(player, tag, VerificationResult.deny("panel_unreachable", cfg.formatKickMessage("panel_unreachable", username)));
        }
    }

    @EventHandler
    public void onDisconnect(PlayerDisconnectEvent event) {
        if (event.getPlayer() != null) {
            freezeManager.remove(event.getPlayer().getUniqueId());
        }
    }

    private void finishVerification(ProxiedPlayer player, String channel, VerificationResult result) {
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
            player.sendData(channel, resultPacket);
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
            player.disconnect(new TextComponent(reason));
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
