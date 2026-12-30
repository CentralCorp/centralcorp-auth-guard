package gg.centralcorp.authguard.velocity;

import com.google.inject.Inject;
import com.velocitypowered.api.event.Continuation;
import com.velocitypowered.api.event.PostOrder;
import com.velocitypowered.api.event.Subscribe;
import com.velocitypowered.api.event.connection.DisconnectEvent;
import com.velocitypowered.api.event.connection.PreLoginEvent;
import com.velocitypowered.api.event.player.GameProfileRequestEvent;
import com.velocitypowered.api.event.proxy.ProxyInitializeEvent;
import com.velocitypowered.api.event.proxy.ProxyShutdownEvent;
import com.velocitypowered.api.plugin.Plugin;
import com.velocitypowered.api.plugin.annotation.DataDirectory;
import com.velocitypowered.api.proxy.InboundConnection;
import com.velocitypowered.api.proxy.LoginPhaseConnection;
import com.velocitypowered.api.proxy.ProxyServer;
import com.velocitypowered.api.proxy.messages.MinecraftChannelIdentifier;
import com.velocitypowered.api.util.GameProfile;
import gg.centralcorp.authguard.adapter.AdapterBootstrap;
import gg.centralcorp.authguard.core.AuthGuardConfig;
import gg.centralcorp.authguard.core.AuthProtocol;
import gg.centralcorp.authguard.core.ServerAuthVerifier;
import gg.centralcorp.authguard.core.VerificationResult;
import net.kyori.adventure.text.Component;
import org.slf4j.Logger;

import java.net.InetSocketAddress;
import java.nio.file.Path;
import java.util.Collections;
import java.util.Map;
import java.util.UUID;
import java.util.WeakHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Velocity 3.3+ LOGIN-phase plugin for CentralCorp Auth-Guard v1 ({@code cc-ag-v1}).
 *
 * <p>Uses Velocity's native {@link PreLoginEvent} with {@link Continuation} and
 * {@link LoginPhaseConnection#sendLoginPluginMessage} on channel {@code centralcorp:auth},
 * verifying tickets asynchronously on {@link AdapterBootstrap}'s daemon thread pool before
 * {@link GameProfileRequestEvent} or any backend server connection occurs.
 *
 * <p>When the proxy operates in offline mode ({@code online-mode=false}), the verified canonical
 * UUID and username from the {@code ccag1} ticket are applied to the {@link GameProfile} during
 * {@link GameProfileRequestEvent}.
 */
@Plugin(
        id = "centralcorp-auth-guard",
        name = "CentralCorp Auth-Guard",
        version = "27.1.0",
        description = "Pre-login cryptographic authentication (cc-ag-v1) for Velocity proxies",
        authors = {"CentralCorp"},
        url = "https://github.com/CentralCorp/centralcorp-auth-guard"
)
public final class CentralCorpAuthGuardVelocity {

    public static final MinecraftChannelIdentifier CHANNEL =
            MinecraftChannelIdentifier.from(AuthProtocol.CHANNEL_MODERN);

    private final ProxyServer server;
    private final Logger logger;
    private final Path dataDirectory;

    private final Map<InboundConnection, VerificationResult> verifiedConnections =
            Collections.synchronizedMap(new WeakHashMap<InboundConnection, VerificationResult>());

    private ServerAuthVerifier verifier;
    private ExecutorService executor;

    @Inject
    public CentralCorpAuthGuardVelocity(ProxyServer server, Logger logger, @DataDirectory Path dataDirectory) {
        this.server = server;
        this.logger = logger;
        this.dataDirectory = dataDirectory;
    }

    @Subscribe
    public void onProxyInitialize(ProxyInitializeEvent event) {
        this.verifier = AdapterBootstrap.createVerifier(dataDirectory, logger::info, logger::warn);
        this.executor = AdapterBootstrap.createVerificationExecutor(4);
        this.server.getChannelRegistrar().register(CHANNEL);
        logger.info("[CentralCorp Auth-Guard] Velocity plugin initialized on {} (mode={}).",
                AuthProtocol.CHANNEL_MODERN, verifier.getConfig().getMode());
    }

    @Subscribe
    public void onProxyShutdown(ProxyShutdownEvent event) {
        verifiedConnections.clear();
        if (executor != null) {
            executor.shutdownNow();
        }
    }

    @Subscribe(order = PostOrder.FIRST)
    public void onPreLogin(PreLoginEvent event, Continuation continuation) {
        if (verifier == null || executor == null) {
            continuation.resume();
            return;
        }
        AuthGuardConfig cfg = verifier.getConfig();
        if (cfg.getMode() == AuthGuardConfig.Mode.OFF) {
            continuation.resume();
            return;
        }

        InboundConnection inbound = event.getConnection();
        if (!(inbound instanceof LoginPhaseConnection)) {
            if (cfg.getMode() == AuthGuardConfig.Mode.PERMISSIVE) {
                continuation.resume();
                return;
            }
            denyLogin(event, cfg, event.getUsername(), "missing_ticket", cfg.formatKickMessage("missing_ticket", event.getUsername()));
            continuation.resume();
            return;
        }

        LoginPhaseConnection loginConn = (LoginPhaseConnection) inbound;
        String username = event.getUsername() != null ? event.getUsername() : "";
        UUID rawUuid = event.getUniqueId();
        String claimedUuid = rawUuid != null ? rawUuid.toString() : null;
        String playerIp = extractIp(loginConn.getRemoteAddress());

        AuthProtocol.Challenge challenge = verifier.createChallenge();
        byte[] challengeBytes = AuthProtocol.encodeChallenge(
                challenge.getNonceHex(),
                challenge.getServerId(),
                challenge.getMode()
        );

        AtomicBoolean resumed = new AtomicBoolean(false);
        try {
            loginConn.sendLoginPluginMessage(CHANNEL, challengeBytes, responseBytes -> {
                if (!resumed.compareAndSet(false, true)) {
                    return;
                }
                executor.execute(() -> {
                    try {
                        handleLoginResponse(event, loginConn, cfg, challenge, username, claimedUuid, playerIp, responseBytes);
                    } finally {
                        continuation.resume();
                    }
                });
            });
        } catch (Throwable t) {
            if (resumed.compareAndSet(false, true)) {
                logger.warn("[CentralCorp Auth-Guard] Failed to send login challenge to '{}': {}", username, t.getMessage());
                if (cfg.getMode() != AuthGuardConfig.Mode.PERMISSIVE) {
                    denyLogin(event, cfg, username, "missing_ticket", cfg.formatKickMessage("missing_ticket", username));
                }
                continuation.resume();
            }
        }
    }

    private void handleLoginResponse(
            PreLoginEvent event,
            LoginPhaseConnection loginConn,
            AuthGuardConfig cfg,
            AuthProtocol.Challenge challenge,
            String username,
            String claimedUuid,
            String playerIp,
            byte[] responseBytes
    ) {
        if (responseBytes == null || responseBytes.length == 0) {
            if (cfg.getMode() == AuthGuardConfig.Mode.PERMISSIVE) {
                logger.info("[CentralCorp Auth-Guard] Allowing '{}' without Auth-Guard ticket (PERMISSIVE).", username);
                return;
            }
            denyLogin(event, cfg, username, "missing_ticket", cfg.formatKickMessage("missing_ticket", username));
            return;
        }

        AuthProtocol.Response response;
        try {
            response = AuthProtocol.decodeResponse(responseBytes);
        } catch (IllegalArgumentException e) {
            logger.warn("[CentralCorp Auth-Guard] Malformed response from '{}': {}", username, e.getMessage());
            denyLogin(event, cfg, username, "malformed_packet", cfg.formatKickMessage("malformed_packet", username));
            return;
        }

        VerificationResult result = verifier.verifyResponse(challenge, username, claimedUuid, playerIp, response);
        if (result.isOk()) {
            verifiedConnections.put(loginConn, result);
            logger.info("[CentralCorp Auth-Guard] Verified '{}' (code={}, offline={}).",
                    username, result.getCode(), result.isOfflineVerified());
        } else {
            denyLogin(event, cfg, username, result.getCode(), result.getMessage());
        }
    }

    private void denyLogin(PreLoginEvent event, AuthGuardConfig cfg, String username, String code, String rawReason) {
        String safeUser = username != null ? username : "";
        String reason = AuthGuardConfig.ensureNonEmptyMessage(rawReason, cfg.formatKickMessage(code, safeUser));
        logger.warn("[CentralCorp Auth-Guard] Denied '{}' (code={}, reason='{}').", safeUser, code, reason);
        event.setResult(PreLoginEvent.PreLoginComponentResult.denied(Component.text(reason)));
    }

    @Subscribe(order = PostOrder.FIRST)
    public void onGameProfileRequest(GameProfileRequestEvent event) {
        if (server.getConfiguration().isOnlineMode()) {
            return;
        }
        VerificationResult result = verifiedConnections.remove(event.getConnection());
        if (result == null || !result.isOk()) {
            return;
        }
        UUID verifiedUuid = parseUuidQuietly(result.getUuid());
        String verifiedName = (result.getUsername() != null && !result.getUsername().isEmpty())
                ? result.getUsername()
                : event.getUsername();
        if (verifiedUuid == null) {
            return;
        }
        GameProfile current = event.getGameProfile();
        if (current != null) {
            event.setGameProfile(new GameProfile(verifiedUuid, verifiedName, current.getProperties()));
        } else {
            event.setGameProfile(GameProfile.forOfflinePlayer(verifiedName).withId(verifiedUuid));
        }
    }

    @Subscribe
    public void onDisconnect(DisconnectEvent event) {
        // Defensive cleanup in case GameProfileRequestEvent did not run or online-mode is enabled.
        // WeakHashMap also guarantees automatic reclamation when connections are GC'd.
        if (event.getPlayer() != null) {
            verifiedConnections.remove(event.getPlayer());
        }
    }

    private static String extractIp(InetSocketAddress addr) {
        if (addr != null && addr.getAddress() != null) {
            return addr.getAddress().getHostAddress();
        }
        return null;
    }

    private static UUID parseUuidQuietly(String value) {
        if (value == null || value.trim().isEmpty()) {
            return null;
        }
        try {
            return UUID.fromString(value.trim());
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
}
