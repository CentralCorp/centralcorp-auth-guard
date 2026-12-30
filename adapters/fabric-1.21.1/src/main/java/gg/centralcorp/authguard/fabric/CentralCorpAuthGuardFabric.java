package gg.centralcorp.authguard.fabric;

import com.mojang.authlib.GameProfile;
import gg.centralcorp.authguard.adapter.AdapterBootstrap;
import gg.centralcorp.authguard.core.AuthGuardConfig;
import gg.centralcorp.authguard.core.AuthProtocol;
import gg.centralcorp.authguard.core.ServerAuthVerifier;
import gg.centralcorp.authguard.core.VerificationResult;
import io.netty.buffer.Unpooled;
import net.fabricmc.api.ModInitializer;
import net.fabricmc.fabric.api.event.lifecycle.v1.ServerLifecycleEvents;
import net.fabricmc.fabric.api.networking.v1.ServerLoginConnectionEvents;
import net.fabricmc.fabric.api.networking.v1.ServerLoginNetworking;
import net.fabricmc.loader.api.FabricLoader;
import net.minecraft.network.Connection;
import net.minecraft.network.FriendlyByteBuf;
import net.minecraft.network.chat.Component;
import net.minecraft.resources.ResourceLocation;
import net.minecraft.server.network.ServerLoginPacketListenerImpl;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.lang.reflect.Field;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.util.Collections;
import java.util.Map;
import java.util.WeakHashMap;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;

/**
 * Fabric 1.21.1 server-side Login Query adapter for CentralCorp Auth-Guard v1 ({@code cc-ag-v1}).
 *
 * <p>Performs challenge/response verification during the {@code LOGIN} phase prior to world join,
 * running HTTP and Ed25519 verification asynchronously via {@code LoginSynchronizer.waitFor(...)}.
 */
public final class CentralCorpAuthGuardFabric implements ModInitializer {

    public static final String MOD_ID = "centralcorp_auth_guard";
    public static final ResourceLocation CHANNEL = ResourceLocation.fromNamespaceAndPath("centralcorp", "auth");

    private static final Logger LOGGER = LoggerFactory.getLogger("CentralCorpAuthGuard");

    private final Map<ServerLoginPacketListenerImpl, AuthProtocol.Challenge> pendingChallenges =
            Collections.synchronizedMap(new WeakHashMap<>());

    private ServerAuthVerifier verifier;
    private ExecutorService executor;

    @Override
    public void onInitialize() {
        this.verifier = AdapterBootstrap.createVerifier(
                FabricLoader.getInstance().getConfigDir(),
                LOGGER::info,
                LOGGER::warn
        );
        this.executor = AdapterBootstrap.createVerificationExecutor(4);

        ServerLifecycleEvents.SERVER_STOPPING.register(server -> {
            if (executor != null) {
                executor.shutdownNow();
            }
        });

        ServerLoginConnectionEvents.QUERY_START.register((handler, server, sender, synchronizer) -> {
            if (verifier.getConfig().getMode() == AuthGuardConfig.Mode.OFF) {
                return;
            }
            AuthProtocol.Challenge challenge = verifier.createChallenge();
            pendingChallenges.put(handler, challenge);
            byte[] encoded = AuthProtocol.encodeChallenge(
                    challenge.getNonceHex(),
                    challenge.getServerId(),
                    challenge.getMode()
            );
            FriendlyByteBuf buf = new FriendlyByteBuf(Unpooled.wrappedBuffer(encoded));
            sender.sendPacket(CHANNEL, buf);
        });

        ServerLoginNetworking.registerGlobalReceiver(CHANNEL, (server, handler, understood, buf, synchronizer, responseSender) -> {
            AuthProtocol.Challenge challenge = pendingChallenges.remove(handler);
            AuthGuardConfig cfg = verifier.getConfig();
            if (cfg.getMode() == AuthGuardConfig.Mode.OFF) {
                return;
            }

            String username = safeUsername(handler);

            int readable = buf.readableBytes();
            if (!understood || readable <= 0) {
                if (cfg.getMode() == AuthGuardConfig.Mode.PERMISSIVE) {
                    LOGGER.info("[CentralCorp Auth-Guard] Allowing '{}' without Auth-Guard response (PERMISSIVE).",
                            username);
                    return;
                }
                safeDisconnect(handler, username, "missing_ticket", cfg.formatKickMessage("missing_ticket", username));
                return;
            }

            if (readable > AuthProtocol.MAX_PACKET_SIZE) {
                LOGGER.warn("[CentralCorp Auth-Guard] Oversized response packet ({} bytes) from '{}'.", readable, username);
                safeDisconnect(handler, username, "malformed_packet", cfg.formatKickMessage("malformed_packet", username));
                return;
            }

            byte[] raw = new byte[readable];
            buf.readBytes(raw);

            AuthProtocol.Response response;
            try {
                response = AuthProtocol.decodeResponse(raw);
            } catch (IllegalArgumentException e) {
                LOGGER.warn("[CentralCorp Auth-Guard] Malformed response packet from '{}': {}", username, e.getMessage());
                safeDisconnect(handler, username, "malformed_packet", cfg.formatKickMessage("malformed_packet", username));
                return;
            }

            String uuid = safeUuid(handler);
            String playerIp = safePlayerIp(handler);

            CompletableFuture<Void> verifyFuture = CompletableFuture.runAsync(() -> {
                VerificationResult result = verifier.verifyResponse(challenge, username, uuid, playerIp, response);
                if (result.isOk()) {
                    LOGGER.info("[CentralCorp Auth-Guard] Verified '{}' (code={}, offline={}).",
                            username, result.getCode(), result.isOfflineVerified());
                } else {
                    server.execute(() -> safeDisconnect(handler, username, result.getCode(), result.getMessage()));
                }
            }, executor);

            synchronizer.waitFor(verifyFuture);
        });

        LOGGER.info("[CentralCorp Auth-Guard] Fabric 1.21.1 Login Query adapter initialized on {}.", CHANNEL);
    }

    private void safeDisconnect(ServerLoginPacketListenerImpl handler, String username, String code, String rawReason) {
        String reason = AuthGuardConfig.ensureNonEmptyMessage(
                rawReason,
                verifier.getConfig().formatKickMessage(code, username)
        );
        LOGGER.warn("[CentralCorp Auth-Guard] Denied '{}' (code={}, reason='{}').", username, code, reason);
        handler.disconnect(Component.literal(reason));
    }

    private static String safeUsername(ServerLoginPacketListenerImpl handler) {
        GameProfile profile = extractProfile(handler);
        if (profile != null && profile.getName() != null) {
            return profile.getName();
        }
        String name = extractStringField(handler, "requestedUsername");
        return name != null ? name : "";
    }

    private static String safeUuid(ServerLoginPacketListenerImpl handler) {
        GameProfile profile = extractProfile(handler);
        if (profile != null && profile.getId() != null) {
            return profile.getId().toString();
        }
        return null;
    }

    private static String safePlayerIp(ServerLoginPacketListenerImpl handler) {
        Connection conn = extractConnection(handler);
        if (conn == null) {
            return null;
        }
        SocketAddress addr = conn.getRemoteAddress();
        if (addr instanceof InetSocketAddress) {
            InetSocketAddress inet = (InetSocketAddress) addr;
            if (inet.getAddress() != null) {
                return inet.getAddress().getHostAddress();
            }
        }
        return null;
    }

    private static GameProfile extractProfile(ServerLoginPacketListenerImpl handler) {
        for (Field f : ServerLoginPacketListenerImpl.class.getDeclaredFields()) {
            if (GameProfile.class.isAssignableFrom(f.getType())) {
                try {
                    f.setAccessible(true);
                    Object val = f.get(handler);
                    if (val instanceof GameProfile) {
                        return (GameProfile) val;
                    }
                } catch (IllegalAccessException ignored) {
                }
            }
        }
        return null;
    }

    private static Connection extractConnection(ServerLoginPacketListenerImpl handler) {
        for (Field f : ServerLoginPacketListenerImpl.class.getDeclaredFields()) {
            if (Connection.class.isAssignableFrom(f.getType())) {
                try {
                    f.setAccessible(true);
                    Object val = f.get(handler);
                    if (val instanceof Connection) {
                        return (Connection) val;
                    }
                } catch (IllegalAccessException ignored) {
                }
            }
        }
        return null;
    }

    private static String extractStringField(ServerLoginPacketListenerImpl handler, String preferredName) {
        try {
            Field f = ServerLoginPacketListenerImpl.class.getDeclaredField(preferredName);
            f.setAccessible(true);
            Object val = f.get(handler);
            if (val instanceof String) {
                return (String) val;
            }
        } catch (NoSuchFieldException | IllegalAccessException ignored) {
        }
        return null;
    }
}
