package gg.centralcorp.authguard.neoforge;

import com.mojang.authlib.GameProfile;
import gg.centralcorp.authguard.adapter.AdapterBootstrap;
import gg.centralcorp.authguard.core.AuthGuardConfig;
import gg.centralcorp.authguard.core.AuthProtocol;
import gg.centralcorp.authguard.core.ServerAuthVerifier;
import gg.centralcorp.authguard.core.VerificationResult;
import io.netty.channel.Channel;
import net.minecraft.network.FriendlyByteBuf;
import net.minecraft.network.chat.Component;
import net.minecraft.network.protocol.common.custom.CustomPacketPayload;
import net.minecraft.network.protocol.configuration.ServerConfigurationPacketListener;
import net.minecraft.resources.ResourceLocation;
import net.minecraft.server.network.ConfigurationTask;
import net.minecraft.server.network.ServerConfigurationPacketListenerImpl;
import net.neoforged.bus.api.IEventBus;
import net.neoforged.fml.common.Mod;
import net.neoforged.fml.loading.FMLPaths;
import net.neoforged.neoforge.common.NeoForge;
import net.neoforged.neoforge.event.server.ServerStoppingEvent;
import net.neoforged.neoforge.network.event.OnGameConfigurationEvent;
import net.neoforged.neoforge.network.event.RegisterPayloadHandlerEvent;
import net.neoforged.neoforge.network.handling.ConfigurationPayloadContext;
import net.neoforged.neoforge.network.registration.IPayloadRegistrar;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.util.Collections;
import java.util.Map;
import java.util.WeakHashMap;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.function.Consumer;

/**
 * NeoForge 1.20.4 CONFIGURATION-phase adapter for CentralCorp Auth-Guard v1 ({@code cc-ag-v1}).
 */
@Mod(CentralCorpAuthGuardNeoForge.MOD_ID)
public final class CentralCorpAuthGuardNeoForge {

    public static final String MOD_ID = "centralcorp_auth_guard";
    public static final ResourceLocation CHANNEL = new ResourceLocation("centralcorp", "auth");
    public static final ConfigurationTask.Type TASK_TYPE = new ConfigurationTask.Type(CHANNEL);

    private static final Logger LOGGER = LoggerFactory.getLogger("CentralCorpAuthGuard");

    private final Map<Channel, PendingCfg> pendingByChannel =
            Collections.synchronizedMap(new WeakHashMap<>());

    private final ServerAuthVerifier verifier;
    private final ExecutorService executor;

    public CentralCorpAuthGuardNeoForge(IEventBus modEventBus) {
        this.verifier = AdapterBootstrap.createVerifier(
                FMLPaths.CONFIGDIR.get(),
                LOGGER::info,
                LOGGER::warn
        );
        this.executor = AdapterBootstrap.createVerificationExecutor(4);

        modEventBus.addListener(this::registerPayloads);
        modEventBus.addListener(this::registerConfigurationTasks);
        NeoForge.EVENT_BUS.addListener(this::onServerStopping);

        LOGGER.info("[CentralCorp Auth-Guard] NeoForge 1.20.4 CONFIGURATION adapter initialized on {}.", CHANNEL);
    }

    private void onServerStopping(ServerStoppingEvent event) {
        executor.shutdownNow();
    }

    private void registerPayloads(RegisterPayloadHandlerEvent event) {
        IPayloadRegistrar registrar = event.registrar("centralcorp").versioned("1").optional();
        registrar.configuration(
                CHANNEL,
                AuthPayload::new,
                handlers -> handlers
                        .client(CentralCorpAuthGuardNeoForgeClient::handleChallenge)
                        .server(this::handleResponse)
        );
    }

    private void registerConfigurationTasks(OnGameConfigurationEvent event) {
        AuthGuardConfig cfg = verifier.getConfig();
        if (cfg.getMode() == AuthGuardConfig.Mode.OFF) {
            return;
        }
        event.register(new AuthGuardConfigurationTask(event.getListener()));
    }

    private void handleResponse(AuthPayload payload, ConfigurationPayloadContext context) {
        AuthGuardConfig cfg = verifier.getConfig();
        if (cfg.getMode() == AuthGuardConfig.Mode.OFF) {
            context.taskCompletedHandler().onTaskCompleted(TASK_TYPE);
            return;
        }

        Channel nettyChannel = context.channelHandlerContext().channel();
        PendingCfg pending = pendingByChannel.remove(nettyChannel);
        if (pending == null) {
            if (cfg.getMode() == AuthGuardConfig.Mode.PERMISSIVE) {
                context.taskCompletedHandler().onTaskCompleted(TASK_TYPE);
            }
            return;
        }

        AuthProtocol.Response response;
        try {
            response = AuthProtocol.decodeResponse(payload.data());
        } catch (IllegalArgumentException e) {
            LOGGER.warn("[CentralCorp Auth-Guard] Malformed NeoForge response payload from '{}': {}", pending.username, e.getMessage());
            safeDisconnect(pending.listener, pending.username, "malformed_packet", cfg.formatKickMessage("malformed_packet", pending.username));
            return;
        }

        CompletableFuture.runAsync(() -> {
            VerificationResult result = verifier.verifyResponse(
                    pending.challenge,
                    pending.username,
                    pending.uuid,
                    pending.playerIp,
                    response
            );
            context.workHandler().execute(() -> {
                if (result.isOk()) {
                    LOGGER.info("[CentralCorp Auth-Guard] Verified '{}' (code={}, offline={}).",
                            pending.username, result.getCode(), result.isOfflineVerified());
                    context.taskCompletedHandler().onTaskCompleted(TASK_TYPE);
                } else {
                    safeDisconnect(pending.listener, pending.username, result.getCode(), result.getMessage());
                }
            });
        }, executor);
    }

    private void safeDisconnect(ServerConfigurationPacketListener listener, String username, String code, String rawReason) {
        String reason = AuthGuardConfig.ensureNonEmptyMessage(
                rawReason,
                verifier.getConfig().formatKickMessage(code, username)
        );
        LOGGER.warn("[CentralCorp Auth-Guard] Denied '{}' (code={}, reason='{}').", username, code, reason);
        listener.disconnect(Component.literal(reason));
    }

    private static String extractIp(SocketAddress addr) {
        if (addr instanceof InetSocketAddress inet && inet.getAddress() != null) {
            return inet.getAddress().getHostAddress();
        }
        return null;
    }

    private static final class PendingCfg {
        final AuthProtocol.Challenge challenge;
        final ServerConfigurationPacketListener listener;
        final String username;
        final String uuid;
        final String playerIp;

        PendingCfg(AuthProtocol.Challenge challenge, ServerConfigurationPacketListener listener, String username, String uuid, String playerIp) {
            this.challenge = challenge;
            this.listener = listener;
            this.username = username;
            this.uuid = uuid;
            this.playerIp = playerIp;
        }
    }

    private final class AuthGuardConfigurationTask implements net.neoforged.neoforge.network.configuration.ICustomConfigurationTask {
        private final ServerConfigurationPacketListener listener;

        AuthGuardConfigurationTask(ServerConfigurationPacketListener listener) {
            this.listener = listener;
        }

        @Override
        public void run(Consumer<CustomPacketPayload> sender) {
            AuthGuardConfig cfg = verifier.getConfig();
            String username = "";
            String uuid = null;
            if (listener instanceof ServerConfigurationPacketListenerImpl cfgListener) {
                GameProfile profile = cfgListener.getOwner();
                if (profile != null) {
                    username = profile.getName() != null ? profile.getName() : "";
                    uuid = profile.getId() != null ? profile.getId().toString() : null;
                }
            }

            if (!listener.isConnected(CHANNEL)) {
                if (cfg.getMode() == AuthGuardConfig.Mode.PERMISSIVE) {
                    LOGGER.info("[CentralCorp Auth-Guard] Allowing client without Auth-Guard channel (PERMISSIVE).");
                    if (listener instanceof ServerConfigurationPacketListenerImpl cfgListener) {
                        cfgListener.finishCurrentTask(TASK_TYPE);
                    }
                    return;
                }
                safeDisconnect(listener, username, "missing_ticket", cfg.formatKickMessage("missing_ticket", username));
                return;
            }

            AuthProtocol.Challenge challenge = verifier.createChallenge();
            String playerIp = extractIp(listener.getConnection().getRemoteAddress());
            pendingByChannel.put(
                    listener.getConnection().channel(),
                    new PendingCfg(challenge, listener, username, uuid, playerIp)
            );
            byte[] encoded = AuthProtocol.encodeChallenge(
                    challenge.getNonceHex(),
                    challenge.getServerId(),
                    challenge.getMode()
            );
            sender.accept(new AuthPayload(encoded));
        }

        @Override
        public Type type() {
            return TASK_TYPE;
        }
    }

    public record AuthPayload(byte[] data) implements CustomPacketPayload {
        public AuthPayload(FriendlyByteBuf buf) {
            this(readBytes(buf));
        }

        private static byte[] readBytes(FriendlyByteBuf buf) {
            int len = buf.readVarInt();
            if (len < 0 || len > AuthProtocol.MAX_PACKET_SIZE) {
                throw new IllegalArgumentException("Oversized Auth-Guard packet: " + len);
            }
            byte[] bytes = new byte[len];
            buf.readBytes(bytes);
            return bytes;
        }

        @Override
        public void write(FriendlyByteBuf buf) {
            buf.writeVarInt(data.length);
            buf.writeBytes(data);
        }

        @Override
        public ResourceLocation id() {
            return CHANNEL;
        }
    }
}
