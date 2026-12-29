package gg.centralcorp.authguard.neoforge;

import com.mojang.authlib.GameProfile;
import gg.centralcorp.authguard.adapter.AdapterBootstrap;
import gg.centralcorp.authguard.core.AuthGuardConfig;
import gg.centralcorp.authguard.core.AuthProtocol;
import gg.centralcorp.authguard.core.ServerAuthVerifier;
import gg.centralcorp.authguard.core.VerificationResult;
import net.minecraft.network.FriendlyByteBuf;
import net.minecraft.network.chat.Component;
import net.minecraft.network.codec.StreamCodec;
import net.minecraft.network.protocol.common.custom.CustomPacketPayload;
import net.minecraft.network.protocol.configuration.ServerConfigurationPacketListener;
import net.minecraft.resources.ResourceLocation;
import net.minecraft.server.network.ConfigurationTask;
import net.neoforged.bus.api.IEventBus;
import net.neoforged.fml.common.Mod;
import net.neoforged.fml.loading.FMLPaths;
import net.neoforged.neoforge.common.NeoForge;
import net.neoforged.neoforge.event.server.ServerStoppingEvent;
import net.neoforged.neoforge.network.configuration.ICustomConfigurationTask;
import net.neoforged.neoforge.network.event.RegisterConfigurationTasksEvent;
import net.neoforged.neoforge.network.event.RegisterPayloadHandlersEvent;
import net.neoforged.neoforge.network.handling.IPayloadContext;
import net.neoforged.neoforge.network.registration.PayloadRegistrar;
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
 * NeoForge 1.21.1 CONFIGURATION-phase adapter for CentralCorp Auth-Guard v1 ({@code cc-ag-v1}).
 *
 * <p>Uses {@link RegisterPayloadHandlersEvent}, {@link RegisterConfigurationTasksEvent}, and
 * {@link ICustomConfigurationTask} on channel {@code centralcorp:auth}, verifying tickets
 * asynchronously before completing the configuration task or disconnecting the client.
 */
@Mod(CentralCorpAuthGuardNeoForge.MOD_ID)
public final class CentralCorpAuthGuardNeoForge {

    public static final String MOD_ID = "centralcorp_auth_guard";
    public static final ResourceLocation CHANNEL = ResourceLocation.fromNamespaceAndPath("centralcorp", "auth");
    public static final ConfigurationTask.Type TASK_TYPE = new ConfigurationTask.Type(CHANNEL);

    private static final Logger LOGGER = LoggerFactory.getLogger("CentralCorpAuthGuard");

    private final Map<Object, AuthProtocol.Challenge> pendingChallenges =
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

        LOGGER.info("[CentralCorp Auth-Guard] NeoForge 1.21.1 CONFIGURATION adapter initialized on {}.", CHANNEL);
    }

    private void onServerStopping(ServerStoppingEvent event) {
        executor.shutdownNow();
    }

    private void registerPayloads(RegisterPayloadHandlersEvent event) {
        PayloadRegistrar registrar = event.registrar("1").optional();
        registrar.configurationToClient(
                AuthChallengePayload.TYPE,
                AuthChallengePayload.STREAM_CODEC,
                CentralCorpAuthGuardNeoForgeClient::handleChallenge
        );
        registrar.configurationToServer(
                AuthResponsePayload.TYPE,
                AuthResponsePayload.STREAM_CODEC,
                this::handleResponse
        );
    }

    private void registerConfigurationTasks(RegisterConfigurationTasksEvent event) {
        AuthGuardConfig cfg = verifier.getConfig();
        if (cfg.getMode() == AuthGuardConfig.Mode.OFF) {
            return;
        }
        ServerConfigurationPacketListener listener = event.getListener();
        event.register(new AuthGuardConfigurationTask(listener));
    }

    private void handleResponse(AuthResponsePayload payload, IPayloadContext context) {
        AuthGuardConfig cfg = verifier.getConfig();
        if (cfg.getMode() == AuthGuardConfig.Mode.OFF) {
            context.finishCurrentTask(TASK_TYPE);
            return;
        }

        String username = "";
        String uuid = null;
        if (context.listener() instanceof net.minecraft.server.network.ServerConfigurationPacketListenerImpl) {
            net.minecraft.server.network.ServerConfigurationPacketListenerImpl cfgListener =
                    (net.minecraft.server.network.ServerConfigurationPacketListenerImpl) context.listener();
            GameProfile profile = cfgListener.getOwner();
            if (profile != null) {
                username = profile.getName() != null ? profile.getName() : "";
                uuid = profile.getId() != null ? profile.getId().toString() : null;
            }
        }

        AuthProtocol.Challenge challenge = pendingChallenges.remove(context.connection());
        AuthProtocol.Response response;
        try {
            response = AuthProtocol.decodeResponse(payload.data());
        } catch (IllegalArgumentException e) {
            LOGGER.warn("[CentralCorp Auth-Guard] Malformed NeoForge response payload from '{}': {}", username, e.getMessage());
            safeDisconnect(context, username, "malformed_packet", cfg.formatKickMessage("malformed_packet", username));
            return;
        }

        String playerIp = extractIp(context.connection().getRemoteAddress());
        final String finalUsername = username;
        final String finalUuid = uuid;

        CompletableFuture.runAsync(() -> {
            VerificationResult result = verifier.verifyResponse(challenge, finalUsername, finalUuid, playerIp, response);
            context.enqueueWork(() -> {
                if (result.isOk()) {
                    LOGGER.info("[CentralCorp Auth-Guard] Verified '{}' (code={}, offline={}).",
                            finalUsername, result.getCode(), result.isOfflineVerified());
                    context.finishCurrentTask(TASK_TYPE);
                } else {
                    safeDisconnect(context, finalUsername, result.getCode(), result.getMessage());
                }
            });
        }, executor);
    }

    private void safeDisconnect(IPayloadContext context, String username, String code, String rawReason) {
        String reason = AuthGuardConfig.ensureNonEmptyMessage(
                rawReason,
                verifier.getConfig().formatKickMessage(code, username)
        );
        LOGGER.warn("[CentralCorp Auth-Guard] Denied '{}' (code={}, reason='{}').", username, code, reason);
        context.disconnect(Component.literal(reason));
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
        if (addr instanceof InetSocketAddress) {
            InetSocketAddress inet = (InetSocketAddress) addr;
            if (inet.getAddress() != null) {
                return inet.getAddress().getHostAddress();
            }
        }
        return null;
    }

    private final class AuthGuardConfigurationTask implements ICustomConfigurationTask {
        private final ServerConfigurationPacketListener listener;

        AuthGuardConfigurationTask(ServerConfigurationPacketListener listener) {
            this.listener = listener;
        }

        @Override
        public void run(Consumer<CustomPacketPayload> sender) {
            AuthGuardConfig cfg = verifier.getConfig();
            if (!listener.hasChannel(AuthChallengePayload.TYPE)) {
                if (cfg.getMode() == AuthGuardConfig.Mode.PERMISSIVE) {
                    LOGGER.info("[CentralCorp Auth-Guard] Allowing client without Auth-Guard channel (PERMISSIVE).");
                    listener.finishCurrentTask(TASK_TYPE);
                    return;
                }
                String username = "";
                if (listener instanceof net.minecraft.server.network.ServerConfigurationPacketListenerImpl) {
                    GameProfile profile = ((net.minecraft.server.network.ServerConfigurationPacketListenerImpl) listener).getOwner();
                    if (profile != null && profile.getName() != null) {
                        username = profile.getName();
                    }
                }
                safeDisconnect(listener, username, "missing_ticket", cfg.formatKickMessage("missing_ticket", username));
                return;
            }

            AuthProtocol.Challenge challenge = verifier.createChallenge();
            pendingChallenges.put(listener.getConnection(), challenge);
            byte[] encoded = AuthProtocol.encodeChallenge(
                    challenge.getNonceHex(),
                    challenge.getServerId(),
                    challenge.getMode()
            );
            sender.accept(new AuthChallengePayload(encoded));
        }

        @Override
        public Type type() {
            return TASK_TYPE;
        }
    }

    public record AuthChallengePayload(byte[] data) implements CustomPacketPayload {
        public static final Type<AuthChallengePayload> TYPE = new Type<>(CHANNEL);
        public static final StreamCodec<FriendlyByteBuf, AuthChallengePayload> STREAM_CODEC =
                StreamCodec.of(
                        (buf, payload) -> {
                            buf.writeVarInt(payload.data.length);
                            buf.writeBytes(payload.data);
                        },
                        buf -> {
                            int len = buf.readVarInt();
                            if (len < 0 || len > AuthProtocol.MAX_PACKET_SIZE) {
                                throw new IllegalArgumentException("Oversized Auth-Guard challenge: " + len);
                            }
                            byte[] bytes = new byte[len];
                            buf.readBytes(bytes);
                            return new AuthChallengePayload(bytes);
                        }
                );

        @Override
        public Type<? extends CustomPacketPayload> type() {
            return TYPE;
        }
    }

    public record AuthResponsePayload(byte[] data) implements CustomPacketPayload {
        public static final Type<AuthResponsePayload> TYPE = new Type<>(CHANNEL);
        public static final StreamCodec<FriendlyByteBuf, AuthResponsePayload> STREAM_CODEC =
                StreamCodec.of(
                        (buf, payload) -> {
                            buf.writeVarInt(payload.data.length);
                            buf.writeBytes(payload.data);
                        },
                        buf -> {
                            int len = buf.readVarInt();
                            if (len < 0 || len > AuthProtocol.MAX_PACKET_SIZE) {
                                throw new IllegalArgumentException("Oversized Auth-Guard response: " + len);
                            }
                            byte[] bytes = new byte[len];
                            buf.readBytes(bytes);
                            return new AuthResponsePayload(bytes);
                        }
                );

        @Override
        public Type<? extends CustomPacketPayload> type() {
            return TYPE;
        }
    }
}
