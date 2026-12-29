package gg.centralcorp.authguard.forge;

import com.mojang.authlib.GameProfile;
import gg.centralcorp.authguard.adapter.AdapterBootstrap;
import gg.centralcorp.authguard.core.AuthGuardConfig;
import gg.centralcorp.authguard.core.AuthProtocol;
import gg.centralcorp.authguard.core.ServerAuthVerifier;
import gg.centralcorp.authguard.core.VerificationResult;
import net.minecraft.network.Connection;
import net.minecraft.network.FriendlyByteBuf;
import net.minecraft.network.chat.Component;
import net.minecraft.resources.ResourceLocation;
import net.minecraftforge.common.MinecraftForge;
import net.minecraftforge.event.entity.player.PlayerNegotiationEvent;
import net.minecraftforge.event.server.ServerStoppingEvent;
import net.minecraftforge.fml.common.Mod;
import net.minecraftforge.fml.event.lifecycle.FMLCommonSetupEvent;
import net.minecraftforge.fml.javafmlmod.FMLJavaModLoadingContext;
import net.minecraftforge.fml.loading.FMLPaths;
import net.minecraftforge.network.HandshakeHandler;
import net.minecraftforge.network.NetworkDirection;
import net.minecraftforge.network.NetworkEvent;
import net.minecraftforge.network.NetworkRegistry;
import net.minecraftforge.network.simple.SimpleChannel;
import org.apache.commons.lang3.tuple.Pair;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.WeakHashMap;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.IntSupplier;
import java.util.function.Supplier;

/**
 * Forge 1.19.4 LOGIN-phase negotiation adapter for CentralCorp Auth-Guard v1 ({@code cc-ag-v1}).
 *
 * <p>Uses Forge's official {@link HandshakeHandler} / {@code fml:loginwrapper} 4-step exchange
 * ({@code Hello -> HelloAck -> Challenge -> Response}) paired with {@link PlayerNegotiationEvent}
 * so every packet is properly wrapped on the wire (avoiding raw custom query collisions) and
 * verification holds login open off the Netty event loop before world join.
 */
@Mod(CentralCorpAuthGuardForge.MOD_ID)
public final class CentralCorpAuthGuardForge {

    public static final String MOD_ID = "centralcorp_auth_guard";
    public static final ResourceLocation CHANNEL_NAME = new ResourceLocation("centralcorp", "auth");
    private static final String PROTOCOL_VERSION = "1";

    private static final Logger LOGGER = LoggerFactory.getLogger("CentralCorpAuthGuard");

    public static final SimpleChannel CHANNEL = NetworkRegistry.newSimpleChannel(
            CHANNEL_NAME,
            () -> PROTOCOL_VERSION,
            s -> true,
            s -> true
    );

    private final Map<Connection, PendingAuth> pendingByConnection =
            Collections.synchronizedMap(new WeakHashMap<>());

    private final ServerAuthVerifier verifier;
    private final ExecutorService executor;

    public CentralCorpAuthGuardForge() {
        this.verifier = AdapterBootstrap.createVerifier(
                FMLPaths.CONFIGDIR.get(),
                LOGGER::info,
                LOGGER::warn
        );
        this.executor = AdapterBootstrap.createVerificationExecutor(4);

        FMLJavaModLoadingContext.get().getModEventBus().addListener(this::onCommonSetup);

        MinecraftForge.EVENT_BUS.addListener(this::onPlayerNegotiation);
        MinecraftForge.EVENT_BUS.addListener(this::onServerStopping);

        LOGGER.info("[CentralCorp Auth-Guard] Forge 1.19.4 LOGIN handshake adapter initialized on {}.", CHANNEL_NAME);
    }

    private void onCommonSetup(FMLCommonSetupEvent event) {
        int id = 0;
        CHANNEL.messageBuilder(HelloPacket.class, id++, NetworkDirection.LOGIN_TO_CLIENT)
                .loginIndex(HelloPacket::getLoginIndex, HelloPacket::setLoginIndex)
                .encoder(HelloPacket::encode)
                .decoder(HelloPacket::decode)
                .consumerNetworkThread(CentralCorpAuthGuardForgeClient::handleHello)
                .buildLoginPacketList(this::buildHelloPackets)
                .add();

        CHANNEL.messageBuilder(HelloAckPacket.class, id++, NetworkDirection.LOGIN_TO_SERVER)
                .loginIndex(HelloAckPacket::getLoginIndex, HelloAckPacket::setLoginIndex)
                .encoder(HelloAckPacket::encode)
                .decoder(HelloAckPacket::decode)
                .consumerNetworkThread(HandshakeHandler.indexFirst(this::handleHelloAck))
                .add();

        CHANNEL.messageBuilder(ChallengePacket.class, id++, NetworkDirection.LOGIN_TO_CLIENT)
                .loginIndex(ChallengePacket::getLoginIndex, ChallengePacket::setLoginIndex)
                .encoder(ChallengePacket::encode)
                .decoder(ChallengePacket::decode)
                .consumerNetworkThread(CentralCorpAuthGuardForgeClient::handleChallenge)
                .add();

        CHANNEL.messageBuilder(ResponsePacket.class, id++, NetworkDirection.LOGIN_TO_SERVER)
                .loginIndex(ResponsePacket::getLoginIndex, ResponsePacket::setLoginIndex)
                .encoder(ResponsePacket::encode)
                .decoder(ResponsePacket::decode)
                .consumerNetworkThread(this::handleResponse)
                .add();
        LOGGER.info("[CentralCorp Auth-Guard] Forge 1.19.4 LOGIN handshake messages registered on {}.", CHANNEL_NAME);
    }

    private List<Pair<String, HelloPacket>> buildHelloPackets(boolean isLocal) {
        if (isLocal || verifier.getConfig().getMode() == AuthGuardConfig.Mode.OFF) {
            return Collections.emptyList();
        }
        return Collections.singletonList(Pair.of("centralcorp_auth_guard:hello", new HelloPacket()));
    }

    private void onServerStopping(ServerStoppingEvent event) {
        executor.shutdownNow();
    }

    private PendingAuth getOrCreatePending(Connection connection) {
        synchronized (pendingByConnection) {
            PendingAuth existing = pendingByConnection.get(connection);
            if (existing == null) {
                existing = new PendingAuth();
                pendingByConnection.put(connection, existing);
            }
            return existing;
        }
    }

    private void onPlayerNegotiation(PlayerNegotiationEvent event) {
        AuthGuardConfig cfg = verifier.getConfig();
        if (cfg.getMode() == AuthGuardConfig.Mode.OFF) {
            return;
        }

        Connection connection = event.getConnection();
        if (connection.isMemoryConnection()) {
            return;
        }

        GameProfile profile = event.getProfile();
        String username = (profile != null && profile.getName() != null) ? profile.getName() : "";
        String uuid = (profile != null && profile.getId() != null) ? profile.getId().toString() : null;
        String playerIp = extractIp(connection.getRemoteAddress());

        PendingAuth pending = getOrCreatePending(connection);

        long timeoutMs = cfg.getConnectTimeoutMs() + cfg.getReadTimeoutMs() + 5000L;
        CompletableFuture<Void> verificationGate = CompletableFuture.runAsync(() -> {
            AuthProtocol.Response response;
            try {
                response = pending.responseFuture.get(timeoutMs, TimeUnit.MILLISECONDS);
            } catch (java.util.concurrent.ExecutionException e) {
                pendingByConnection.remove(connection);
                if (cfg.getMode() == AuthGuardConfig.Mode.PERMISSIVE) {
                    LOGGER.info("[CentralCorp Auth-Guard] Allowing '{}' after malformed Auth-Guard response (PERMISSIVE).", username);
                    return;
                }
                safeDisconnect(connection, username, "malformed_packet", cfg.formatKickMessage("malformed_packet", username));
                return;
            } catch (Exception e) {
                pendingByConnection.remove(connection);
                if (cfg.getMode() == AuthGuardConfig.Mode.PERMISSIVE) {
                    LOGGER.info("[CentralCorp Auth-Guard] Allowing '{}' without Auth-Guard response (PERMISSIVE).", username);
                    return;
                }
                safeDisconnect(connection, username, "missing_ticket_timeout", cfg.formatKickMessage("missing_ticket_timeout", username));
                return;
            }

            pendingByConnection.remove(connection);
            AuthProtocol.Challenge challenge = pending.challenge;
            if (challenge == null) {
                if (cfg.getMode() == AuthGuardConfig.Mode.PERMISSIVE) {
                    return;
                }
                safeDisconnect(connection, username, "missing_challenge_state", cfg.formatKickMessage("missing_challenge_state", username));
                return;
            }

            VerificationResult result = verifier.verifyResponse(challenge, username, uuid, playerIp, response);
            if (result.isOk()) {
                LOGGER.info("[CentralCorp Auth-Guard] Verified '{}' (code={}, offline={}).",
                        username, result.getCode(), result.isOfflineVerified());
            } else {
                safeDisconnect(connection, username, result.getCode(), result.getMessage());
            }
        }, executor);

        event.enqueueWork(verificationGate);
    }

    private void safeDisconnect(Connection connection, String username, String code, String rawReason) {
        String reason = AuthGuardConfig.ensureNonEmptyMessage(
                rawReason,
                verifier.getConfig().formatKickMessage(code, username)
        );
        LOGGER.warn("[CentralCorp Auth-Guard] Denied '{}' (code={}, reason='{}').", username, code, reason);
        if (connection != null && connection.isConnected()) {
            connection.disconnect(Component.literal(reason));
        } else {
            LOGGER.warn("[CentralCorp Auth-Guard] Connection for '{}' already closed before disconnect (code={}).",
                    username, code);
        }
    }

    private void handleHelloAck(
            HandshakeHandler handler,
            HelloAckPacket packet,
            Supplier<NetworkEvent.Context> ctxSupplier
    ) {
        NetworkEvent.Context ctx = ctxSupplier.get();
        ctx.setPacketHandled(true);

        if (verifier.getConfig().getMode() == AuthGuardConfig.Mode.OFF) {
            return;
        }

        Connection connection = ctx.getNetworkManager();
        if (connection.isMemoryConnection()) {
            return;
        }

        PendingAuth pending = getOrCreatePending(connection);
        if (!pending.challengeSent.compareAndSet(false, true)) {
            return;
        }

        AuthProtocol.Challenge challenge = verifier.createChallenge();
        pending.challenge = challenge;

        byte[] encoded = AuthProtocol.encodeChallenge(
                challenge.getNonceHex(),
                challenge.getServerId(),
                challenge.getMode()
        );
        CHANNEL.reply(new ChallengePacket(encoded), ctx);
    }

    private void handleResponse(ResponsePacket packet, Supplier<NetworkEvent.Context> ctxSupplier) {
        NetworkEvent.Context ctx = ctxSupplier.get();
        ctx.setPacketHandled(true);

        Connection connection = ctx.getNetworkManager();
        PendingAuth pending = pendingByConnection.get(connection);
        if (pending == null || !pending.responseHandled.compareAndSet(false, true)) {
            return;
        }

        try {
            AuthProtocol.Response response = AuthProtocol.decodeResponse(packet.data);
            pending.responseFuture.complete(response);
        } catch (IllegalArgumentException e) {
            LOGGER.warn("[CentralCorp Auth-Guard] Malformed Forge response packet: {}", e.getMessage());
            pending.responseFuture.completeExceptionally(e);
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

    private static final class PendingAuth {
        final AtomicBoolean challengeSent = new AtomicBoolean(false);
        final AtomicBoolean responseHandled = new AtomicBoolean(false);
        final CompletableFuture<AuthProtocol.Response> responseFuture = new CompletableFuture<>();
        volatile AuthProtocol.Challenge challenge;
    }

    public static final class HelloPacket implements IntSupplier {
        private int loginIndex;

        public int getLoginIndex() {
            return loginIndex;
        }

        public void setLoginIndex(int loginIndex) {
            this.loginIndex = loginIndex;
        }

        @Override
        public int getAsInt() {
            return loginIndex;
        }

        public void encode(FriendlyByteBuf buf) {
            buf.writeByte(AuthProtocol.PROTOCOL_VERSION);
        }

        public static HelloPacket decode(FriendlyByteBuf buf) {
            buf.readByte();
            return new HelloPacket();
        }
    }

    public static final class HelloAckPacket implements IntSupplier {
        private int loginIndex;

        public int getLoginIndex() {
            return loginIndex;
        }

        public void setLoginIndex(int loginIndex) {
            this.loginIndex = loginIndex;
        }

        @Override
        public int getAsInt() {
            return loginIndex;
        }

        public void encode(FriendlyByteBuf buf) {
            buf.writeByte(AuthProtocol.PROTOCOL_VERSION);
        }

        public static HelloAckPacket decode(FriendlyByteBuf buf) {
            buf.readByte();
            return new HelloAckPacket();
        }
    }

    public static final class ChallengePacket implements IntSupplier {
        private int loginIndex;
        final byte[] data;

        public ChallengePacket(byte[] data) {
            this.data = data;
        }

        public int getLoginIndex() {
            return loginIndex;
        }

        public void setLoginIndex(int loginIndex) {
            this.loginIndex = loginIndex;
        }

        @Override
        public int getAsInt() {
            return loginIndex;
        }

        public void encode(FriendlyByteBuf buf) {
            buf.writeVarInt(data.length);
            buf.writeBytes(data);
        }

        public static ChallengePacket decode(FriendlyByteBuf buf) {
            int len = buf.readVarInt();
            if (len < 0 || len > AuthProtocol.MAX_PACKET_SIZE) {
                throw new IllegalArgumentException("Oversized Auth-Guard challenge: " + len);
            }
            byte[] bytes = new byte[len];
            buf.readBytes(bytes);
            return new ChallengePacket(bytes);
        }
    }

    public static final class ResponsePacket implements IntSupplier {
        private int loginIndex;
        final byte[] data;

        public ResponsePacket(byte[] data) {
            this.data = data;
        }

        public int getLoginIndex() {
            return loginIndex;
        }

        public void setLoginIndex(int loginIndex) {
            this.loginIndex = loginIndex;
        }

        @Override
        public int getAsInt() {
            return loginIndex;
        }

        public void encode(FriendlyByteBuf buf) {
            buf.writeVarInt(data.length);
            buf.writeBytes(data);
        }

        public static ResponsePacket decode(FriendlyByteBuf buf) {
            int len = buf.readVarInt();
            if (len < 0 || len > AuthProtocol.MAX_PACKET_SIZE) {
                throw new IllegalArgumentException("Oversized Auth-Guard response: " + len);
            }
            byte[] bytes = new byte[len];
            buf.readBytes(bytes);
            return new ResponsePacket(bytes);
        }
    }
}
