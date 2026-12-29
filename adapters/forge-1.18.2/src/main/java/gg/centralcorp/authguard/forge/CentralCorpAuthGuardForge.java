package gg.centralcorp.authguard.forge;

import com.mojang.authlib.GameProfile;
import gg.centralcorp.authguard.adapter.AdapterBootstrap;
import gg.centralcorp.authguard.core.AuthGuardConfig;
import gg.centralcorp.authguard.core.AuthProtocol;
import gg.centralcorp.authguard.core.ServerAuthVerifier;
import gg.centralcorp.authguard.core.VerificationResult;
import net.minecraft.network.Connection;
import net.minecraft.network.FriendlyByteBuf;
import net.minecraft.network.chat.TextComponent;
import net.minecraft.resources.ResourceLocation;
import net.minecraft.server.network.ServerLoginPacketListenerImpl;
import net.minecraftforge.common.MinecraftForge;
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

import java.lang.reflect.Field;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.WeakHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.IntSupplier;
import java.util.function.Supplier;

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

        MinecraftForge.EVENT_BUS.addListener(this::onServerStopping);
        LOGGER.info("[CentralCorp Auth-Guard] Forge 1.18.2 LOGIN handshake adapter initialized on {}.", CHANNEL_NAME);
    }

    private void onCommonSetup(FMLCommonSetupEvent event) {
        int id = 0;
        CHANNEL.messageBuilder(HelloPacket.class, id++, NetworkDirection.LOGIN_TO_CLIENT)
                .loginIndex(HelloPacket::getLoginIndex, HelloPacket::setLoginIndex)
                .encoder(HelloPacket::encode)
                .decoder(HelloPacket::decode)
                .consumer(CentralCorpAuthGuardForgeClient::handleHello)
                .buildLoginPacketList(this::buildHelloPackets)
                .add();

        CHANNEL.messageBuilder(HelloAckPacket.class, id++, NetworkDirection.LOGIN_TO_SERVER)
                .loginIndex(HelloAckPacket::getLoginIndex, HelloAckPacket::setLoginIndex)
                .encoder(HelloAckPacket::encode)
                .decoder(HelloAckPacket::decode)
                .consumer(HandshakeHandler.indexFirst(this::handleHelloAck))
                .add();

        CHANNEL.messageBuilder(ChallengePacket.class, id++, NetworkDirection.LOGIN_TO_CLIENT)
                .loginIndex(ChallengePacket::getLoginIndex, ChallengePacket::setLoginIndex)
                .encoder(ChallengePacket::encode)
                .decoder(ChallengePacket::decode)
                .consumer(CentralCorpAuthGuardForgeClient::handleChallenge)
                .add();

        CHANNEL.messageBuilder(ResponsePacket.class, id++, NetworkDirection.LOGIN_TO_SERVER)
                .loginIndex(ResponsePacket::getLoginIndex, ResponsePacket::setLoginIndex)
                .encoder(ResponsePacket::encode)
                .decoder(ResponsePacket::decode)
                .consumer(this::handleResponse)
                .add();
        LOGGER.info("[CentralCorp Auth-Guard] Forge 1.18.2 LOGIN handshake messages registered on {}.", CHANNEL_NAME);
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

    private void handleHelloAck(HandshakeHandler handler, HelloAckPacket packet, Supplier<NetworkEvent.Context> ctxSupplier) {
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
        byte[] encoded = AuthProtocol.encodeChallenge(challenge.getNonceHex(), challenge.getServerId(), challenge.getMode());
        CHANNEL.reply(new ChallengePacket(encoded), ctx);
    }

    private void handleResponse(ResponsePacket packet, Supplier<NetworkEvent.Context> ctxSupplier) {
        NetworkEvent.Context ctx = ctxSupplier.get();
        ctx.setPacketHandled(true);
        AuthGuardConfig cfg = verifier.getConfig();
        if (cfg.getMode() == AuthGuardConfig.Mode.OFF) {
            return;
        }
        Connection connection = ctx.getNetworkManager();
        PendingAuth pending = pendingByConnection.remove(connection);
        if (pending == null || pending.challenge == null) {
            if (cfg.getMode() != AuthGuardConfig.Mode.PERMISSIVE) {
                safeDisconnect(connection, "", "missing_challenge_state", cfg.formatKickMessage("missing_challenge_state", ""));
            }
            return;
        }

        GameProfile profile = extractProfile(connection);
        String username = (profile != null && profile.getName() != null) ? profile.getName() : "";
        String uuid = (profile != null && profile.getId() != null) ? profile.getId().toString() : null;
        String playerIp = extractIp(connection.getRemoteAddress());

        AuthProtocol.Response response;
        try {
            response = AuthProtocol.decodeResponse(packet.data);
        } catch (IllegalArgumentException e) {
            safeDisconnect(connection, username, "malformed_packet", cfg.formatKickMessage("malformed_packet", username));
            return;
        }

        AuthProtocol.Challenge challenge = pending.challenge;
        executor.submit(() -> {
            VerificationResult result = verifier.verifyResponse(challenge, username, uuid, playerIp, response);
            if (result.isOk()) {
                LOGGER.info("[CentralCorp Auth-Guard] Verified '{}' (code={}, offline={}).",
                        username, result.getCode(), result.isOfflineVerified());
            } else {
                safeDisconnect(connection, username, result.getCode(), result.getMessage());
            }
        });
    }

    private void safeDisconnect(Connection connection, String username, String code, String rawReason) {
        String reason = AuthGuardConfig.ensureNonEmptyMessage(rawReason, verifier.getConfig().formatKickMessage(code, username));
        LOGGER.warn("[CentralCorp Auth-Guard] Denied '{}' (code={}, reason='{}').", username, code, reason);
        if (connection != null && connection.isConnected()) {
            connection.disconnect(new TextComponent(reason));
        }
    }

    private static GameProfile extractProfile(Connection connection) {
        try {
            Object listener = connection.getPacketListener();
            if (listener instanceof ServerLoginPacketListenerImpl) {
                for (Field f : ServerLoginPacketListenerImpl.class.getDeclaredFields()) {
                    if (GameProfile.class.isAssignableFrom(f.getType())) {
                        f.setAccessible(true);
                        Object val = f.get(listener);
                        if (val instanceof GameProfile) {
                            return (GameProfile) val;
                        }
                    }
                }
            }
        } catch (Exception ignored) {
        }
        return null;
    }

    private static String extractIp(SocketAddress addr) {
        if (addr instanceof InetSocketAddress inet && inet.getAddress() != null) {
            return inet.getAddress().getHostAddress();
        }
        return null;
    }

    private static final class PendingAuth {
        final AtomicBoolean challengeSent = new AtomicBoolean(false);
        volatile AuthProtocol.Challenge challenge;
    }

    public static final class HelloPacket implements IntSupplier {
        private int loginIndex;
        public int getLoginIndex() { return loginIndex; }
        public void setLoginIndex(int loginIndex) { this.loginIndex = loginIndex; }
        @Override public int getAsInt() { return loginIndex; }
        public void encode(FriendlyByteBuf buf) { buf.writeByte(AuthProtocol.PROTOCOL_VERSION); }
        public static HelloPacket decode(FriendlyByteBuf buf) { buf.readByte(); return new HelloPacket(); }
    }

    public static final class HelloAckPacket implements IntSupplier {
        private int loginIndex;
        public int getLoginIndex() { return loginIndex; }
        public void setLoginIndex(int loginIndex) { this.loginIndex = loginIndex; }
        @Override public int getAsInt() { return loginIndex; }
        public void encode(FriendlyByteBuf buf) { buf.writeByte(AuthProtocol.PROTOCOL_VERSION); }
        public static HelloAckPacket decode(FriendlyByteBuf buf) { buf.readByte(); return new HelloAckPacket(); }
    }

    public static final class ChallengePacket implements IntSupplier {
        private int loginIndex;
        final byte[] data;
        public ChallengePacket(byte[] data) { this.data = data; }
        public int getLoginIndex() { return loginIndex; }
        public void setLoginIndex(int loginIndex) { this.loginIndex = loginIndex; }
        @Override public int getAsInt() { return loginIndex; }
        public void encode(FriendlyByteBuf buf) { buf.writeVarInt(data.length); buf.writeBytes(data); }
        public static ChallengePacket decode(FriendlyByteBuf buf) {
            int len = buf.readVarInt();
            if (len < 0 || len > AuthProtocol.MAX_PACKET_SIZE) throw new IllegalArgumentException("Oversized Auth-Guard challenge: " + len);
            byte[] bytes = new byte[len];
            buf.readBytes(bytes);
            return new ChallengePacket(bytes);
        }
    }

    public static final class ResponsePacket implements IntSupplier {
        private int loginIndex;
        final byte[] data;
        public ResponsePacket(byte[] data) { this.data = data; }
        public int getLoginIndex() { return loginIndex; }
        public void setLoginIndex(int loginIndex) { this.loginIndex = loginIndex; }
        @Override public int getAsInt() { return loginIndex; }
        public void encode(FriendlyByteBuf buf) { buf.writeVarInt(data.length); buf.writeBytes(data); }
        public static ResponsePacket decode(FriendlyByteBuf buf) {
            int len = buf.readVarInt();
            if (len < 0 || len > AuthProtocol.MAX_PACKET_SIZE) throw new IllegalArgumentException("Oversized Auth-Guard response: " + len);
            byte[] bytes = new byte[len];
            buf.readBytes(bytes);
            return new ResponsePacket(bytes);
        }
    }
}
