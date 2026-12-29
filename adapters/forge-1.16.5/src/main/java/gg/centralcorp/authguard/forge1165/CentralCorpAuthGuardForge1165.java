package gg.centralcorp.authguard.forge1165;

import gg.centralcorp.authguard.adapter.AdapterBootstrap;
import gg.centralcorp.authguard.core.AuthGuardConfig;
import gg.centralcorp.authguard.core.AuthProtocol;
import gg.centralcorp.authguard.core.ServerAuthVerifier;
import gg.centralcorp.authguard.core.VerificationResult;
import net.minecraft.network.NetworkManager;
import net.minecraft.network.PacketBuffer;
import net.minecraft.network.login.ServerLoginNetHandler;
import net.minecraft.util.ResourceLocation;
import net.minecraft.util.text.StringTextComponent;
import net.minecraftforge.common.MinecraftForge;
import net.minecraftforge.eventbus.api.SubscribeEvent;
import net.minecraftforge.fml.common.Mod;
import net.minecraftforge.fml.event.lifecycle.FMLCommonSetupEvent;
import net.minecraftforge.fml.javafmlmod.FMLJavaModLoadingContext;
import net.minecraftforge.fml.event.server.FMLServerStoppingEvent;
import net.minecraftforge.fml.loading.FMLPaths;
import net.minecraftforge.fml.network.FMLHandshakeHandler;
import net.minecraftforge.fml.network.NetworkDirection;
import net.minecraftforge.fml.network.NetworkEvent;
import net.minecraftforge.fml.network.NetworkRegistry;
import net.minecraftforge.fml.network.simple.SimpleChannel;
import org.apache.commons.lang3.tuple.Pair;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.WeakHashMap;
import java.util.concurrent.ExecutorService;
import java.util.function.IntSupplier;
import java.util.function.Supplier;

/**
 * Forge 1.16.5 LOGIN-phase handshake adapter for CentralCorp Auth-Guard v1 ({@code cc-ag-v1}).
 *
 * <p>Uses {@link SimpleChannel} with {@link NetworkDirection#LOGIN_TO_CLIENT} /
 * {@link NetworkDirection#LOGIN_TO_SERVER} and {@link FMLHandshakeHandler} on channel
 * {@code centralcorp:auth} using a race-free 4-step LOGIN exchange:
 * {@code Hello -> HelloAck -> Challenge (bound to NetworkManager) -> Response}, completing
 * cryptographic verification asynchronously before the player enters the world.
 */
@Mod(CentralCorpAuthGuardForge1165.MOD_ID)
public final class CentralCorpAuthGuardForge1165 {

    public static final String MOD_ID = "centralcorp_auth_guard";
    public static final ResourceLocation CHANNEL_NAME = new ResourceLocation("centralcorp", "auth");
    private static final String PROTOCOL_VERSION = "1";

    private static final Logger LOGGER = LogManager.getLogger("CentralCorpAuthGuard");

    public static final SimpleChannel CHANNEL = NetworkRegistry.newSimpleChannel(
            CHANNEL_NAME,
            () -> PROTOCOL_VERSION,
            s -> true,
            s -> true
    );

    private final Map<NetworkManager, AuthProtocol.Challenge> pendingChallenges =
            Collections.synchronizedMap(new WeakHashMap<NetworkManager, AuthProtocol.Challenge>());

    private final ServerAuthVerifier verifier;
    private final ExecutorService executor;

    public CentralCorpAuthGuardForge1165() {
        this.verifier = AdapterBootstrap.createVerifier(
                FMLPaths.CONFIGDIR.get(),
                LOGGER::info,
                LOGGER::warn
        );
        this.executor = AdapterBootstrap.createVerificationExecutor(4);

        FMLJavaModLoadingContext.get().getModEventBus().addListener(this::onCommonSetup);

        MinecraftForge.EVENT_BUS.register(this);

        LOGGER.info("[CentralCorp Auth-Guard] Forge 1.16.5 LOGIN handshake adapter initialized on {}.", CHANNEL_NAME);
    }

    private void onCommonSetup(FMLCommonSetupEvent event) {
        int id = 0;
        CHANNEL.messageBuilder(HelloPacket.class, id++, NetworkDirection.LOGIN_TO_CLIENT)
                .loginIndex(HelloPacket::getLoginIndex, HelloPacket::setLoginIndex)
                .encoder(HelloPacket::encode)
                .decoder(HelloPacket::decode)
                .buildLoginPacketList(this::buildHelloPackets)
                .consumer(FMLHandshakeHandler.biConsumerFor(CentralCorpAuthGuardForge1165Client::handleHello))
                .add();

        CHANNEL.messageBuilder(HelloAckPacket.class, id++, NetworkDirection.LOGIN_TO_SERVER)
                .loginIndex(HelloAckPacket::getLoginIndex, HelloAckPacket::setLoginIndex)
                .encoder(HelloAckPacket::encode)
                .decoder(HelloAckPacket::decode)
                .markAsLoginPacket()
                .consumer(FMLHandshakeHandler.indexFirst(this::handleHelloAck))
                .add();

        CHANNEL.messageBuilder(ChallengePacket.class, id++, NetworkDirection.LOGIN_TO_CLIENT)
                .loginIndex(ChallengePacket::getLoginIndex, ChallengePacket::setLoginIndex)
                .encoder(ChallengePacket::encode)
                .decoder(ChallengePacket::decode)
                .markAsLoginPacket()
                .consumer(FMLHandshakeHandler.biConsumerFor(CentralCorpAuthGuardForge1165Client::handleChallenge))
                .add();

        CHANNEL.messageBuilder(ResponsePacket.class, id++, NetworkDirection.LOGIN_TO_SERVER)
                .loginIndex(ResponsePacket::getLoginIndex, ResponsePacket::setLoginIndex)
                .encoder(ResponsePacket::encode)
                .decoder(ResponsePacket::decode)
                .markAsLoginPacket()
                .consumer(FMLHandshakeHandler.biConsumerFor(this::handleResponse))
                .add();
        LOGGER.info("[CentralCorp Auth-Guard] Forge 1.16.5 LOGIN handshake messages registered on {}.", CHANNEL_NAME);
    }

    @SubscribeEvent
    public void onServerStopping(FMLServerStoppingEvent event) {
        pendingChallenges.clear();
        executor.shutdownNow();
    }

    private List<Pair<String, HelloPacket>> buildHelloPackets(boolean isLocal) {
        AuthGuardConfig cfg = verifier.getConfig();
        if (isLocal || cfg.getMode() == AuthGuardConfig.Mode.OFF) {
            return Collections.emptyList();
        }
        return Collections.singletonList(Pair.of("centralcorp:auth-hello", new HelloPacket()));
    }

    private void handleHelloAck(
            FMLHandshakeHandler handler,
            HelloAckPacket packet,
            Supplier<NetworkEvent.Context> ctxSupplier
    ) {
        NetworkEvent.Context ctx = ctxSupplier.get();
        ctx.setPacketHandled(true);

        AuthGuardConfig cfg = verifier.getConfig();
        if (cfg.getMode() == AuthGuardConfig.Mode.OFF) {
            return;
        }

        NetworkManager netManager = ctx.getNetworkManager();
        AuthProtocol.Challenge challenge = verifier.createChallenge();
        pendingChallenges.put(netManager, challenge);

        byte[] encoded = AuthProtocol.encodeChallenge(
                challenge.getNonceHex(),
                challenge.getServerId(),
                challenge.getMode()
        );
        CHANNEL.reply(new ChallengePacket(encoded), ctx);
    }

    private void handleResponse(
            FMLHandshakeHandler handler,
            ResponsePacket packet,
            Supplier<NetworkEvent.Context> ctxSupplier
    ) {
        NetworkEvent.Context ctx = ctxSupplier.get();
        ctx.setPacketHandled(true);

        AuthGuardConfig cfg = verifier.getConfig();
        if (cfg.getMode() == AuthGuardConfig.Mode.OFF) {
            return;
        }

        final NetworkManager netManager = ctx.getNetworkManager();
        final String username;
        final String claimedUuid;
        if (netManager.getPacketListener() instanceof ServerLoginNetHandler) {
            ServerLoginNetHandler loginHandler = (ServerLoginNetHandler) netManager.getPacketListener();
            com.mojang.authlib.GameProfile profile = extractGameProfile(loginHandler);
            if (profile != null) {
                username = profile.getName() != null ? profile.getName() : "";
                claimedUuid = profile.getId() != null ? profile.getId().toString() : null;
            } else {
                username = "";
                claimedUuid = null;
            }
        } else {
            username = "";
            claimedUuid = null;
        }

        final AuthProtocol.Challenge challenge = pendingChallenges.remove(netManager);
        if (challenge == null) {
            if (cfg.getMode() == AuthGuardConfig.Mode.PERMISSIVE) {
                return;
            }
            safeDisconnect(netManager, username, "missing_challenge_state", cfg.formatKickMessage("missing_challenge_state", username));
            return;
        }

        final AuthProtocol.Response response;
        try {
            response = AuthProtocol.decodeResponse(packet.data);
        } catch (IllegalArgumentException e) {
            LOGGER.warn("[CentralCorp Auth-Guard] Malformed Forge 1.16.5 response from '{}': {}", username, e.getMessage());
            safeDisconnect(netManager, username, "malformed_packet", cfg.formatKickMessage("malformed_packet", username));
            return;
        }

        final String playerIp = extractIp(netManager.getRemoteAddress());
        executor.execute(() -> {
            VerificationResult result = verifier.verifyResponse(challenge, username, claimedUuid, playerIp, response);
            if (result.isOk()) {
                LOGGER.info("[CentralCorp Auth-Guard] Verified '{}' (code={}, offline={}).",
                        username, result.getCode(), result.isOfflineVerified());
            } else {
                safeDisconnect(netManager, username, result.getCode(), result.getMessage());
            }
        });
    }

    private void safeDisconnect(NetworkManager netManager, String username, String code, String rawReason) {
        String reason = AuthGuardConfig.ensureNonEmptyMessage(
                rawReason,
                verifier.getConfig().formatKickMessage(code, username)
        );
        LOGGER.warn("[CentralCorp Auth-Guard] Denied '{}' (code={}, reason='{}').", username, code, reason);
        if (netManager != null && netManager.isConnected()) {
            netManager.disconnect(new StringTextComponent(reason));
        } else {
            LOGGER.warn("[CentralCorp Auth-Guard] Connection for '{}' already closed before disconnect (code={}).",
                    username, code);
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

    private static volatile java.lang.reflect.Field gameProfileField;

    private static com.mojang.authlib.GameProfile extractGameProfile(ServerLoginNetHandler handler) {
        try {
            java.lang.reflect.Field field = gameProfileField;
            if (field == null) {
                for (java.lang.reflect.Field candidate : ServerLoginNetHandler.class.getDeclaredFields()) {
                    if (com.mojang.authlib.GameProfile.class.isAssignableFrom(candidate.getType())) {
                        candidate.setAccessible(true);
                        gameProfileField = candidate;
                        field = candidate;
                        break;
                    }
                }
            }
            return field != null ? (com.mojang.authlib.GameProfile) field.get(handler) : null;
        } catch (Throwable t) {
            LOGGER.warn("[CentralCorp Auth-Guard] Unable to read ServerLoginNetHandler gameProfile: {}", t.toString());
            return null;
        }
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

        public void encode(PacketBuffer buf) {
            buf.writeByte(AuthProtocol.PROTOCOL_VERSION);
        }

        public static HelloPacket decode(PacketBuffer buf) {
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

        public void encode(PacketBuffer buf) {
            buf.writeByte(AuthProtocol.PROTOCOL_VERSION);
        }

        public static HelloAckPacket decode(PacketBuffer buf) {
            buf.readByte();
            return new HelloAckPacket();
        }
    }

    public static final class ChallengePacket implements IntSupplier {
        final byte[] data;
        private int loginIndex;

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

        public void encode(PacketBuffer buf) {
            buf.writeVarInt(data.length);
            buf.writeBytes(data);
        }

        public static ChallengePacket decode(PacketBuffer buf) {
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
        final byte[] data;
        private int loginIndex;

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

        public void encode(PacketBuffer buf) {
            buf.writeVarInt(data.length);
            buf.writeBytes(data);
        }

        public static ResponsePacket decode(PacketBuffer buf) {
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
