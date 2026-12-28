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
import net.minecraftforge.fml.loading.FMLPaths;
import net.minecraftforge.network.NetworkDirection;
import net.minecraftforge.network.NetworkEvent;
import net.minecraftforge.network.NetworkRegistry;
import net.minecraftforge.network.simple.SimpleChannel;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.util.Collections;
import java.util.Map;
import java.util.WeakHashMap;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;

/**
 * Forge 1.20.1 LOGIN-phase negotiation adapter for CentralCorp Auth-Guard v1 ({@code cc-ag-v1}).
 *
 * <p>Uses {@link PlayerNegotiationEvent} (official Forge async pre-join hook with
 * {@code enqueueWork(Future)}) together with {@link SimpleChannel} on channel
 * {@code centralcorp:auth}, ensuring every connection receives a unique challenge nonce and
 * verification runs off the Netty event loop before world join.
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

        int id = 0;
        CHANNEL.messageBuilder(ChallengePacket.class, id++, NetworkDirection.LOGIN_TO_CLIENT)
                .encoder(ChallengePacket::encode)
                .decoder(ChallengePacket::decode)
                .consumerNetworkThread(CentralCorpAuthGuardForgeClient::handleChallenge)
                .add();

        CHANNEL.messageBuilder(ResponsePacket.class, id++, NetworkDirection.LOGIN_TO_SERVER)
                .encoder(ResponsePacket::encode)
                .decoder(ResponsePacket::decode)
                .consumerNetworkThread(this::handleResponse)
                .add();

        MinecraftForge.EVENT_BUS.addListener(this::onPlayerNegotiation);
        MinecraftForge.EVENT_BUS.addListener(this::onServerStopping);

        LOGGER.info("[CentralCorp Auth-Guard] Forge 1.20.1 LOGIN negotiation adapter initialized on {}.", CHANNEL_NAME);
    }

    private void onServerStopping(ServerStoppingEvent event) {
        executor.shutdownNow();
    }

    private void onPlayerNegotiation(PlayerNegotiationEvent event) {
        AuthGuardConfig cfg = verifier.getConfig();
        if (cfg.getMode() == AuthGuardConfig.Mode.OFF) {
            return;
        }

        Connection connection = event.getConnection();
        GameProfile profile = event.getProfile();
        String username = (profile != null && profile.getName() != null) ? profile.getName() : "";
        String uuid = (profile != null && profile.getId() != null) ? profile.getId().toString() : null;
        String playerIp = extractIp(connection.getRemoteAddress());

        AuthProtocol.Challenge challenge = verifier.createChallenge();
        CompletableFuture<AuthProtocol.Response> responseFuture = new CompletableFuture<>();
        PendingAuth pending = new PendingAuth(challenge, username, uuid, playerIp, responseFuture);
        pendingByConnection.put(connection, pending);

        byte[] encoded = AuthProtocol.encodeChallenge(
                challenge.getNonceHex(),
                challenge.getServerId(),
                challenge.getMode()
        );
        CHANNEL.sendTo(new ChallengePacket(encoded), connection, NetworkDirection.LOGIN_TO_CLIENT);

        long timeoutMs = cfg.getConnectTimeoutMs() + cfg.getReadTimeoutMs() + 2000L;
        CompletableFuture<Void> verificationGate = CompletableFuture.runAsync(() -> {
            AuthProtocol.Response response;
            try {
                response = responseFuture.get(timeoutMs, TimeUnit.MILLISECONDS);
            } catch (Exception e) {
                pendingByConnection.remove(connection);
                if (cfg.getMode() == AuthGuardConfig.Mode.PERMISSIVE) {
                    LOGGER.info("[CentralCorp Auth-Guard] Allowing '{}' without Auth-Guard response (PERMISSIVE).", username);
                    return;
                }
                LOGGER.warn("[CentralCorp Auth-Guard] Denied '{}' (code=missing_ticket_timeout).", username);
                connection.disconnect(Component.literal(cfg.getKickMessageMissing()));
                return;
            }

            VerificationResult result = verifier.verifyResponse(challenge, username, uuid, playerIp, response);
            if (result.isOk()) {
                LOGGER.info("[CentralCorp Auth-Guard] Verified '{}' (code={}, offline={}).",
                        username, result.getCode(), result.isOfflineVerified());
            } else {
                LOGGER.warn("[CentralCorp Auth-Guard] Denied '{}' (code={}).",
                        username, result.getCode());
                connection.disconnect(Component.literal(result.getMessage()));
            }
        }, executor);

        event.enqueueWork(verificationGate);
    }

    private void handleResponse(ResponsePacket packet, Supplier<NetworkEvent.Context> ctxSupplier) {
        NetworkEvent.Context ctx = ctxSupplier.get();
        ctx.setPacketHandled(true);

        Connection connection = ctx.getNetworkManager();
        PendingAuth pending = pendingByConnection.remove(connection);
        if (pending == null) {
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
        final AuthProtocol.Challenge challenge;
        final String username;
        final String uuid;
        final String playerIp;
        final CompletableFuture<AuthProtocol.Response> responseFuture;

        PendingAuth(
                AuthProtocol.Challenge challenge,
                String username,
                String uuid,
                String playerIp,
                CompletableFuture<AuthProtocol.Response> responseFuture
        ) {
            this.challenge = challenge;
            this.username = username;
            this.uuid = uuid;
            this.playerIp = playerIp;
            this.responseFuture = responseFuture;
        }
    }

    public static final class ChallengePacket {
        final byte[] data;

        public ChallengePacket(byte[] data) {
            this.data = data;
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

    public static final class ResponsePacket {
        final byte[] data;

        public ResponsePacket(byte[] data) {
            this.data = data;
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
