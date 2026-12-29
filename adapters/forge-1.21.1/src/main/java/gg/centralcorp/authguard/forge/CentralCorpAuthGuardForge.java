package gg.centralcorp.authguard.forge;

import com.mojang.authlib.GameProfile;
import gg.centralcorp.authguard.adapter.AdapterBootstrap;
import gg.centralcorp.authguard.core.AuthGuardConfig;
import gg.centralcorp.authguard.core.AuthProtocol;
import gg.centralcorp.authguard.core.LegacyFreezeManager;
import gg.centralcorp.authguard.core.ServerAuthVerifier;
import gg.centralcorp.authguard.core.VerificationResult;
import net.minecraft.network.FriendlyByteBuf;
import net.minecraft.network.chat.Component;
import net.minecraft.resources.ResourceLocation;
import net.minecraft.server.MinecraftServer;
import net.minecraft.server.level.ServerPlayer;
import net.minecraftforge.common.MinecraftForge;
import net.minecraftforge.event.CommandEvent;
import net.minecraftforge.event.ServerChatEvent;
import net.minecraftforge.event.entity.item.ItemTossEvent;
import net.minecraftforge.event.entity.player.AttackEntityEvent;
import net.minecraftforge.event.entity.player.PlayerEvent;
import net.minecraftforge.event.entity.player.PlayerInteractEvent;
import net.minecraftforge.event.level.BlockEvent;
import net.minecraftforge.event.network.CustomPayloadEvent;
import net.minecraftforge.event.server.ServerStartingEvent;
import net.minecraftforge.event.server.ServerStoppingEvent;
import net.minecraftforge.fml.common.Mod;
import net.minecraftforge.fml.loading.FMLPaths;
import net.minecraftforge.network.ChannelBuilder;
import net.minecraftforge.network.NetworkDirection;
import net.minecraftforge.network.PacketDistributor;
import net.minecraftforge.network.SimpleChannel;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * Forge 1.21.1 adapter for CentralCorp Auth-Guard v1 ({@code cc-ag-v1}).
 *
 * <p>Uses Forge's {@link ChannelBuilder} / {@link SimpleChannel} (optional on both sides)
 * paired with {@link LegacyFreezeManager} to strictly freeze unverified players until
 * asynchronous Ed25519/online ticket verification completes or times out.
 */
@Mod(CentralCorpAuthGuardForge.MOD_ID)
public final class CentralCorpAuthGuardForge {

    public static final String MOD_ID = "centralcorp_auth_guard";
    public static final ResourceLocation CHANNEL_NAME = ResourceLocation.fromNamespaceAndPath("centralcorp", "auth");

    private static final Logger LOGGER = LoggerFactory.getLogger("CentralCorpAuthGuard");

    public static final SimpleChannel CHANNEL = ChannelBuilder.named(CHANNEL_NAME)
            .networkProtocolVersion(1)
            .optional()
            .simpleChannel();

    private final LegacyFreezeManager freezeManager = new LegacyFreezeManager();
    private final Map<UUID, AuthProtocol.Challenge> pendingChallenges = new ConcurrentHashMap<>();
    private final Map<UUID, ServerPlayer> onlinePlayers = new ConcurrentHashMap<>();
    private final ServerAuthVerifier verifier;
    private final ExecutorService executor;
    private final ScheduledExecutorService scheduler;
    private volatile MinecraftServer serverRef;

    public CentralCorpAuthGuardForge() {
        this.verifier = AdapterBootstrap.createVerifier(
                FMLPaths.CONFIGDIR.get(),
                LOGGER::info,
                LOGGER::warn
        );
        this.executor = AdapterBootstrap.createVerificationExecutor(4);
        this.scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "cc-auth-guard-sweep");
            t.setDaemon(true);
            return t;
        });

        int id = 0;
        CHANNEL.messageBuilder(ChallengePacket.class, id++, NetworkDirection.PLAY_TO_CLIENT)
                .encoder(ChallengePacket::encode)
                .decoder(ChallengePacket::decode)
                .consumerNetworkThread(CentralCorpAuthGuardForgeClient::handleChallenge)
                .add();

        CHANNEL.messageBuilder(ResponsePacket.class, id++, NetworkDirection.PLAY_TO_SERVER)
                .encoder(ResponsePacket::encode)
                .decoder(ResponsePacket::decode)
                .consumerNetworkThread(this::handleResponse)
                .add();

        MinecraftForge.EVENT_BUS.addListener(this::onServerStarting);
        MinecraftForge.EVENT_BUS.addListener(this::onServerStopping);
        MinecraftForge.EVENT_BUS.addListener(this::onPlayerLogin);
        MinecraftForge.EVENT_BUS.addListener(this::onPlayerLogout);
        MinecraftForge.EVENT_BUS.addListener(this::onServerChat);
        MinecraftForge.EVENT_BUS.addListener(this::onCommand);
        MinecraftForge.EVENT_BUS.addListener(this::onBlockBreak);
        MinecraftForge.EVENT_BUS.addListener(this::onBlockPlace);
        MinecraftForge.EVENT_BUS.addListener(this::onInteract);
        MinecraftForge.EVENT_BUS.addListener(this::onAttack);
        MinecraftForge.EVENT_BUS.addListener(this::onItemToss);

        this.scheduler.scheduleAtFixedRate(this::sweepTimeouts, 1L, 1L, TimeUnit.SECONDS);
        LOGGER.info("[CentralCorp Auth-Guard] Forge 1.21.1 adapter initialized on {}.", CHANNEL_NAME);
    }

    private void onServerStarting(ServerStartingEvent event) {
        this.serverRef = event.getServer();
    }

    private void onServerStopping(ServerStoppingEvent event) {
        this.serverRef = null;
        pendingChallenges.clear();
        onlinePlayers.clear();
        scheduler.shutdownNow();
        executor.shutdownNow();
    }

    private void onPlayerLogin(PlayerEvent.PlayerLoggedInEvent event) {
        if (!(event.getEntity() instanceof ServerPlayer player)) {
            return;
        }
        AuthGuardConfig cfg = verifier.getConfig();
        if (cfg.getMode() == AuthGuardConfig.Mode.OFF) {
            return;
        }
        UUID playerUuid = player.getUUID();
        onlinePlayers.put(playerUuid, player);
        AuthProtocol.Challenge challenge = verifier.createChallenge();
        pendingChallenges.put(playerUuid, challenge);
        long timeoutMs = Math.max(1L, cfg.getAuthTimeoutSeconds()) * 1000L;
        String loginName = (player.getGameProfile() != null && player.getGameProfile().getName() != null)
                ? player.getGameProfile().getName() : "";
        freezeManager.beginPending(playerUuid, loginName, challenge, timeoutMs, System.currentTimeMillis());
        byte[] encoded = AuthProtocol.encodeChallenge(
                challenge.getNonceHex(),
                challenge.getServerId(),
                challenge.getMode()
        );
        CHANNEL.send(new ChallengePacket(encoded), PacketDistributor.PLAYER.with(player));
    }

    private void onPlayerLogout(PlayerEvent.PlayerLoggedOutEvent event) {
        UUID playerUuid = event.getEntity().getUUID();
        pendingChallenges.remove(playerUuid);
        onlinePlayers.remove(playerUuid);
        freezeManager.remove(playerUuid);
    }

    private void handleResponse(ResponsePacket packet, CustomPayloadEvent.Context ctx) {
        ctx.setPacketHandled(true);
        ServerPlayer player = ctx.getSender();
        if (player == null) {
            return;
        }
        AuthGuardConfig cfg = verifier.getConfig();
        if (cfg.getMode() == AuthGuardConfig.Mode.OFF) {
            return;
        }

        UUID playerUuid = player.getUUID();
        AuthProtocol.Challenge challenge = pendingChallenges.remove(playerUuid);
        GameProfile profile = player.getGameProfile();
        String username = (profile != null && profile.getName() != null) ? profile.getName() : "";
        String uuidStr = (profile != null && profile.getId() != null) ? profile.getId().toString() : null;
        String playerIp = player.getIpAddress();

        AuthProtocol.Response response;
        try {
            response = AuthProtocol.decodeResponse(packet.data);
        } catch (IllegalArgumentException e) {
            disconnectSafe(player, username, "malformed_packet", cfg.formatKickMessage("malformed_packet", username));
            return;
        }

        executor.submit(() -> {
            VerificationResult result = verifier.verifyResponse(challenge, username, uuidStr, playerIp, response);
            MinecraftServer srv = serverRef;
            if (srv == null) {
                return;
            }
            srv.execute(() -> {
                if (result.isOk()) {
                    freezeManager.markAuthenticated(playerUuid);
                    LOGGER.info("[CentralCorp Auth-Guard] Verified '{}' (code={}, offline={}).",
                            username, result.getCode(), result.isOfflineVerified());
                } else {
                    disconnectSafe(player, username, result.getCode(), result.getMessage());
                }
            });
        });
    }

    private void sweepTimeouts() {
        MinecraftServer srv = serverRef;
        if (srv == null) {
            return;
        }
        AuthGuardConfig cfg = verifier.getConfig();
        if (cfg.getMode() == AuthGuardConfig.Mode.OFF) {
            return;
        }
        long timeoutMs = Math.max(1L, cfg.getAuthTimeoutSeconds()) * 1000L;
        List<UUID> timedOut = freezeManager.findTimedOut(System.currentTimeMillis());
        if (timedOut.isEmpty()) {
            return;
        }
        srv.execute(() -> {
            for (UUID playerUuid : timedOut) {
                pendingChallenges.remove(playerUuid);
                freezeManager.remove(playerUuid);
                ServerPlayer player = onlinePlayers.remove(playerUuid);
                if (player == null) {
                    continue;
                }
                String username = player.getGameProfile() != null ? String.valueOf(player.getGameProfile().getName()) : "";
                if (cfg.getMode() == AuthGuardConfig.Mode.PERMISSIVE) {
                    LOGGER.info("[CentralCorp Auth-Guard] Allowing '{}' after timeout (PERMISSIVE).", username);
                    continue;
                }
                disconnectSafe(player, username, "missing_ticket_timeout", cfg.formatKickMessage("missing_ticket_timeout", username));
            }
        });
    }

    private void disconnectSafe(ServerPlayer player, String username, String code, String rawReason) {
        String reason = AuthGuardConfig.ensureNonEmptyMessage(
                rawReason,
                verifier.getConfig().formatKickMessage(code, username)
        );
        LOGGER.warn("[CentralCorp Auth-Guard] Denied '{}' (code={}, reason='{}').", username, code, reason);
        freezeManager.remove(player.getUUID());
        pendingChallenges.remove(player.getUUID());
        onlinePlayers.remove(player.getUUID());
        if (player.connection != null) {
            player.connection.disconnect(Component.literal(reason));
        }
    }

    private boolean isFrozen(net.minecraft.world.entity.Entity entity) {
        return entity != null && freezeManager.isFrozen(entity.getUUID());
    }

    private void onServerChat(ServerChatEvent event) {
        if (isFrozen(event.getPlayer())) event.setCanceled(true);
    }

    private void onCommand(CommandEvent event) {
        if (event.getParseResults().getContext().getSource().getEntity() instanceof ServerPlayer player
                && freezeManager.isFrozen(player.getUUID())) {
            event.setCanceled(true);
        }
    }

    private void onBlockBreak(BlockEvent.BreakEvent event) {
        if (isFrozen(event.getPlayer())) event.setCanceled(true);
    }

    private void onBlockPlace(BlockEvent.EntityPlaceEvent event) {
        if (isFrozen(event.getEntity())) event.setCanceled(true);
    }

    private void onInteract(PlayerInteractEvent event) {
        if (event.isCancelable() && isFrozen(event.getEntity())) event.setCanceled(true);
    }

    private void onAttack(AttackEntityEvent event) {
        if (isFrozen(event.getEntity())) event.setCanceled(true);
    }

    private void onItemToss(ItemTossEvent event) {
        if (isFrozen(event.getPlayer())) event.setCanceled(true);
    }

    public static final class ChallengePacket {
        final byte[] data;
        public ChallengePacket(byte[] data) { this.data = data; }
        public void encode(FriendlyByteBuf buf) { buf.writeVarInt(data.length); buf.writeBytes(data); }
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
        public ResponsePacket(byte[] data) { this.data = data; }
        public void encode(FriendlyByteBuf buf) { buf.writeVarInt(data.length); buf.writeBytes(data); }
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
