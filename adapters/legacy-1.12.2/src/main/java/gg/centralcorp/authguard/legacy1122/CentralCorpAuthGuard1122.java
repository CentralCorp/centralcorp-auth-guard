package gg.centralcorp.authguard.legacy1122;

import gg.centralcorp.authguard.adapter.AdapterBootstrap;
import gg.centralcorp.authguard.core.AuthGuardConfig;
import gg.centralcorp.authguard.core.AuthProtocol;
import gg.centralcorp.authguard.core.ClientTicketProvider;
import gg.centralcorp.authguard.core.LegacyFreezeManager;
import gg.centralcorp.authguard.core.ServerAuthVerifier;
import gg.centralcorp.authguard.core.VerificationResult;
import io.netty.buffer.Unpooled;
import net.minecraft.entity.Entity;
import net.minecraft.entity.player.EntityPlayer;
import net.minecraft.entity.player.EntityPlayerMP;
import net.minecraft.network.NetHandlerPlayServer;
import net.minecraft.network.PacketBuffer;
import net.minecraft.server.MinecraftServer;
import net.minecraft.util.text.TextComponentString;
import net.minecraftforge.common.MinecraftForge;
import net.minecraftforge.event.CommandEvent;
import net.minecraftforge.event.ServerChatEvent;
import net.minecraftforge.event.entity.item.ItemTossEvent;
import net.minecraftforge.event.entity.living.LivingAttackEvent;
import net.minecraftforge.event.entity.player.AttackEntityEvent;
import net.minecraftforge.event.entity.player.EntityItemPickupEvent;
import net.minecraftforge.event.entity.player.PlayerInteractEvent;
import net.minecraftforge.event.world.BlockEvent;
import net.minecraftforge.fml.common.FMLCommonHandler;
import net.minecraftforge.fml.common.Mod;
import net.minecraftforge.fml.common.event.FMLPreInitializationEvent;
import net.minecraftforge.fml.common.event.FMLServerStartingEvent;
import net.minecraftforge.fml.common.event.FMLServerStoppingEvent;
import net.minecraftforge.fml.common.eventhandler.EventPriority;
import net.minecraftforge.fml.common.eventhandler.SubscribeEvent;
import net.minecraftforge.fml.common.gameevent.PlayerEvent;
import net.minecraftforge.fml.common.gameevent.TickEvent;
import net.minecraftforge.fml.common.network.FMLEventChannel;
import net.minecraftforge.fml.common.network.FMLNetworkEvent;
import net.minecraftforge.fml.common.network.NetworkRegistry;
import net.minecraftforge.fml.common.network.internal.FMLProxyPacket;
import org.apache.logging.log4j.Logger;

import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.nio.file.Path;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;

/**
 * Forge 1.12.2 adapter for CentralCorp Auth-Guard v1 ({@code cc-ag-v1}) using legacy channel
 * {@code cc_auth}.
 *
 * <p>Uses {@link LegacyFreezeManager} to strictly freeze unauthenticated players (movement, chat,
 * commands, break/place, interact, attack/damage, pickup/toss) until asynchronous verification
 * finishes or {@code auth_timeout_seconds} (default 8s) elapses.
 */
@Mod(
        modid = CentralCorpAuthGuard1122.MOD_ID,
        name = "CentralCorp Auth-Guard",
        version = "27.1.0",
        acceptableRemoteVersions = "*"
)
public final class CentralCorpAuthGuard1122 {

    public static final String MOD_ID = "centralcorp_auth_guard";

    private final LegacyFreezeManager freezeManager = new LegacyFreezeManager();
    private final ConcurrentHashMap<UUID, SpawnSnapshot> frozenPositions =
            new ConcurrentHashMap<UUID, SpawnSnapshot>();

    private FMLEventChannel channel;
    private Logger logger;
    private Path configDir;
    private ServerAuthVerifier verifier;
    private ExecutorService executor;

    @Mod.EventHandler
    public void onPreInit(FMLPreInitializationEvent event) {
        this.logger = event.getModLog();
        this.configDir = event.getModConfigurationDirectory().toPath();
        this.channel = NetworkRegistry.INSTANCE.newEventDrivenChannel(AuthProtocol.CHANNEL_LEGACY);
        this.executor = AdapterBootstrap.createVerificationExecutor(4);

        this.channel.register(this);
        if (FMLCommonHandler.instance().getSide().isClient()) {
            this.channel.register(new CentralCorpAuthGuard1122Client(
                    this.channel,
                    new ClientTicketProvider(),
                    this.executor,
                    this.logger
            ));
        }

        MinecraftForge.EVENT_BUS.register(this);
        logger.info("[CentralCorp Auth-Guard] Forge 1.12.2 initialized on channel '{}'.",
                AuthProtocol.CHANNEL_LEGACY);
    }

    @Mod.EventHandler
    public void onServerStarting(FMLServerStartingEvent event) {
        this.verifier = AdapterBootstrap.createVerifier(
                configDir,
                new java.util.function.Consumer<String>() {
                    @Override
                    public void accept(String msg) {
                        logger.info(msg);
                    }
                },
                new java.util.function.Consumer<String>() {
                    @Override
                    public void accept(String msg) {
                        logger.warn(msg);
                    }
                }
        );
        if (executor == null || executor.isShutdown()) {
            executor = AdapterBootstrap.createVerificationExecutor(4);
        }
    }

    @Mod.EventHandler
    public void onServerStopping(FMLServerStoppingEvent event) {
        freezeManager.clear();
        frozenPositions.clear();
        if (executor != null) {
            executor.shutdownNow();
        }
    }

    @SubscribeEvent
    public void onPlayerLoggedIn(PlayerEvent.PlayerLoggedInEvent event) {
        if (verifier == null || !(event.player instanceof EntityPlayerMP)) {
            return;
        }
        AuthGuardConfig cfg = verifier.getConfig();
        if (cfg.getMode() == AuthGuardConfig.Mode.OFF) {
            return;
        }
        EntityPlayerMP mp = (EntityPlayerMP) event.player;
        UUID uuid = mp.getUniqueID();
        AuthProtocol.Challenge challenge = verifier.createChallenge();
        long timeoutMs = cfg.getAuthTimeoutSeconds() * 1000L;

        freezeManager.beginPending(uuid, mp.getName(), challenge, timeoutMs, System.currentTimeMillis());
        frozenPositions.put(uuid, new SpawnSnapshot(mp.posX, mp.posY, mp.posZ));

        byte[] challengeBytes = AuthProtocol.encodeChallenge(
                challenge.getNonceHex(),
                challenge.getServerId(),
                challenge.getMode()
        );
        channel.sendTo(
                new FMLProxyPacket(new PacketBuffer(Unpooled.wrappedBuffer(challengeBytes)), AuthProtocol.CHANNEL_LEGACY),
                mp
        );
    }

    @SubscribeEvent
    public void onPlayerLoggedOut(PlayerEvent.PlayerLoggedOutEvent event) {
        if (event.player == null) {
            return;
        }
        UUID uuid = event.player.getUniqueID();
        freezeManager.remove(uuid);
        frozenPositions.remove(uuid);
    }

    @SubscribeEvent
    public void onServerPacket(FMLNetworkEvent.ServerCustomPacketEvent event) {
        if (verifier == null || event.getPacket() == null || !AuthProtocol.CHANNEL_LEGACY.equals(event.getPacket().channel())) {
            return;
        }
        if (!(event.getHandler() instanceof NetHandlerPlayServer)) {
            return;
        }
        final EntityPlayerMP mp = ((NetHandlerPlayServer) event.getHandler()).player;
        if (mp == null) {
            return;
        }
        final UUID uuid = mp.getUniqueID();
        final LegacyFreezeManager.PendingAuthState pending = freezeManager.getPending(uuid);
        if (pending == null || !pending.tryClaimSubmission()) {
            return;
        }

        byte[] data = CentralCorpAuthGuard1122Client.readBoundedBytes(
                event.getPacket().payload(),
                AuthProtocol.MAX_PACKET_SIZE
        );
        final AuthGuardConfig cfg = verifier.getConfig();
        final AuthProtocol.Response response;
        try {
            response = AuthProtocol.decodeResponse(data);
        } catch (IllegalArgumentException e) {
            logger.warn("[CentralCorp Auth-Guard] Malformed response from '{}': {}", mp.getName(), e.getMessage());
            scheduleResult(mp, VerificationResult.deny("malformed_packet", cfg.formatKickMessage("malformed_packet", mp.getName())));
            return;
        }

        final String username = mp.getName();
        final String claimedUuid = uuid.toString();
        final String playerIp = extractIp(mp.connection.netManager.getRemoteAddress());
        final AuthProtocol.Challenge challenge = pending.getChallenge();

        try {
            executor.execute(new Runnable() {
                @Override
                public void run() {
                    VerificationResult result = verifier.verifyResponse(challenge, username, claimedUuid, playerIp, response);
                    scheduleResult(mp, result);
                }
            });
        } catch (java.util.concurrent.RejectedExecutionException e) {
            logger.warn("[CentralCorp Auth-Guard] Verification executor saturated; denying '{}'.", username);
            scheduleResult(mp, VerificationResult.deny("panel_unreachable", cfg.formatKickMessage("panel_unreachable", username)));
        }
    }

    private void scheduleResult(final EntityPlayerMP mp, final VerificationResult result) {
        MinecraftServer server = mp.getServer();
        if (server == null) {
            return;
        }
        server.addScheduledTask(new Runnable() {
            @Override
            public void run() {
                finishVerification(mp, result);
            }
        });
    }

    private void finishVerification(EntityPlayerMP mp, VerificationResult result) {
        UUID uuid = mp.getUniqueID();
        if (!freezeManager.isFrozen(uuid)) {
            return;
        }
        String wireMessage = result.isOk()
                ? result.getMessage()
                : AuthGuardConfig.ensureNonEmptyMessage(
                        result.getMessage(),
                        verifier.getConfig().formatKickMessage(result.getCode(), mp.getName())
                );
        byte[] resultBytes = AuthProtocol.encodeResult(result.isOk(), result.getCode(), wireMessage);
        try {
            channel.sendTo(
                    new FMLProxyPacket(new PacketBuffer(Unpooled.wrappedBuffer(resultBytes)), AuthProtocol.CHANNEL_LEGACY),
                    mp
            );
        } catch (Exception ignored) {
            // Player connection may already be closing
        }

        if (result.isOk()) {
            freezeManager.markAuthenticated(uuid);
            frozenPositions.remove(uuid);
            logger.info("[CentralCorp Auth-Guard] Verified '{}' (code={}, offline={}).",
                    mp.getName(), result.getCode(), result.isOfflineVerified());
        } else {
            freezeManager.remove(uuid);
            frozenPositions.remove(uuid);
            safeDisconnect(mp, result.getCode(), wireMessage);
        }
    }

    @SubscribeEvent
    public void onServerTick(TickEvent.ServerTickEvent event) {
        if (event.phase != TickEvent.Phase.END || verifier == null) {
            return;
        }
        List<UUID> expired = freezeManager.findTimedOut(System.currentTimeMillis());
        if (expired.isEmpty()) {
            return;
        }
        MinecraftServer server = FMLCommonHandler.instance().getMinecraftServerInstance();
        AuthGuardConfig cfg = verifier.getConfig();
        for (UUID uuid : expired) {
            EntityPlayerMP mp = (server != null && server.getPlayerList() != null)
                    ? server.getPlayerList().getPlayerByUUID(uuid)
                    : null;
            if (mp == null) {
                freezeManager.remove(uuid);
                frozenPositions.remove(uuid);
                continue;
            }
            if (cfg.getMode() == AuthGuardConfig.Mode.PERMISSIVE) {
                freezeManager.markAuthenticated(uuid);
                frozenPositions.remove(uuid);
                logger.info("[CentralCorp Auth-Guard] Allowing '{}' after auth timeout (PERMISSIVE).", mp.getName());
                continue;
            }
            freezeManager.remove(uuid);
            frozenPositions.remove(uuid);
            safeDisconnect(mp, "missing_ticket_timeout", cfg.formatKickMessage("missing_ticket_timeout", mp.getName()));
        }
    }

    private void safeDisconnect(EntityPlayerMP mp, String code, String rawReason) {
        String reason = AuthGuardConfig.ensureNonEmptyMessage(
                rawReason,
                verifier.getConfig().formatKickMessage(code, mp.getName())
        );
        logger.warn("[CentralCorp Auth-Guard] Denied '{}' (code={}, reason='{}').", mp.getName(), code, reason);
        if (mp.connection != null) {
            mp.connection.disconnect(new TextComponentString(reason));
        }
    }

    @SubscribeEvent
    public void onPlayerTick(TickEvent.PlayerTickEvent event) {
        if (event.phase != TickEvent.Phase.START || !(event.player instanceof EntityPlayerMP)) {
            return;
        }
        EntityPlayerMP mp = (EntityPlayerMP) event.player;
        UUID uuid = mp.getUniqueID();
        if (!freezeManager.isFrozen(uuid)) {
            return;
        }
        SpawnSnapshot snap = frozenPositions.get(uuid);
        if (snap == null) {
            return;
        }
        double dx = mp.posX - snap.x;
        double dy = mp.posY - snap.y;
        double dz = mp.posZ - snap.z;
        if ((dx * dx + dy * dy + dz * dz) > 0.0025D) {
            mp.motionX = 0.0D;
            mp.motionY = 0.0D;
            mp.motionZ = 0.0D;
            mp.connection.setPlayerLocation(snap.x, snap.y, snap.z, mp.rotationYaw, mp.rotationPitch);
        }
    }

    @SubscribeEvent(priority = EventPriority.HIGHEST)
    public void onLivingAttack(LivingAttackEvent event) {
        if (isFrozen(event.getEntityLiving())) {
            event.setCanceled(true);
            return;
        }
        if (event.getSource() != null && isFrozen(event.getSource().getTrueSource())) {
            event.setCanceled(true);
        }
    }

    @SubscribeEvent(priority = EventPriority.HIGHEST)
    public void onAttackEntity(AttackEntityEvent event) {
        if (isFrozen(event.getEntityPlayer()) || isFrozen(event.getTarget())) {
            event.setCanceled(true);
        }
    }

    @SubscribeEvent(priority = EventPriority.HIGHEST)
    public void onPlayerInteract(PlayerInteractEvent event) {
        if (event.isCancelable() && isFrozen(event.getEntityPlayer())) {
            event.setCanceled(true);
        }
    }

    @SubscribeEvent(priority = EventPriority.HIGHEST)
    public void onBlockBreak(BlockEvent.BreakEvent event) {
        if (isFrozen(event.getPlayer())) {
            event.setCanceled(true);
        }
    }

    @SubscribeEvent(priority = EventPriority.HIGHEST)
    public void onBlockPlace(BlockEvent.PlaceEvent event) {
        if (isFrozen(event.getPlayer())) {
            event.setCanceled(true);
        }
    }

    @SubscribeEvent(priority = EventPriority.HIGHEST)
    public void onServerChat(ServerChatEvent event) {
        if (isFrozen(event.getPlayer())) {
            event.setCanceled(true);
        }
    }

    @SubscribeEvent(priority = EventPriority.HIGHEST)
    public void onCommand(CommandEvent event) {
        if (event.getSender() instanceof EntityPlayerMP && isFrozen((EntityPlayerMP) event.getSender())) {
            event.setCanceled(true);
        }
    }

    @SubscribeEvent(priority = EventPriority.HIGHEST)
    public void onItemToss(ItemTossEvent event) {
        if (isFrozen(event.getPlayer())) {
            event.setCanceled(true);
        }
    }

    @SubscribeEvent(priority = EventPriority.HIGHEST)
    public void onItemPickup(EntityItemPickupEvent event) {
        if (isFrozen(event.getEntityPlayer())) {
            event.setCanceled(true);
        }
    }

    private boolean isFrozen(Entity entity) {
        return entity instanceof EntityPlayer && freezeManager.isFrozen(entity.getUniqueID());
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

    private static final class SpawnSnapshot {
        final double x;
        final double y;
        final double z;

        SpawnSnapshot(double x, double y, double z) {
            this.x = x;
            this.y = y;
            this.z = z;
        }
    }
}
