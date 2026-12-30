package gg.centralcorp.authguard.legacy1710;

import cpw.mods.fml.common.FMLCommonHandler;
import cpw.mods.fml.common.Mod;
import cpw.mods.fml.common.event.FMLPreInitializationEvent;
import cpw.mods.fml.common.event.FMLServerStartingEvent;
import cpw.mods.fml.common.event.FMLServerStoppingEvent;
import cpw.mods.fml.common.eventhandler.EventPriority;
import cpw.mods.fml.common.eventhandler.SubscribeEvent;
import cpw.mods.fml.common.gameevent.PlayerEvent;
import cpw.mods.fml.common.gameevent.TickEvent;
import cpw.mods.fml.common.network.FMLEventChannel;
import cpw.mods.fml.common.network.FMLNetworkEvent;
import cpw.mods.fml.common.network.NetworkRegistry;
import cpw.mods.fml.common.network.internal.FMLProxyPacket;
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
import net.minecraft.server.MinecraftServer;
import net.minecraftforge.common.MinecraftForge;
import net.minecraftforge.event.CommandEvent;
import net.minecraftforge.event.ServerChatEvent;
import net.minecraftforge.event.entity.item.ItemTossEvent;
import net.minecraftforge.event.entity.living.LivingAttackEvent;
import net.minecraftforge.event.entity.player.AttackEntityEvent;
import net.minecraftforge.event.entity.player.EntityItemPickupEvent;
import net.minecraftforge.event.entity.player.PlayerInteractEvent;
import net.minecraftforge.event.world.BlockEvent;
import org.apache.logging.log4j.Logger;

import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.nio.file.Path;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.ExecutorService;

/**
 * Forge 1.7.10 adapter for CentralCorp Auth-Guard v1 ({@code cc-ag-v1}) using legacy channel
 * {@code cc_auth} (<= 20 chars limit of 1.7.10 {@link FMLProxyPacket}).
 *
 * <p>Uses {@link LegacyFreezeManager} to strictly freeze unauthenticated players until their
 * ticket verifies asynchronously or {@code auth_timeout_seconds} (default 8s) expires.
 */
@Mod(
        modid = CentralCorpAuthGuard1710.MOD_ID,
        name = "CentralCorp Auth-Guard",
        version = "27.1.0",
        acceptableRemoteVersions = "*"
)
public final class CentralCorpAuthGuard1710 {

    public static final String MOD_ID = "centralcorp_auth_guard";

    private final LegacyFreezeManager freezeManager = new LegacyFreezeManager();
    private final ConcurrentHashMap<UUID, SpawnSnapshot> frozenPositions =
            new ConcurrentHashMap<UUID, SpawnSnapshot>();
    private final ConcurrentLinkedQueue<Runnable> serverMainQueue =
            new ConcurrentLinkedQueue<Runnable>();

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
            this.channel.register(new CentralCorpAuthGuard1710Client(
                    this.channel,
                    new ClientTicketProvider(),
                    this.executor,
                    this.logger
            ));
        }

        FMLCommonHandler.instance().bus().register(this);
        MinecraftForge.EVENT_BUS.register(this);

        logger.info("[CentralCorp Auth-Guard] Forge 1.7.10 initialized on channel '"
                + AuthProtocol.CHANNEL_LEGACY + "'.");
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
        serverMainQueue.clear();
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

        freezeManager.beginPending(uuid, mp.getCommandSenderName(), challenge, timeoutMs, System.currentTimeMillis());
        frozenPositions.put(uuid, new SpawnSnapshot(mp.posX, mp.posY, mp.posZ));

        byte[] challengeBytes = AuthProtocol.encodeChallenge(
                challenge.getNonceHex(),
                challenge.getServerId(),
                challenge.getMode()
        );
        channel.sendTo(
                new FMLProxyPacket(Unpooled.wrappedBuffer(challengeBytes), AuthProtocol.CHANNEL_LEGACY),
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
        if (verifier == null || event.packet == null || !AuthProtocol.CHANNEL_LEGACY.equals(event.packet.channel())) {
            return;
        }
        if (!(event.handler instanceof NetHandlerPlayServer)) {
            return;
        }
        final EntityPlayerMP mp = ((NetHandlerPlayServer) event.handler).playerEntity;
        if (mp == null) {
            return;
        }
        final UUID uuid = mp.getUniqueID();
        final LegacyFreezeManager.PendingAuthState pending = freezeManager.getPending(uuid);
        if (pending == null || !pending.tryClaimSubmission()) {
            return;
        }

        byte[] data = CentralCorpAuthGuard1710Client.readBoundedBytes(
                event.packet.payload(),
                AuthProtocol.MAX_PACKET_SIZE
        );
        final AuthGuardConfig cfg = verifier.getConfig();
        final AuthProtocol.Response response;
        try {
            response = AuthProtocol.decodeResponse(data);
        } catch (IllegalArgumentException e) {
            logger.warn("[CentralCorp Auth-Guard] Malformed response from '" + mp.getCommandSenderName()
                    + "': " + e.getMessage());
            enqueueResult(mp, VerificationResult.deny("malformed_packet", cfg.formatKickMessage("malformed_packet", mp.getCommandSenderName())));
            return;
        }

        final String username = mp.getCommandSenderName();
        final String claimedUuid = uuid.toString();
        final String playerIp = extractIp(mp.playerNetServerHandler.netManager.getSocketAddress());
        final AuthProtocol.Challenge challenge = pending.getChallenge();

        try {
            executor.execute(new Runnable() {
                @Override
                public void run() {
                    VerificationResult result = verifier.verifyResponse(challenge, username, claimedUuid, playerIp, response);
                    enqueueResult(mp, result);
                }
            });
        } catch (java.util.concurrent.RejectedExecutionException e) {
            logger.warn("[CentralCorp Auth-Guard] Verification executor saturated; denying '" + username + "'.");
            enqueueResult(mp, VerificationResult.deny("panel_unreachable", cfg.formatKickMessage("panel_unreachable", username)));
        }
    }

    private void enqueueResult(final EntityPlayerMP mp, final VerificationResult result) {
        serverMainQueue.add(new Runnable() {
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
                        verifier.getConfig().formatKickMessage(result.getCode(), mp.getCommandSenderName())
                );
        byte[] resultBytes = AuthProtocol.encodeResult(result.isOk(), result.getCode(), wireMessage);
        try {
            channel.sendTo(
                    new FMLProxyPacket(Unpooled.wrappedBuffer(resultBytes), AuthProtocol.CHANNEL_LEGACY),
                    mp
            );
        } catch (Exception ignored) {
            // Player channel may already be closing
        }

        if (result.isOk()) {
            freezeManager.markAuthenticated(uuid);
            frozenPositions.remove(uuid);
            logger.info("[CentralCorp Auth-Guard] Verified '" + mp.getCommandSenderName()
                    + "' (code=" + result.getCode() + ", offline=" + result.isOfflineVerified() + ").");
        } else {
            freezeManager.remove(uuid);
            frozenPositions.remove(uuid);
            safeKick(mp, result.getCode(), wireMessage);
        }
    }

    @SubscribeEvent
    public void onServerTick(TickEvent.ServerTickEvent event) {
        if (event.phase != TickEvent.Phase.END) {
            return;
        }
        Runnable task;
        while ((task = serverMainQueue.poll()) != null) {
            task.run();
        }
        if (verifier == null) {
            return;
        }
        List<UUID> expired = freezeManager.findTimedOut(System.currentTimeMillis());
        if (expired.isEmpty()) {
            return;
        }
        MinecraftServer server = MinecraftServer.getServer();
        AuthGuardConfig cfg = verifier.getConfig();
        for (UUID uuid : expired) {
            EntityPlayerMP mp = findPlayer(server, uuid);
            if (mp == null) {
                freezeManager.remove(uuid);
                frozenPositions.remove(uuid);
                continue;
            }
            if (cfg.getMode() == AuthGuardConfig.Mode.PERMISSIVE) {
                freezeManager.markAuthenticated(uuid);
                frozenPositions.remove(uuid);
                logger.info("[CentralCorp Auth-Guard] Allowing '" + mp.getCommandSenderName()
                        + "' after auth timeout (PERMISSIVE).");
                continue;
            }
            freezeManager.remove(uuid);
            frozenPositions.remove(uuid);
            safeKick(mp, "missing_ticket_timeout", cfg.formatKickMessage("missing_ticket_timeout", mp.getCommandSenderName()));
        }
    }

    private void safeKick(EntityPlayerMP mp, String code, String rawReason) {
        String reason = AuthGuardConfig.ensureNonEmptyMessage(
                rawReason,
                verifier.getConfig().formatKickMessage(code, mp.getCommandSenderName())
        );
        logger.warn("[CentralCorp Auth-Guard] Denied '" + mp.getCommandSenderName()
                + "' (code=" + code + ", reason='" + reason + "').");
        if (mp.playerNetServerHandler != null) {
            mp.playerNetServerHandler.kickPlayerFromServer(reason);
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
            mp.playerNetServerHandler.setPlayerLocation(snap.x, snap.y, snap.z, mp.rotationYaw, mp.rotationPitch);
        }
    }

    @SubscribeEvent(priority = EventPriority.HIGHEST)
    public void onLivingAttack(LivingAttackEvent event) {
        if (isFrozen(event.entityLiving)) {
            event.setCanceled(true);
            return;
        }
        if (event.source != null && isFrozen(event.source.getEntity())) {
            event.setCanceled(true);
        }
    }

    @SubscribeEvent(priority = EventPriority.HIGHEST)
    public void onAttackEntity(AttackEntityEvent event) {
        if (isFrozen(event.entityPlayer) || isFrozen(event.target)) {
            event.setCanceled(true);
        }
    }

    @SubscribeEvent(priority = EventPriority.HIGHEST)
    public void onPlayerInteract(PlayerInteractEvent event) {
        if (isFrozen(event.entityPlayer)) {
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
        if (isFrozen(event.player)) {
            event.setCanceled(true);
        }
    }

    @SubscribeEvent(priority = EventPriority.HIGHEST)
    public void onServerChat(ServerChatEvent event) {
        if (isFrozen(event.player)) {
            event.setCanceled(true);
        }
    }

    @SubscribeEvent(priority = EventPriority.HIGHEST)
    public void onCommand(CommandEvent event) {
        if (event.sender instanceof EntityPlayerMP && isFrozen((EntityPlayerMP) event.sender)) {
            event.setCanceled(true);
        }
    }

    @SubscribeEvent(priority = EventPriority.HIGHEST)
    public void onItemToss(ItemTossEvent event) {
        if (isFrozen(event.player)) {
            event.setCanceled(true);
        }
    }

    @SubscribeEvent(priority = EventPriority.HIGHEST)
    public void onItemPickup(EntityItemPickupEvent event) {
        if (isFrozen(event.entityPlayer)) {
            event.setCanceled(true);
        }
    }

    private boolean isFrozen(Entity entity) {
        return entity instanceof EntityPlayer && freezeManager.isFrozen(entity.getUniqueID());
    }

    @SuppressWarnings("unchecked")
    private static EntityPlayerMP findPlayer(MinecraftServer server, UUID uuid) {
        if (server == null || server.getConfigurationManager() == null) {
            return null;
        }
        List<EntityPlayerMP> players = server.getConfigurationManager().playerEntityList;
        for (EntityPlayerMP mp : players) {
            if (uuid.equals(mp.getUniqueID())) {
                return mp;
            }
        }
        return null;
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
