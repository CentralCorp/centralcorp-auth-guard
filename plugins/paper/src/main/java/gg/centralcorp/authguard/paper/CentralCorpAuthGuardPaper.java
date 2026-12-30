package gg.centralcorp.authguard.paper;

import gg.centralcorp.authguard.adapter.AdapterBootstrap;
import gg.centralcorp.authguard.core.AuthGuardConfig;
import gg.centralcorp.authguard.core.AuthProtocol;
import gg.centralcorp.authguard.core.LegacyFreezeManager;
import gg.centralcorp.authguard.core.ServerAuthVerifier;
import gg.centralcorp.authguard.core.VerificationResult;
import org.bukkit.Bukkit;
import org.bukkit.Location;
import org.bukkit.Server;
import org.bukkit.entity.Entity;
import org.bukkit.entity.Player;
import org.bukkit.event.Cancellable;
import org.bukkit.event.Event;
import org.bukkit.event.EventException;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.block.BlockBreakEvent;
import org.bukkit.event.block.BlockPlaceEvent;
import org.bukkit.event.entity.EntityDamageByEntityEvent;
import org.bukkit.event.entity.EntityDamageEvent;
import org.bukkit.event.inventory.InventoryClickEvent;
import org.bukkit.event.inventory.InventoryOpenEvent;
import org.bukkit.event.player.AsyncPlayerChatEvent;
import org.bukkit.event.player.PlayerCommandPreprocessEvent;
import org.bukkit.event.player.PlayerDropItemEvent;
import org.bukkit.event.player.PlayerInteractEntityEvent;
import org.bukkit.event.player.PlayerInteractEvent;
import org.bukkit.event.player.PlayerJoinEvent;
import org.bukkit.event.player.PlayerMoveEvent;
import org.bukkit.event.player.PlayerQuitEvent;
import org.bukkit.plugin.EventExecutor;
import org.bukkit.plugin.java.JavaPlugin;
import org.bukkit.plugin.messaging.PluginMessageListener;
import org.bukkit.potion.PotionEffect;
import org.bukkit.potion.PotionEffectType;
import org.bukkit.scheduler.BukkitTask;

import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.net.InetSocketAddress;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;

/**
 * Universal Bukkit / Spigot / Paper plugin (1.7.10 through 26.x, Java 8+) for
 * CentralCorp Auth-Guard v1 ({@code cc-ag-v1}).
 *
 * <p>Uses post-login {@link LegacyFreezeManager} gating with automatic plugin-channel selection:
 * {@code centralcorp:auth} on 1.13+ servers and {@code cc_auth} on 1.7.10-1.12.2 servers.
 * Players are blinded, made invulnerable (when supported), and frozen from movement, chat,
 * commands, world, and inventory interactions until their {@code ccag1} ticket verifies
 * asynchronously via {@link ServerAuthVerifier} or until {@code auth_timeout_seconds} elapses.
 *
 * <p>Note: For true pre-world login gating on 1.13+ Paper networks, prefer running the Velocity plugin.
 */
public final class CentralCorpAuthGuardPaper extends JavaPlugin implements Listener, PluginMessageListener {

    private static final long CHALLENGE_DELAY_TICKS = 10L;
    private static final long TIMEOUT_SWEEP_PERIOD_TICKS = 20L;

    private final LegacyFreezeManager freezeManager = new LegacyFreezeManager();
    private final Set<UUID> previouslyInvulnerable = ConcurrentHashMap.newKeySet();

    private ServerAuthVerifier verifier;
    private ExecutorService executor;
    private BukkitTask timeoutTask;
    private String activeChannel = AuthProtocol.CHANNEL_MODERN;

    // Reflection helpers for cross-version compatibility (1.7.10 through 26.x)
    private Method getOnlinePlayersMethod;
    private Method isInvulnerableMethod;
    private Method setInvulnerableMethod;
    private Constructor<PotionEffect> potionEffectCtor6;
    private Constructor<PotionEffect> potionEffectCtor5;

    @Override
    public void onEnable() {
        initCompatHelpers();

        this.verifier = AdapterBootstrap.createVerifier(
                getDataFolder().toPath(),
                msg -> getLogger().info(msg),
                msg -> getLogger().warning(msg)
        );
        this.executor = AdapterBootstrap.createVerificationExecutor(4);

        this.activeChannel = registerCompatibleChannel();
        getServer().getPluginManager().registerEvents(this, this);
        registerPickupListener();

        this.timeoutTask = getServer().getScheduler().runTaskTimer(
                this,
                this::sweepTimedOutPlayers,
                TIMEOUT_SWEEP_PERIOD_TICKS,
                TIMEOUT_SWEEP_PERIOD_TICKS
        );

        getLogger().info("[CentralCorp Auth-Guard] Paper/Spigot plugin enabled on "
                + activeChannel
                + " (mc=" + Bukkit.getBukkitVersion()
                + ", mode=" + verifier.getConfig().getMode()
                + ", authTimeoutSeconds=" + verifier.getConfig().getAuthTimeoutSeconds() + ").");
    }

    @Override
    public void onDisable() {
        if (timeoutTask != null) {
            timeoutTask.cancel();
            timeoutTask = null;
        }
        try {
            getServer().getMessenger().unregisterIncomingPluginChannel(this, activeChannel, this);
            getServer().getMessenger().unregisterOutgoingPluginChannel(this, activeChannel);
        } catch (Exception ignored) {
            // Best-effort cleanup across legacy versions
        }

        for (Player player : getOnlinePlayersCompat()) {
            if (freezeManager.isFrozen(player.getUniqueId())) {
                restorePlayerState(player);
            }
        }
        freezeManager.clear();
        previouslyInvulnerable.clear();
        if (executor != null) {
            executor.shutdownNow();
        }
    }

    private void initCompatHelpers() {
        try {
            getOnlinePlayersMethod = Server.class.getMethod("getOnlinePlayers");
        } catch (Exception ignored) {
            getOnlinePlayersMethod = null;
        }
        try {
            isInvulnerableMethod = Entity.class.getMethod("isInvulnerable");
            setInvulnerableMethod = Entity.class.getMethod("setInvulnerable", boolean.class);
        } catch (Exception ignored) {
            isInvulnerableMethod = null;
            setInvulnerableMethod = null;
        }
        try {
            potionEffectCtor6 = PotionEffect.class.getConstructor(
                    PotionEffectType.class, int.class, int.class, boolean.class, boolean.class, boolean.class);
        } catch (Exception ignored) {
            potionEffectCtor6 = null;
        }
        try {
            potionEffectCtor5 = PotionEffect.class.getConstructor(
                    PotionEffectType.class, int.class, int.class, boolean.class, boolean.class);
        } catch (Exception ignored) {
            potionEffectCtor5 = null;
        }
    }

    private String registerCompatibleChannel() {
        boolean isLegacyMc = isPre113Server(Bukkit.getBukkitVersion());
        String preferred = isLegacyMc ? AuthProtocol.CHANNEL_LEGACY : AuthProtocol.CHANNEL_MODERN;
        String fallback = isLegacyMc ? AuthProtocol.CHANNEL_MODERN : AuthProtocol.CHANNEL_LEGACY;

        if (tryRegisterChannel(preferred)) {
            return preferred;
        }
        if (tryRegisterChannel(fallback)) {
            return fallback;
        }
        throw new IllegalStateException("Could not register either Auth-Guard plugin channel ("
                + preferred + " or " + fallback + ")");
    }

    private boolean tryRegisterChannel(String channel) {
        try {
            getServer().getMessenger().registerOutgoingPluginChannel(this, channel);
            getServer().getMessenger().registerIncomingPluginChannel(this, channel, this);
            return true;
        } catch (IllegalArgumentException e) {
            try {
                getServer().getMessenger().unregisterOutgoingPluginChannel(this, channel);
            } catch (Exception ignored) {
                // Ignore cleanup failure
            }
            return false;
        }
    }

    /**
     * Returns true for Minecraft 1.7.x - 1.12.x where namespaced {@code :} plugin channels
     * are rejected by the protocol.
     */
    static boolean isPre113Server(String bukkitVersion) {
        if (bukkitVersion == null) {
            return false;
        }
        try {
            String core = bukkitVersion.split("-", 2)[0];
            String[] parts = core.split("\\.");
            int major = Integer.parseInt(parts[0]);
            if (major >= 2) {
                return false; // 26.x+
            }
            int minor = parts.length > 1 ? Integer.parseInt(parts[1]) : 0;
            return major == 1 && minor < 13;
        } catch (Exception ignored) {
            return false;
        }
    }

    @SuppressWarnings("unchecked")
    private void registerPickupListener() {
        // 1.12+ uses EntityPickupItemEvent; 1.7.10-1.11.2 uses PlayerPickupItemEvent.
        String[] candidates = new String[] {
                "org.bukkit.event.entity.EntityPickupItemEvent",
                "org.bukkit.event.player.PlayerPickupItemEvent"
        };
        for (String className : candidates) {
            try {
                Class<?> raw = Class.forName(className);
                if (!Event.class.isAssignableFrom(raw)) {
                    continue;
                }
                Class<? extends Event> eventClass = (Class<? extends Event>) raw;
                final Method actorGetter = "org.bukkit.event.entity.EntityPickupItemEvent".equals(className)
                        ? raw.getMethod("getEntity")
                        : raw.getMethod("getPlayer");
                getServer().getPluginManager().registerEvent(
                        eventClass,
                        this,
                        EventPriority.LOWEST,
                        new EventExecutor() {
                            @Override
                            public void execute(Listener listener, Event event) throws EventException {
                                if (!eventClass.isInstance(event) || !(event instanceof Cancellable)) {
                                    return;
                                }
                                try {
                                    Object actor = actorGetter.invoke(event);
                                    if (actor instanceof Entity && isFrozen((Entity) actor)) {
                                        ((Cancellable) event).setCancelled(true);
                                    }
                                } catch (Exception e) {
                                    throw new EventException(e);
                                }
                            }
                        },
                        this,
                        true
                );
                return;
            } catch (ClassNotFoundException ignored) {
                // Try legacy fallback
            } catch (Exception e) {
                getLogger().warning("[CentralCorp Auth-Guard] Could not hook pickup event " + className + ": " + e.getMessage());
            }
        }
    }

    @SuppressWarnings("unchecked")
    private Collection<Player> getOnlinePlayersCompat() {
        if (getOnlinePlayersMethod != null) {
            try {
                Object res = getOnlinePlayersMethod.invoke(getServer());
                if (res instanceof Collection) {
                    return new ArrayList<Player>((Collection<? extends Player>) res);
                }
                if (res instanceof Player[]) {
                    return Arrays.asList((Player[]) res);
                }
            } catch (Exception ignored) {
                // Fall through
            }
        }
        return Collections.emptyList();
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onPlayerJoin(PlayerJoinEvent event) {
        AuthGuardConfig cfg = verifier.getConfig();
        if (cfg.getMode() == AuthGuardConfig.Mode.OFF) {
            return;
        }

        final Player player = event.getPlayer();
        final UUID uuid = player.getUniqueId();
        AuthProtocol.Challenge challenge = verifier.createChallenge();
        long timeoutMs = cfg.getAuthTimeoutSeconds() * 1000L;
        freezeManager.beginPending(uuid, player.getName(), challenge, timeoutMs, System.currentTimeMillis());

        applyFreezeEffects(player, cfg.getAuthTimeoutSeconds());

        final byte[] challengeBytes = AuthProtocol.encodeChallenge(
                challenge.getNonceHex(),
                challenge.getServerId(),
                challenge.getMode()
        );
        getServer().getScheduler().runTaskLater(this, new Runnable() {
            @Override
            public void run() {
                if (!player.isOnline() || !freezeManager.isFrozen(uuid)) {
                    return;
                }
                player.sendPluginMessage(CentralCorpAuthGuardPaper.this, activeChannel, challengeBytes);
            }
        }, CHALLENGE_DELAY_TICKS);
    }

    @EventHandler
    public void onPlayerQuit(PlayerQuitEvent event) {
        Player player = event.getPlayer();
        UUID uuid = player.getUniqueId();
        LegacyFreezeManager.PendingAuthState removed = freezeManager.remove(uuid);
        if (removed != null) {
            restorePlayerState(player);
        } else {
            previouslyInvulnerable.remove(uuid);
        }
    }

    @Override
    public void onPluginMessageReceived(String channel, final Player player, byte[] message) {
        if (!activeChannel.equals(channel) || player == null) {
            return;
        }
        UUID uuid = player.getUniqueId();
        LegacyFreezeManager.PendingAuthState pending = freezeManager.getPending(uuid);
        if (pending == null || !pending.tryClaimSubmission()) {
            return;
        }

        AuthGuardConfig cfg = verifier.getConfig();
        final AuthProtocol.Response response;
        try {
            response = AuthProtocol.decodeResponse(message);
        } catch (IllegalArgumentException e) {
            getLogger().warning("[CentralCorp Auth-Guard] Malformed response from '" + player.getName() + "': " + e.getMessage());
            finishVerification(player, VerificationResult.deny("malformed_packet", cfg.formatKickMessage("malformed_packet", player.getName())));
            return;
        }

        final String username = player.getName();
        final String claimedUuid = uuid.toString();
        final String playerIp = extractIp(player.getAddress());
        final AuthProtocol.Challenge challenge = pending.getChallenge();

        try {
            executor.execute(new Runnable() {
                @Override
                public void run() {
                    final VerificationResult result = verifier.verifyResponse(challenge, username, claimedUuid, playerIp, response);
                    getServer().getScheduler().runTask(CentralCorpAuthGuardPaper.this, new Runnable() {
                        @Override
                        public void run() {
                            finishVerification(player, result);
                        }
                    });
                }
            });
        } catch (java.util.concurrent.RejectedExecutionException e) {
            getLogger().warning("[CentralCorp Auth-Guard] Verification executor saturated; denying '" + username + "'.");
            finishVerification(player, VerificationResult.deny("panel_unreachable", cfg.formatKickMessage("panel_unreachable", username)));
        }
    }

    private void finishVerification(Player player, VerificationResult result) {
        UUID uuid = player.getUniqueId();
        if (!player.isOnline() || !freezeManager.isFrozen(uuid)) {
            return;
        }

        String wireMessage = result.isOk()
                ? result.getMessage()
                : AuthGuardConfig.ensureNonEmptyMessage(
                        result.getMessage(),
                        verifier.getConfig().formatKickMessage(result.getCode(), player.getName())
                );
        byte[] resultPacket = AuthProtocol.encodeResult(result.isOk(), result.getCode(), wireMessage);
        try {
            player.sendPluginMessage(this, activeChannel, resultPacket);
        } catch (Exception ignored) {
            // Player channel may already be closing
        }

        if (result.isOk()) {
            freezeManager.markAuthenticated(uuid);
            restorePlayerState(player);
            getLogger().info("[CentralCorp Auth-Guard] Verified '" + player.getName()
                    + "' (code=" + result.getCode() + ", offline=" + result.isOfflineVerified() + ").");
        } else {
            freezeManager.remove(uuid);
            restorePlayerState(player);
            safeKick(player, result.getCode(), wireMessage);
        }
    }

    private void sweepTimedOutPlayers() {
        AuthGuardConfig cfg = verifier.getConfig();
        List<UUID> expired = freezeManager.findTimedOut(System.currentTimeMillis());
        for (UUID uuid : expired) {
            Player player = getServer().getPlayer(uuid);
            if (player == null || !player.isOnline()) {
                freezeManager.remove(uuid);
                previouslyInvulnerable.remove(uuid);
                continue;
            }
            if (cfg.getMode() == AuthGuardConfig.Mode.PERMISSIVE) {
                freezeManager.markAuthenticated(uuid);
                restorePlayerState(player);
                getLogger().info("[CentralCorp Auth-Guard] Allowing '" + player.getName()
                        + "' after auth timeout (PERMISSIVE).");
                continue;
            }
            freezeManager.remove(uuid);
            restorePlayerState(player);
            safeKick(player, "missing_ticket_timeout", cfg.formatKickMessage("missing_ticket_timeout", player.getName()));
        }
    }

    private void safeKick(Player player, String code, String rawReason) {
        String reason = AuthGuardConfig.ensureNonEmptyMessage(
                rawReason,
                verifier.getConfig().formatKickMessage(code, player.getName())
        );
        getLogger().warning("[CentralCorp Auth-Guard] Denied '" + player.getName()
                + "' (code=" + code + ", reason='" + reason + "').");
        if (player.isOnline()) {
            player.kickPlayer(reason);
        }
    }

    private void applyFreezeEffects(Player player, int authTimeoutSeconds) {
        UUID uuid = player.getUniqueId();
        if (isInvulnerableCompat(player)) {
            previouslyInvulnerable.add(uuid);
        } else {
            previouslyInvulnerable.remove(uuid);
        }
        setInvulnerableCompat(player, true);
        int durationTicks = Math.max(40, (authTimeoutSeconds + 5) * 20);
        player.addPotionEffect(createBlindnessEffect(durationTicks));
    }

    private PotionEffect createBlindnessEffect(int durationTicks) {
        try {
            if (potionEffectCtor6 != null) {
                return potionEffectCtor6.newInstance(PotionEffectType.BLINDNESS, durationTicks, 1, false, false, false);
            }
            if (potionEffectCtor5 != null) {
                return potionEffectCtor5.newInstance(PotionEffectType.BLINDNESS, durationTicks, 1, false, false);
            }
        } catch (Exception ignored) {
            // Fall through to 3-arg constructor (1.7.10+)
        }
        return new PotionEffect(PotionEffectType.BLINDNESS, durationTicks, 1);
    }

    private boolean isInvulnerableCompat(Player player) {
        if (isInvulnerableMethod == null) {
            return false;
        }
        try {
            Object v = isInvulnerableMethod.invoke(player);
            return Boolean.TRUE.equals(v);
        } catch (Exception ignored) {
            return false;
        }
    }

    private void setInvulnerableCompat(Player player, boolean value) {
        if (setInvulnerableMethod == null) {
            return;
        }
        try {
            setInvulnerableMethod.invoke(player, Boolean.valueOf(value));
        } catch (Exception ignored) {
            // No-op on 1.7.10-1.8.8 (EntityDamageEvent listener cancels damage)
        }
    }

    private void restorePlayerState(Player player) {
        UUID uuid = player.getUniqueId();
        boolean wasInvuln = previouslyInvulnerable.remove(uuid);
        setInvulnerableCompat(player, wasInvuln);
        player.removePotionEffect(PotionEffectType.BLINDNESS);
    }

    private boolean isFrozen(Player player) {
        return player != null && freezeManager.isFrozen(player.getUniqueId());
    }

    private boolean isFrozen(Entity entity) {
        return entity instanceof Player && freezeManager.isFrozen(entity.getUniqueId());
    }

    @EventHandler(priority = EventPriority.LOWEST, ignoreCancelled = true)
    public void onMove(PlayerMoveEvent event) {
        if (!isFrozen(event.getPlayer())) {
            return;
        }
        Location from = event.getFrom();
        Location to = event.getTo();
        if (to != null && (from.getX() != to.getX() || from.getY() != to.getY() || from.getZ() != to.getZ())) {
            Location locked = from.clone();
            locked.setYaw(to.getYaw());
            locked.setPitch(to.getPitch());
            event.setTo(locked);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST, ignoreCancelled = true)
    public void onChat(AsyncPlayerChatEvent event) {
        if (isFrozen(event.getPlayer())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST, ignoreCancelled = true)
    public void onCommand(PlayerCommandPreprocessEvent event) {
        if (isFrozen(event.getPlayer())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST, ignoreCancelled = true)
    public void onBlockBreak(BlockBreakEvent event) {
        if (isFrozen(event.getPlayer())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST, ignoreCancelled = true)
    public void onBlockPlace(BlockPlaceEvent event) {
        if (isFrozen(event.getPlayer())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST, ignoreCancelled = true)
    public void onInteract(PlayerInteractEvent event) {
        if (isFrozen(event.getPlayer())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST, ignoreCancelled = true)
    public void onInteractEntity(PlayerInteractEntityEvent event) {
        if (isFrozen(event.getPlayer())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST, ignoreCancelled = true)
    public void onInventoryClick(InventoryClickEvent event) {
        if (isFrozen(event.getWhoClicked())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST, ignoreCancelled = true)
    public void onInventoryOpen(InventoryOpenEvent event) {
        if (isFrozen(event.getPlayer())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST, ignoreCancelled = true)
    public void onDrop(PlayerDropItemEvent event) {
        if (isFrozen(event.getPlayer())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST, ignoreCancelled = true)
    public void onDamage(EntityDamageEvent event) {
        if (isFrozen(event.getEntity())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST, ignoreCancelled = true)
    public void onDamageByEntity(EntityDamageByEntityEvent event) {
        if (isFrozen(event.getDamager()) || isFrozen(event.getEntity())) {
            event.setCancelled(true);
        }
    }

    private static String extractIp(InetSocketAddress addr) {
        if (addr != null && addr.getAddress() != null) {
            return addr.getAddress().getHostAddress();
        }
        return null;
    }
}
