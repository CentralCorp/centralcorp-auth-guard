package gg.centralcorp.authguard.paper;

import gg.centralcorp.authguard.adapter.AdapterBootstrap;
import gg.centralcorp.authguard.core.AuthGuardConfig;
import gg.centralcorp.authguard.core.AuthProtocol;
import gg.centralcorp.authguard.core.LegacyFreezeManager;
import gg.centralcorp.authguard.core.ServerAuthVerifier;
import gg.centralcorp.authguard.core.VerificationResult;
import io.papermc.paper.event.player.AsyncChatEvent;
import net.kyori.adventure.text.Component;
import org.bukkit.Location;
import org.bukkit.entity.Entity;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.block.BlockBreakEvent;
import org.bukkit.event.block.BlockPlaceEvent;
import org.bukkit.event.entity.EntityDamageByEntityEvent;
import org.bukkit.event.entity.EntityDamageEvent;
import org.bukkit.event.entity.EntityPickupItemEvent;
import org.bukkit.event.inventory.InventoryClickEvent;
import org.bukkit.event.inventory.InventoryOpenEvent;
import org.bukkit.event.player.PlayerCommandPreprocessEvent;
import org.bukkit.event.player.PlayerDropItemEvent;
import org.bukkit.event.player.PlayerInteractEntityEvent;
import org.bukkit.event.player.PlayerInteractEvent;
import org.bukkit.event.player.PlayerJoinEvent;
import org.bukkit.event.player.PlayerMoveEvent;
import org.bukkit.event.player.PlayerQuitEvent;
import org.bukkit.plugin.java.JavaPlugin;
import org.bukkit.plugin.messaging.PluginMessageListener;
import org.bukkit.potion.PotionEffect;
import org.bukkit.potion.PotionEffectType;
import org.bukkit.scheduler.BukkitTask;

import java.net.InetSocketAddress;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;

/**
 * Paper 1.21+ plugin for CentralCorp Auth-Guard v1 ({@code cc-ag-v1}).
 *
 * <p>Uses post-login {@link LegacyFreezeManager} gating on channel {@code centralcorp:auth}:
 * players are blinded, made invulnerable, and frozen from movement/chat/commands/world/inventory
 * interactions until their {@code ccag1} ticket verifies asynchronously via
 * {@link ServerAuthVerifier} or until {@code auth_timeout_seconds} (default 8s) elapses.
 *
 * <p>Note: For true pre-world login gating on Paper networks, prefer running the Velocity plugin.
 */
public final class CentralCorpAuthGuardPaper extends JavaPlugin implements Listener, PluginMessageListener {

    private static final long CHALLENGE_DELAY_TICKS = 10L;
    private static final long TIMEOUT_SWEEP_PERIOD_TICKS = 20L;

    private final LegacyFreezeManager freezeManager = new LegacyFreezeManager();
    private final Set<UUID> previouslyInvulnerable = ConcurrentHashMap.newKeySet();

    private ServerAuthVerifier verifier;
    private ExecutorService executor;
    private BukkitTask timeoutTask;

    @Override
    public void onEnable() {
        this.verifier = AdapterBootstrap.createVerifier(
                getDataFolder().toPath(),
                msg -> getLogger().info(msg),
                msg -> getLogger().warning(msg)
        );
        this.executor = AdapterBootstrap.createVerificationExecutor(4);

        getServer().getMessenger().registerOutgoingPluginChannel(this, AuthProtocol.CHANNEL_MODERN);
        getServer().getMessenger().registerIncomingPluginChannel(this, AuthProtocol.CHANNEL_MODERN, this);
        getServer().getPluginManager().registerEvents(this, this);

        this.timeoutTask = getServer().getScheduler().runTaskTimer(
                this,
                this::sweepTimedOutPlayers,
                TIMEOUT_SWEEP_PERIOD_TICKS,
                TIMEOUT_SWEEP_PERIOD_TICKS
        );

        getLogger().info("[CentralCorp Auth-Guard] Paper plugin enabled on "
                + AuthProtocol.CHANNEL_MODERN
                + " (mode=" + verifier.getConfig().getMode()
                + ", authTimeoutSeconds=" + verifier.getConfig().getAuthTimeoutSeconds() + ").");
    }

    @Override
    public void onDisable() {
        if (timeoutTask != null) {
            timeoutTask.cancel();
            timeoutTask = null;
        }
        getServer().getMessenger().unregisterIncomingPluginChannel(this, AuthProtocol.CHANNEL_MODERN, this);
        getServer().getMessenger().unregisterOutgoingPluginChannel(this, AuthProtocol.CHANNEL_MODERN);

        for (Player player : getServer().getOnlinePlayers()) {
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

    @EventHandler(priority = EventPriority.LOWEST)
    public void onPlayerJoin(PlayerJoinEvent event) {
        AuthGuardConfig cfg = verifier.getConfig();
        if (cfg.getMode() == AuthGuardConfig.Mode.OFF) {
            return;
        }

        Player player = event.getPlayer();
        UUID uuid = player.getUniqueId();
        AuthProtocol.Challenge challenge = verifier.createChallenge();
        long timeoutMs = cfg.getAuthTimeoutSeconds() * 1000L;
        freezeManager.beginPending(uuid, player.getName(), challenge, timeoutMs, System.currentTimeMillis());

        applyFreezeEffects(player, cfg.getAuthTimeoutSeconds());

        final byte[] challengeBytes = AuthProtocol.encodeChallenge(
                challenge.getNonceHex(),
                challenge.getServerId(),
                challenge.getMode()
        );
        getServer().getScheduler().runTaskLater(this, () -> {
            if (!player.isOnline() || !freezeManager.isFrozen(uuid)) {
                return;
            }
            player.sendPluginMessage(this, AuthProtocol.CHANNEL_MODERN, challengeBytes);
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
    public void onPluginMessageReceived(String channel, Player player, byte[] message) {
        if (!AuthProtocol.CHANNEL_MODERN.equals(channel) || player == null) {
            return;
        }
        UUID uuid = player.getUniqueId();
        LegacyFreezeManager.PendingAuthState pending = freezeManager.getPending(uuid);
        if (pending == null) {
            return;
        }

        AuthGuardConfig cfg = verifier.getConfig();
        AuthProtocol.Response response;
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

        executor.execute(() -> {
            VerificationResult result = verifier.verifyResponse(challenge, username, claimedUuid, playerIp, response);
            getServer().getScheduler().runTask(this, () -> finishVerification(player, result));
        });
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
            player.sendPluginMessage(this, AuthProtocol.CHANNEL_MODERN, resultPacket);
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
            player.kick(Component.text(reason));
        }
    }

    private void applyFreezeEffects(Player player, int authTimeoutSeconds) {
        UUID uuid = player.getUniqueId();
        if (player.isInvulnerable()) {
            previouslyInvulnerable.add(uuid);
        } else {
            previouslyInvulnerable.remove(uuid);
        }
        player.setInvulnerable(true);
        int durationTicks = Math.max(40, (authTimeoutSeconds + 5) * 20);
        player.addPotionEffect(new PotionEffect(PotionEffectType.BLINDNESS, durationTicks, 1, false, false, false));
    }

    private void restorePlayerState(Player player) {
        UUID uuid = player.getUniqueId();
        boolean wasInvuln = previouslyInvulnerable.remove(uuid);
        player.setInvulnerable(wasInvuln);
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
    public void onChat(AsyncChatEvent event) {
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
    public void onPickup(EntityPickupItemEvent event) {
        if (isFrozen(event.getEntity())) {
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
