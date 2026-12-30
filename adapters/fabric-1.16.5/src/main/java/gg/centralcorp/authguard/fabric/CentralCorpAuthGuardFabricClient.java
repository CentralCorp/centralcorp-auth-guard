package gg.centralcorp.authguard.fabric;

import gg.centralcorp.authguard.core.AuthProtocol;
import gg.centralcorp.authguard.core.ClientTicketProvider;
import io.netty.buffer.Unpooled;
import net.fabricmc.api.ClientModInitializer;
import net.fabricmc.fabric.api.client.networking.v1.ClientLoginNetworking;
import net.minecraft.network.FriendlyByteBuf;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import java.util.concurrent.CompletableFuture;

/**
 * Fabric 1.16.5 client-side Login Query responder for CentralCorp Auth-Guard v1 ({@code cc-ag-v1}).
 */
public final class CentralCorpAuthGuardFabricClient implements ClientModInitializer {

    private static final Logger LOGGER = LogManager.getLogger("CentralCorpAuthGuardClient");
    private final ClientTicketProvider ticketProvider = new ClientTicketProvider();

    @Override
    public void onInitializeClient() {
        ticketProvider.loadInitialFileIfNeeded();

        ClientLoginNetworking.registerGlobalReceiver(
                CentralCorpAuthGuardFabric.CHANNEL,
                (client, handler, buf, listenerAdder) -> {
                    int readable = buf.readableBytes();
                    if (readable <= 0 || readable > AuthProtocol.MAX_PACKET_SIZE) {
                        LOGGER.warn("[CentralCorp Auth-Guard] Invalid login challenge size: {} bytes", readable);
                        return CompletableFuture.completedFuture(
                                new FriendlyByteBuf(Unpooled.wrappedBuffer(AuthProtocol.encodeResponse("", "", "")))
                        );
                    }
                    byte[] raw = new byte[readable];
                    buf.readBytes(raw);
                    return CompletableFuture.supplyAsync(() -> {
                        try {
                            AuthProtocol.Challenge challenge = AuthProtocol.decodeChallenge(raw);
                            byte[] responseBytes = ticketProvider.buildResponse(challenge);
                            return new FriendlyByteBuf(Unpooled.wrappedBuffer(responseBytes));
                        } catch (IllegalArgumentException e) {
                            LOGGER.warn("[CentralCorp Auth-Guard] Invalid login challenge: {}", e.getMessage());
                            return new FriendlyByteBuf(Unpooled.wrappedBuffer(AuthProtocol.encodeResponse("", "", "")));
                        }
                    });
                }
        );

        LOGGER.info("[CentralCorp Auth-Guard] Fabric 1.16.5 client Login Query responder initialized.");
    }
}
