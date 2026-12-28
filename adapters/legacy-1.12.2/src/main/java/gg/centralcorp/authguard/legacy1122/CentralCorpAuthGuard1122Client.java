package gg.centralcorp.authguard.legacy1122;

import gg.centralcorp.authguard.core.AuthProtocol;
import gg.centralcorp.authguard.core.ClientTicketProvider;
import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import net.minecraftforge.fml.common.eventhandler.SubscribeEvent;
import net.minecraftforge.fml.common.network.FMLEventChannel;
import net.minecraftforge.fml.common.network.FMLNetworkEvent;
import net.minecraftforge.fml.common.network.internal.FMLProxyPacket;
import org.apache.logging.log4j.Logger;

import java.util.concurrent.ExecutorService;

/**
 * Client-side {@code cc_auth} packet handler for Forge 1.12.2.
 *
 * <p>Decodes {@code MSG_CHALLENGE}, loads/refreshes the {@code ccag1} ticket asynchronously via
 * {@link ClientTicketProvider}, and replies with {@code MSG_RESPONSE}.
 */
public final class CentralCorpAuthGuard1122Client {

    private final FMLEventChannel channel;
    private final ClientTicketProvider ticketProvider;
    private final ExecutorService executor;
    private final Logger logger;

    public CentralCorpAuthGuard1122Client(
            FMLEventChannel channel,
            ClientTicketProvider ticketProvider,
            ExecutorService executor,
            Logger logger
    ) {
        this.channel = channel;
        this.ticketProvider = ticketProvider;
        this.executor = executor;
        this.logger = logger;
    }

    @SubscribeEvent
    public void onClientPacket(FMLNetworkEvent.ClientCustomPacketEvent event) {
        if (event.getPacket() == null || !AuthProtocol.CHANNEL_LEGACY.equals(event.getPacket().channel())) {
            return;
        }
        final byte[] data = readBoundedBytes(event.getPacket().payload(), AuthProtocol.MAX_PACKET_SIZE);
        if (data == null || data.length < 2) {
            return;
        }
        byte msgId = data[1];
        if (msgId == AuthProtocol.MSG_CHALLENGE) {
            final AuthProtocol.Challenge challenge;
            try {
                challenge = AuthProtocol.decodeChallenge(data);
            } catch (IllegalArgumentException e) {
                logger.warn("[CentralCorp Auth-Guard] Malformed challenge packet: {}", e.getMessage());
                return;
            }
            executor.execute(new Runnable() {
                @Override
                public void run() {
                    byte[] response = ticketProvider.buildResponse(challenge);
                    FMLProxyPacket reply = new FMLProxyPacket(
                            new net.minecraft.network.PacketBuffer(Unpooled.wrappedBuffer(response)),
                            AuthProtocol.CHANNEL_LEGACY
                    );
                    channel.sendToServer(reply);
                }
            });
        } else if (msgId == AuthProtocol.MSG_RESULT) {
            try {
                AuthProtocol.Result result = AuthProtocol.decodeResult(data);
                if (result.isOk()) {
                    logger.info("[CentralCorp Auth-Guard] Authenticated (code={}).", result.getCode());
                } else {
                    logger.warn("[CentralCorp Auth-Guard] Denied (code={}).", result.getCode());
                }
            } catch (IllegalArgumentException e) {
                logger.warn("[CentralCorp Auth-Guard] Malformed result packet: {}", e.getMessage());
            }
        }
    }

    static byte[] readBoundedBytes(ByteBuf buf, int maxBytes) {
        if (buf == null) {
            return null;
        }
        int readable = buf.readableBytes();
        if (readable <= 0 || readable > maxBytes) {
            return null;
        }
        byte[] bytes = new byte[readable];
        buf.getBytes(buf.readerIndex(), bytes);
        return bytes;
    }
}
