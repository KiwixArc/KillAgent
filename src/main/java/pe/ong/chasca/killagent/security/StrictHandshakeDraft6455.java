package pe.ong.chasca.killagent.security;

import org.java_websocket.drafts.Draft;
import org.java_websocket.drafts.Draft_6455;
import org.java_websocket.enums.Role;
import org.java_websocket.exceptions.InvalidHandshakeException;
import org.java_websocket.handshake.HandshakeBuilder;
import org.java_websocket.handshake.Handshakedata;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;

/**
 * Hardened RFC 6455 WebSocket handshake draft that preserves raw {@code Origin} header spacing
 * and blocks duplicate or malformed {@code Origin} headers prior to {@link OriginValidator} checks.
 * <p>
 * {@code Java-WebSocket 1.5.7}'s default {@code Draft.translateHandshakeHttp} strips all leading
 * spaces via {@code .replaceFirst("^ +", "")} and joins duplicate headers with {@code "; "},
 * which can mask leading-space anomalies such as {@code "Origin:  https://chaska.lat"}.
 */
public final class StrictHandshakeDraft6455 extends Draft_6455 {

    @Override
    public Handshakedata translateHandshake(ByteBuffer buf) throws InvalidHandshakeException {
        int startPos = buf.position();
        Handshakedata handshakedata = super.translateHandshake(buf);
        int endPos = buf.position();

        if (getRole() == Role.SERVER && handshakedata instanceof HandshakeBuilder builder) {
            ByteBuffer slice = buf.duplicate();
            slice.position(startPos);
            slice.limit(endPos);
            byte[] headerBytes = new byte[endPos - startPos];
            slice.get(headerBytes);

            String rawHandshake = new String(headerBytes, StandardCharsets.ISO_8859_1);
            String[] lines = rawHandshake.split("\r\n", -1);
            int originCount = 0;

            for (int i = 1; i < lines.length; i++) {
                String line = lines[i];
                if (line.isEmpty()) {
                    break;
                }
                int colonIdx = line.indexOf(':');
                if (colonIdx > 0) {
                    String name = line.substring(0, colonIdx);
                    if (name.trim().equalsIgnoreCase("Origin")) {
                        if (!name.equalsIgnoreCase("Origin")) {
                            throw new InvalidHandshakeException("Malformed Origin header name.");
                        }
                        originCount++;
                        if (originCount > 1) {
                            throw new InvalidHandshakeException(
                                    "Multiple Origin headers are forbidden by Zero Trust policy."
                            );
                        }
                        String afterColon = line.substring(colonIdx + 1);
                        String rawOriginValue = afterColon.startsWith(" ")
                                ? afterColon.substring(1)
                                : afterColon;
                        builder.put("Origin", rawOriginValue);
                    }
                }
            }
        }

        return handshakedata;
    }

    @Override
    public Draft copyInstance() {
        return new StrictHandshakeDraft6455();
    }
}
