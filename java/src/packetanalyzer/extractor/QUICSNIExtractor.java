package packetanalyzer.extractor;

import java.util.Optional;

public class QUICSNIExtractor {
    public static boolean isQUICInitial(byte[] payload, int length) {
        if (length < 5) return false;
        
        // QUIC long header form begins with the first bit set to 1
        int firstByte = payload[0] & 0xFF;
        return (firstByte & 0x80) != 0;
    }

    public static Optional<String> extract(byte[] payload, int length) {
        if (!isQUICInitial(payload, length)) {
            return Optional.empty();
        }

        // Search for the TLS Client Hello handshake type (0x01)
        // and attempt to extract using SNIExtractor.
        for (int i = 5; i + 50 < length; i++) {
            if ((payload[i] & 0xFF) == 0x01) {
                // Construct a temporary buffer or use slice if we want,
                // but SNIExtractor.extract takes array + length.
                // Let's create a sliced array or modify SNIExtractor to take offset/length?
                // Wait! Changing SNIExtractor to take offset and length is much more efficient!
                // Let's check how SNIExtractor is implemented. We can modify SNIExtractor's extract method,
                // or just copy the slice. A slice copy is simple and safe.
                // Let's create a sub-array:
                int sliceStart = i - 5;
                int sliceLen = length - sliceStart;
                byte[] slice = new byte[sliceLen];
                System.arraycopy(payload, sliceStart, slice, 0, sliceLen);
                
                Optional<String> result = SNIExtractor.extract(slice, sliceLen);
                if (result.isPresent()) {
                    return result;
                }
            }
        }

        return Optional.empty();
    }
}
