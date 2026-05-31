package packetanalyzer.extractor;

import java.util.Optional;

public class DNSExtractor {
    public static boolean isDNSQuery(byte[] payload, int length) {
        if (length < 12) return false;

        // QR bit (byte 2, bit 7) - QR must be 0 for query
        int flags = payload[2] & 0xFF;
        if ((flags & 0x80) != 0) return false;

        // QDCOUNT (bytes 4-5) - QDCOUNT must be > 0
        int qdcount = ((payload[4] & 0xFF) << 8) | (payload[5] & 0xFF);
        if (qdcount == 0) return false;

        return true;
    }

    public static Optional<String> extractQuery(byte[] payload, int length) {
        if (!isDNSQuery(payload, length)) {
            return Optional.empty();
        }

        int offset = 12;
        StringBuilder domain = new StringBuilder();

        while (offset < length) {
            int labelLength = payload[offset] & 0xFF;
            if (labelLength == 0) {
                break; // End of domain name
            }

            if (labelLength > 63) {
                break; // Compression pointer or invalid label
            }

            offset++;
            if (offset + labelLength > length) {
                break;
            }

            if (domain.length() > 0) {
                domain.append('.');
            }
            domain.append(new String(payload, offset, labelLength));
            offset += labelLength;
        }

        return domain.length() == 0 ? Optional.empty() : Optional.of(domain.toString());
    }
}
