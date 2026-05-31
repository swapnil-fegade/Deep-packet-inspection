package packetanalyzer.extractor;

import java.util.Optional;

public class HTTPHostExtractor {
    private static final String[] HTTP_METHODS = {
        "GET ", "POST", "PUT ", "HEAD", "DELE", "PATC", "OPTI"
    };

    public static boolean isHTTPRequest(byte[] payload, int length) {
        if (length < 4) return false;

        // Check first 4 bytes against known methods
        String firstFour = new String(payload, 0, 4);
        for (String method : HTTP_METHODS) {
            if (firstFour.equals(method)) {
                return true;
            }
        }
        return false;
    }

    public static Optional<String> extract(byte[] payload, int length) {
        if (!isHTTPRequest(payload, length)) {
            return Optional.empty();
        }

        String payloadStr = new String(payload, 0, length);
        String[] lines = payloadStr.split("\r?\n");

        for (String line : lines) {
            String trimmedLine = line.trim();
            if (trimmedLine.toLowerCase().startsWith("host:")) {
                String hostVal = trimmedLine.substring(5).trim();
                
                // Remove port if present
                int colonIdx = hostVal.indexOf(':');
                if (colonIdx != -1) {
                    hostVal = hostVal.substring(0, colonIdx);
                }
                
                if (!hostVal.isEmpty()) {
                    return Optional.of(hostVal);
                }
            }
        }

        return Optional.empty();
    }
}
