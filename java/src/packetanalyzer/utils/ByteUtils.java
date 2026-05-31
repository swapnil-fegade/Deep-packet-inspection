package packetanalyzer.utils;

public class ByteUtils {

    // Read 16-bit unsigned integer in Big-Endian
    public static int readUint16BE(byte[] data, int offset) {
        return ((data[offset] & 0xFF) << 8) | (data[offset + 1] & 0xFF);
    }

    // Read 16-bit unsigned integer in Little-Endian
    public static int readUint16LE(byte[] data, int offset) {
        return (data[offset] & 0xFF) | ((data[offset + 1] & 0xFF) << 8);
    }

    // Read 24-bit unsigned integer in Big-Endian (used in TLS lengths)
    public static int readUint24BE(byte[] data, int offset) {
        return ((data[offset] & 0xFF) << 16) |
               ((data[offset + 1] & 0xFF) << 8) |
               (data[offset + 2] & 0xFF);
    }

    // Read 32-bit unsigned integer in Big-Endian
    public static long readUint32BE(byte[] data, int offset) {
        return (((long) data[offset] & 0xFF) << 24) |
               (((long) data[offset + 1] & 0xFF) << 16) |
               (((long) data[offset + 2] & 0xFF) << 8) |
               ((long) data[offset + 3] & 0xFF);
    }

    // Read 32-bit unsigned integer in Little-Endian
    public static long readUint32LE(byte[] data, int offset) {
        return ((long) data[offset] & 0xFF) |
               (((long) data[offset + 1] & 0xFF) << 8) |
               (((long) data[offset + 2] & 0xFF) << 16) |
               (((long) data[offset + 3] & 0xFF) << 24);
    }

    // Swap bytes for a 16-bit value
    public static int swap16(int value) {
        return ((value & 0xFF00) >> 8) | ((value & 0x00FF) << 8);
    }

    // Swap bytes for a 32-bit value
    public static long swap32(long value) {
        return ((value & 0xFF000000L) >> 24) |
               ((value & 0x00FF0000L) >> 8)  |
               ((value & 0x0000FF00L) << 8)  |
               ((value & 0x000000FFL) << 24);
    }

    // Parse IP address string in host byte order (first octet in least significant byte)
    public static long parseIP(String ip) {
        long result = 0;
        int octet = 0;
        int shift = 0;
        for (int i = 0; i < ip.length(); i++) {
            char c = ip.charAt(i);
            if (c == '.') {
                result |= ((long) octet << shift);
                shift += 8;
                octet = 0;
            } else if (c >= '0' && c <= '9') {
                octet = octet * 10 + (c - '0');
            }
        }
        result |= ((long) octet << shift);
        return result;
    }

    // Format IP address from host byte order to string
    public static String ipToString(long ip) {
        return ((ip >> 0) & 0xFF) + "." +
               ((ip >> 8) & 0xFF) + "." +
               ((ip >> 16) & 0xFF) + "." +
               ((ip >> 24) & 0xFF);
    }

    // Convert MAC address bytes to string
    public static String macToString(byte[] data, int offset) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 6; i++) {
            if (i > 0) sb.append(":");
            sb.append(String.format("%02x", data[offset + i] & 0xFF));
        }
        return sb.toString();
    }

    // Write 16-bit unsigned integer in Little-Endian
    public static void writeUint16LE(byte[] data, int offset, int value) {
        data[offset] = (byte) (value & 0xFF);
        data[offset + 1] = (byte) ((value >> 8) & 0xFF);
    }

    // Write 16-bit unsigned integer in Big-Endian
    public static void writeUint16BE(byte[] data, int offset, int value) {
        data[offset] = (byte) ((value >> 8) & 0xFF);
        data[offset + 1] = (byte) (value & 0xFF);
    }

    // Write 32-bit unsigned integer in Little-Endian
    public static void writeUint32LE(byte[] data, int offset, long value) {
        data[offset] = (byte) (value & 0xFF);
        data[offset + 1] = (byte) ((value >> 8) & 0xFF);
        data[offset + 2] = (byte) ((value >> 16) & 0xFF);
        data[offset + 3] = (byte) ((value >> 24) & 0xFF);
    }

    // Write 32-bit unsigned integer in Big-Endian
    public static void writeUint32BE(byte[] data, int offset, long value) {
        data[offset] = (byte) ((value >> 24) & 0xFF);
        data[offset + 1] = (byte) ((value >> 16) & 0xFF);
        data[offset + 2] = (byte) ((value >> 8) & 0xFF);
        data[offset + 3] = (byte) (value & 0xFF);
    }
}
