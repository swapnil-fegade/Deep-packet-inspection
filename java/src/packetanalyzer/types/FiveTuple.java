package packetanalyzer.types;

import packetanalyzer.utils.ByteUtils;

public class FiveTuple {
    public long srcIp;      // uint32 represented as long
    public long dstIp;      // uint32 represented as long
    public int srcPort;     // uint16 represented as int
    public int dstPort;     // uint16 represented as int
    public int protocol;    // uint8 represented as int (6 = TCP, 17 = UDP)

    public FiveTuple() {}

    public FiveTuple(long srcIp, long dstIp, int srcPort, int dstPort, int protocol) {
        this.srcIp = srcIp;
        this.dstIp = dstIp;
        this.srcPort = srcPort;
        this.dstPort = dstPort;
        this.protocol = protocol;
    }

    public FiveTuple reverse() {
        return new FiveTuple(dstIp, srcIp, dstPort, srcPort, protocol);
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        FiveTuple other = (FiveTuple) o;
        return srcIp == other.srcIp &&
               dstIp == other.dstIp &&
               srcPort == other.srcPort &&
               dstPort == other.dstPort &&
               protocol == other.protocol;
    }

    @Override
    public int hashCode() {
        // Standard Java hashCode
        int result = Long.hashCode(srcIp);
        result = 31 * result + Long.hashCode(dstIp);
        result = 31 * result + srcPort;
        result = 31 * result + dstPort;
        result = 31 * result + protocol;
        return result;
    }

    // Equivalent to C++ size_t FiveTupleHash
    public long cxxHash() {
        long h = 0;
        h ^= srcIp + 0x9e3779b9L + (h << 6) + (h >> 2);
        h ^= dstIp + 0x9e3779b9L + (h << 6) + (h >> 2);
        h ^= srcPort + 0x9e3779b9L + (h << 6) + (h >> 2);
        h ^= dstPort + 0x9e3779b9L + (h << 6) + (h >> 2);
        h ^= protocol + 0x9e3779b9L + (h << 6) + (h >> 2);
        return h;
    }

    @Override
    public String toString() {
        String protoStr = (protocol == 6) ? "TCP" : (protocol == 17) ? "UDP" : "?";
        return ByteUtils.ipToString(srcIp) + ":" + srcPort + " -> " +
               ByteUtils.ipToString(dstIp) + ":" + dstPort + " (" + protoStr + ")";
    }
}
