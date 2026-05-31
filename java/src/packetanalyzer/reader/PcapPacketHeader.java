package packetanalyzer.reader;

public class PcapPacketHeader {
    public long tsSec;       // uint32 represented as long
    public long tsUsec;      // uint32 represented as long
    public long inclLen;     // uint32 represented as long
    public long origLen;     // uint32 represented as long

    public PcapPacketHeader() {}

    public PcapPacketHeader(long tsSec, long tsUsec, long inclLen, long origLen) {
        this.tsSec = tsSec;
        this.tsUsec = tsUsec;
        this.inclLen = inclLen;
        this.origLen = origLen;
    }
}
