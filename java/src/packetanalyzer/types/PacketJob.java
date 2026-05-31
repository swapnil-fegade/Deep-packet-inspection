package packetanalyzer.types;

public class PacketJob {
    public long packetId;
    public FiveTuple tuple;
    public byte[] data;
    
    public int ethOffset = 0;
    public int ipOffset = 0;
    public int transportOffset = 0;
    public int payloadOffset = 0;
    public int payloadLength = 0;
    public int tcpFlags = 0;

    // Timestamps (from PCAP packet header)
    public long tsSec;
    public long tsUsec;

    public PacketJob() {}

    public PacketJob(long packetId, FiveTuple tuple, byte[] data, long tsSec, long tsUsec) {
        this.packetId = packetId;
        this.tuple = tuple;
        this.data = data;
        this.tsSec = tsSec;
        this.tsUsec = tsUsec;
    }
}
