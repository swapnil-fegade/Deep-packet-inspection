package packetanalyzer.reader;

public class RawPacket {
    public PcapPacketHeader header;
    public byte[] data;

    public RawPacket() {}

    public RawPacket(PcapPacketHeader header, byte[] data) {
        this.header = header;
        this.data = data;
    }
}
