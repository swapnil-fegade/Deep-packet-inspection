package packetanalyzer.parser;

public class ParsedPacket {
    // Timestamps
    public long timestampSec;
    public long timestampUsec;

    // Ethernet layer
    public String srcMac = "";
    public String destMac = "";
    public int etherType;

    // IP layer
    public boolean hasIp = false;
    public int ipVersion;
    public String srcIp = "";
    public String destIp = "";
    public int protocol;
    public int ttl;

    // Transport layer
    public boolean hasTcp = false;
    public boolean hasUdp = false;
    public int srcPort;
    public int destPort;

    // TCP-specific
    public int tcpFlags;
    public long seqNumber;
    public long ackNumber;

    // Payload
    public int payloadLength;
    public int payloadOffset; // In Java, let's keep offset to fetch from the raw array
}
