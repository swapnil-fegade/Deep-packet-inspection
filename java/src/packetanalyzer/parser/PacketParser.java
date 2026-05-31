package packetanalyzer.parser;

import packetanalyzer.reader.RawPacket;
import packetanalyzer.utils.ByteUtils;

public class PacketParser {
    // Protocol Constants
    public static final int PROTO_ICMP = 1;
    public static final int PROTO_TCP = 6;
    public static final int PROTO_UDP = 17;

    // EtherType Constants
    public static final int ETHER_IPV4 = 0x0800;
    public static final int ETHER_IPV6 = 0x86DD;
    public static final int ETHER_ARP  = 0x0806;

    // TCP Flag Constants
    public static final int TCP_FIN = 0x01;
    public static final int TCP_SYN = 0x02;
    public static final int TCP_RST = 0x04;
    public static final int TCP_PSH = 0x08;
    public static final int TCP_ACK = 0x10;
    public static final int TCP_URG = 0x20;

    public static boolean parse(RawPacket raw, ParsedPacket parsed) {
        parsed.timestampSec = raw.header.tsSec;
        parsed.timestampUsec = raw.header.tsUsec;

        byte[] data = raw.data;
        int len = data.length;
        int offset = 0;

        // Parse Ethernet Header
        if (len < 14) {
            return false;
        }
        parsed.destMac = ByteUtils.macToString(data, 0);
        parsed.srcMac = ByteUtils.macToString(data, 6);
        parsed.etherType = ByteUtils.readUint16BE(data, 12);
        offset = 14;

        // Parse IP Header if it's IPv4
        if (parsed.etherType == ETHER_IPV4) {
            if (len < offset + 20) {
                return false;
            }

            int versionIhl = data[offset] & 0xFF;
            parsed.ipVersion = (versionIhl >> 4) & 0x0F;
            int ihl = versionIhl & 0x0F;

            if (parsed.ipVersion != 4) {
                return false;
            }

            int ipHeaderLen = ihl * 4;
            if (ipHeaderLen < 20 || len < offset + ipHeaderLen) {
                return false;
            }

            parsed.ttl = data[offset + 8] & 0xFF;
            parsed.protocol = data[offset + 9] & 0xFF;

            // Read source and destination IPs in Little-Endian to match C++'s mem-copied format
            long srcIp = ByteUtils.readUint32LE(data, offset + 12);
            long destIp = ByteUtils.readUint32LE(data, offset + 16);

            parsed.srcIp = ByteUtils.ipToString(srcIp);
            parsed.destIp = ByteUtils.ipToString(destIp);
            parsed.hasIp = true;

            offset += ipHeaderLen;

            // Parse Transport Layer
            if (parsed.protocol == PROTO_TCP) {
                if (len < offset + 20) {
                    return false;
                }

                parsed.srcPort = ByteUtils.readUint16BE(data, offset);
                parsed.destPort = ByteUtils.readUint16BE(data, offset + 2);
                parsed.seqNumber = ByteUtils.readUint32BE(data, offset + 4);
                parsed.ackNumber = ByteUtils.readUint32BE(data, offset + 8);

                int dataOffset = ((data[offset + 12] & 0xFF) >> 4) & 0x0F;
                int tcpHeaderLen = dataOffset * 4;
                parsed.tcpFlags = data[offset + 13] & 0xFF;

                if (tcpHeaderLen < 20 || len < offset + tcpHeaderLen) {
                    return false;
                }

                parsed.hasTcp = true;
                offset += tcpHeaderLen;

            } else if (parsed.protocol == PROTO_UDP) {
                if (len < offset + 8) {
                    return false;
                }

                parsed.srcPort = ByteUtils.readUint16BE(data, offset);
                parsed.destPort = ByteUtils.readUint16BE(data, offset + 2);
                parsed.hasUdp = true;
                offset += 8;
            }
        }

        // Set Payload Offsets
        if (offset < len) {
            parsed.payloadLength = len - offset;
            parsed.payloadOffset = offset;
        } else {
            parsed.payloadLength = 0;
            parsed.payloadOffset = 0;
        }

        return true;
    }

    public static String protocolToString(int protocol) {
        switch (protocol) {
            case PROTO_ICMP: return "ICMP";
            case PROTO_TCP:  return "TCP";
            case PROTO_UDP:  return "UDP";
            default: return "Unknown(" + protocol + ")";
        }
    }

    public static String tcpFlagsToString(int flags) {
        StringBuilder sb = new StringBuilder();
        if ((flags & TCP_SYN) != 0) sb.append("SYN ");
        if ((flags & TCP_ACK) != 0) sb.append("ACK ");
        if ((flags & TCP_FIN) != 0) sb.append("FIN ");
        if ((flags & TCP_RST) != 0) sb.append("RST ");
        if ((flags & TCP_PSH) != 0) sb.append("PSH ");
        if ((flags & TCP_URG) != 0) sb.append("URG ");
        if (sb.length() > 0) {
            sb.setLength(sb.length() - 1); // Remove trailing space
        }
        return sb.length() == 0 ? "none" : sb.toString();
    }
}
