package packetanalyzer;

import packetanalyzer.parser.PacketParser;
import packetanalyzer.parser.ParsedPacket;
import packetanalyzer.reader.PcapReader;
import packetanalyzer.reader.RawPacket;
import java.text.SimpleDateFormat;
import java.util.Date;

public class MainAnalyzer {
    public static void main(String[] args) {
        System.out.println("====================================");
        System.out.println("     Packet Analyzer v1.0 (Java)");
        System.out.println("====================================");
        System.out.println();

        if (args.length < 1) {
            printUsage();
            System.exit(1);
        }

        String filename = args[0];
        int maxPackets = -1;

        if (args.length >= 2) {
            try {
                maxPackets = Integer.parseInt(args[1]);
            } catch (NumberFormatException e) {
                System.err.println("Warning: Invalid max_packets parameter, using no limit.");
            }
        }

        try (PcapReader reader = new PcapReader()) {
            if (!reader.open(filename)) {
                System.exit(1);
            }

            System.out.println("\n--- Reading packets ---");

            RawPacket rawPacket = new RawPacket();
            ParsedPacket parsedPacket = new ParsedPacket();
            int packetCount = 0;
            int parseErrors = 0;

            SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss");

            while (reader.readNextPacket(rawPacket)) {
                packetCount++;

                if (PacketParser.parse(rawPacket, parsedPacket)) {
                    printPacketSummary(parsedPacket, packetCount, sdf, rawPacket);
                } else {
                    System.err.println("Warning: Failed to parse packet #" + packetCount);
                    parseErrors++;
                }

                if (maxPackets > 0 && packetCount >= maxPackets) {
                    System.out.println("\n(Stopped after " + maxPackets + " packets)");
                    break;
                }
            }

            System.out.println("\n====================================");
            System.out.println("Summary:");
            System.out.println("  Total packets read:  " + packetCount);
            System.out.println("  Parse errors:        " + parseErrors);
            System.out.println("====================================");

        }
    }

    private static void printPacketSummary(ParsedPacket pkt, int packetNum, SimpleDateFormat sdf, RawPacket raw) {
        Date date = new Date(pkt.timestampSec * 1000L);
        String formattedDate = sdf.format(date);

        System.out.println("\n========== Packet #" + packetNum + " ==========");
        System.out.printf("Time: %s.%06d\n", formattedDate, pkt.timestampUsec);

        // Ethernet
        System.out.println("\n[Ethernet]");
        System.out.println("  Source MAC:      " + pkt.srcMac);
        System.out.println("  Destination MAC: " + pkt.destMac);
        System.out.printf("  EtherType:       0x%04X", pkt.etherType);

        if (pkt.etherType == PacketParser.ETHER_IPV4) {
            System.out.print(" (IPv4)");
        } else if (pkt.etherType == PacketParser.ETHER_IPV6) {
            System.out.print(" (IPv6)");
        } else if (pkt.etherType == PacketParser.ETHER_ARP) {
            System.out.print(" (ARP)");
        }
        System.out.println();

        // IP
        if (pkt.hasIp) {
            System.out.println("\n[IPv" + pkt.ipVersion + "]");
            System.out.println("  Source IP:      " + pkt.srcIp);
            System.out.println("  Destination IP: " + pkt.destIp);
            System.out.println("  Protocol:       " + PacketParser.protocolToString(pkt.protocol));
            System.out.println("  TTL:            " + pkt.ttl);
        }

        // TCP
        if (pkt.hasTcp) {
            System.out.println("\n[TCP]");
            System.out.println("  Source Port:      " + pkt.srcPort);
            System.out.println("  Destination Port: " + pkt.destPort);
            System.out.println("  Sequence Number:  " + pkt.seqNumber);
            System.out.println("  Ack Number:       " + pkt.ackNumber);
            System.out.println("  Flags:            " + PacketParser.tcpFlagsToString(pkt.tcpFlags));
        }

        // UDP
        if (pkt.hasUdp) {
            System.out.println("\n[UDP]");
            System.out.println("  Source Port:      " + pkt.srcPort);
            System.out.println("  Destination Port: " + pkt.destPort);
        }

        // Payload
        if (pkt.payloadLength > 0) {
            System.out.println("\n[Payload]");
            System.out.println("  Length: " + pkt.payloadLength + " bytes");
            System.out.print("  Preview: ");

            int previewLen = Math.min(pkt.payloadLength, 32);
            for (int i = 0; i < previewLen; i++) {
                int b = raw.data[pkt.payloadOffset + i] & 0xFF;
                System.out.printf("%02x ", b);
            }
            if (pkt.payloadLength > 32) {
                System.out.print("...");
            }
            System.out.println();
        }
    }

    private static void printUsage() {
        System.out.println("Usage: java packetanalyzer.MainAnalyzer <pcap_file> [max_packets]");
        System.out.println("\nArguments:");
        System.out.println("  pcap_file   - Path to a .pcap file captured by Wireshark");
        System.out.println("  max_packets - (Optional) Maximum number of packets to display");
    }
}
