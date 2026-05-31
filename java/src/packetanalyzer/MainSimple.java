package packetanalyzer;

import packetanalyzer.parser.PacketParser;
import packetanalyzer.parser.ParsedPacket;
import packetanalyzer.reader.PcapReader;
import packetanalyzer.reader.RawPacket;
import packetanalyzer.extractor.SNIExtractor;
import java.util.Optional;

public class MainSimple {
    public static void main(String[] args) {
        if (args.length < 1) {
            System.err.println("Usage: java packetanalyzer.MainSimple <pcap_file>");
            System.exit(1);
        }

        try (PcapReader reader = new PcapReader()) {
            if (!reader.open(args[0])) {
                System.exit(1);
            }

            RawPacket raw = new RawPacket();
            ParsedPacket parsed = new ParsedPacket();
            int count = 0;
            int tlsCount = 0;

            System.out.println("Processing packets...");

            while (reader.readNextPacket(raw)) {
                count++;

                if (!PacketParser.parse(raw, parsed)) {
                    continue;
                }

                if (!parsed.hasIp) continue;

                System.out.print("Packet " + count + ": " +
                                 parsed.srcIp + ":" + parsed.srcPort +
                                 " -> " + parsed.destIp + ":" + parsed.destPort);

                // Try SNI extraction for HTTPS packets
                if (parsed.hasTcp && parsed.destPort == 443 && parsed.payloadLength > 0) {
                    // Extract payload slice
                    byte[] payload = new byte[parsed.payloadLength];
                    System.arraycopy(raw.data, parsed.payloadOffset, payload, 0, parsed.payloadLength);

                    Optional<String> sni = SNIExtractor.extract(payload, parsed.payloadLength);
                    if (sni.isPresent()) {
                        System.out.print(" [SNI: " + sni.get() + "]");
                        tlsCount++;
                    }
                }

                System.out.println();
            }

            System.out.println("\nTotal packets: " + count);
            System.out.println("SNI extracted: " + tlsCount);
        }
    }
}
