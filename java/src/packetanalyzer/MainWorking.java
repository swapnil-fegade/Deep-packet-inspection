package packetanalyzer;

import packetanalyzer.parser.PacketParser;
import packetanalyzer.parser.ParsedPacket;
import packetanalyzer.reader.PcapGlobalHeader;
import packetanalyzer.reader.PcapPacketHeader;
import packetanalyzer.reader.PcapReader;
import packetanalyzer.reader.RawPacket;
import packetanalyzer.extractor.SNIExtractor;
import packetanalyzer.extractor.HTTPHostExtractor;
import packetanalyzer.types.AppType;
import packetanalyzer.types.FiveTuple;
import packetanalyzer.utils.ByteUtils;

import java.io.BufferedOutputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.util.*;

public class MainWorking {
    // Flow representation
    private static class Flow {
        FiveTuple tuple;
        AppType appType = AppType.UNKNOWN;
        String sni = "";
        long packets = 0;
        long bytes = 0;
        boolean blocked = false;
    }

    // Blocking rules configuration
    private static class BlockingRules {
        final Set<Long> blockedIps = new HashSet<>();
        final Set<AppType> blockedApps = new HashSet<>();
        final List<String> blockedDomains = new ArrayList<>();

        void blockIP(String ip) {
            long addr = ByteUtils.parseIP(ip);
            blockedIps.add(addr);
            System.out.println("[Rules] Blocked IP: " + ip);
        }

        void blockApp(String appName) {
            AppType app = AppType.fromString(appName);
            if (app != AppType.UNKNOWN) {
                blockedApps.add(app);
                System.out.println("[Rules] Blocked app: " + appName);
            } else {
                System.err.println("[Rules] Unknown app: " + appName);
            }
        }

        void blockDomain(String domain) {
            blockedDomains.add(domain.toLowerCase());
            System.out.println("[Rules] Blocked domain: " + domain);
        }

        boolean isBlocked(long srcIp, AppType app, String sni) {
            if (blockedIps.contains(srcIp)) return true;
            if (blockedApps.contains(app)) return true;
            if (sni != null && !sni.isEmpty()) {
                String lowerSni = sni.toLowerCase();
                for (String dom : blockedDomains) {
                    if (lowerSni.contains(dom)) {
                        return true;
                    }
                }
            }
            return false;
        }
    }

    public static void main(String[] args) {
        if (args.length < 2) {
            printUsage();
            System.exit(1);
        }

        String inputFile = args[0];
        String outputFile = args[1];

        BlockingRules rules = new BlockingRules();

        // Parse command line options
        for (int i = 2; i < args.length; i++) {
            String arg = args[i];
            if (arg.equals("--block-ip") && i + 1 < args.length) {
                rules.blockIP(args[++i]);
            } else if (arg.equals("--block-app") && i + 1 < args.length) {
                rules.blockApp(args[++i]);
            } else if (arg.equals("--block-domain") && i + 1 < args.length) {
                rules.blockDomain(args[++i]);
            }
        }

        System.out.println();
        System.out.println("╔══════════════════════════════════════════════════════════════╗");
        System.out.println("║                    DPI ENGINE v1.0 (Java)                    ║");
        System.out.println("╚══════════════════════════════════════════════════════════════╝");
        System.out.println();

        Map<FiveTuple, Flow> flows = new HashMap<>();
        long totalPackets = 0;
        long forwarded = 0;
        long dropped = 0;
        Map<AppType, Long> appStats = new HashMap<>();

        try (PcapReader reader = new PcapReader();
             BufferedOutputStream output = new BufferedOutputStream(new FileOutputStream(outputFile))) {
            
            if (!reader.open(inputFile)) {
                System.exit(1);
            }

            // Write PCAP global header to output
            PcapGlobalHeader globalHeader = reader.getGlobalHeader();
            boolean bigEndian = reader.isBigEndian();
            byte[] headerBytes = new byte[24];
            if (bigEndian) {
                // BE magic: [a1, b2, c3, d4]
                headerBytes[0] = (byte) 0xa1;
                headerBytes[1] = (byte) 0xb2;
                headerBytes[2] = (byte) 0xc3;
                headerBytes[3] = (byte) 0xd4;
                ByteUtils.writeUint16BE(headerBytes, 4, globalHeader.versionMajor);
                ByteUtils.writeUint16BE(headerBytes, 6, globalHeader.versionMinor);
                ByteUtils.writeUint32BE(headerBytes, 8, globalHeader.thiszone);
                ByteUtils.writeUint32BE(headerBytes, 12, globalHeader.sigfigs);
                ByteUtils.writeUint32BE(headerBytes, 16, globalHeader.snaplen);
                ByteUtils.writeUint32BE(headerBytes, 20, globalHeader.network);
            } else {
                // LE magic: [d4, c3, b2, a1]
                headerBytes[0] = (byte) 0xd4;
                headerBytes[1] = (byte) 0xc3;
                headerBytes[2] = (byte) 0xb2;
                headerBytes[3] = (byte) 0xa1;
                ByteUtils.writeUint16LE(headerBytes, 4, globalHeader.versionMajor);
                ByteUtils.writeUint16LE(headerBytes, 6, globalHeader.versionMinor);
                ByteUtils.writeUint32LE(headerBytes, 8, globalHeader.thiszone);
                ByteUtils.writeUint32LE(headerBytes, 12, globalHeader.sigfigs);
                ByteUtils.writeUint32LE(headerBytes, 16, globalHeader.snaplen);
                ByteUtils.writeUint32LE(headerBytes, 20, globalHeader.network);
            }
            output.write(headerBytes);

            RawPacket raw = new RawPacket();
            ParsedPacket parsed = new ParsedPacket();

            System.out.println("[DPI] Processing packets...");

            while (reader.readNextPacket(raw)) {
                totalPackets++;

                if (!PacketParser.parse(raw, parsed)) continue;
                if (!parsed.hasIp || (!parsed.hasTcp && !parsed.hasUdp)) continue;

                // Create five-tuple
                FiveTuple tuple = new FiveTuple(
                    ByteUtils.parseIP(parsed.srcIp),
                    ByteUtils.parseIP(parsed.destIp),
                    parsed.srcPort,
                    parsed.destPort,
                    parsed.protocol
                );

                // Get or create flow
                Flow flow = flows.get(tuple);
                if (flow == null) {
                    flow = new Flow();
                    flow.tuple = tuple;
                    flows.put(tuple, flow);
                }

                flow.packets++;
                flow.bytes += raw.data.length;

                // Try TLS SNI extraction
                if ((flow.appType == AppType.UNKNOWN || flow.appType == AppType.HTTPS) &&
                    flow.sni.isEmpty() && parsed.hasTcp && parsed.destPort == 443 && parsed.payloadLength > 5) {
                    
                    byte[] payload = new byte[parsed.payloadLength];
                    System.arraycopy(raw.data, parsed.payloadOffset, payload, 0, parsed.payloadLength);
                    
                    Optional<String> sni = SNIExtractor.extract(payload, parsed.payloadLength);
                    if (sni.isPresent()) {
                        flow.sni = sni.get();
                        flow.appType = AppType.sniToAppType(sni.get());
                    }
                }

                // HTTP Host extraction
                if ((flow.appType == AppType.UNKNOWN || flow.appType == AppType.HTTP) &&
                    flow.sni.isEmpty() && parsed.hasTcp && parsed.destPort == 80 && parsed.payloadLength > 10) {
                    
                    byte[] payload = new byte[parsed.payloadLength];
                    System.arraycopy(raw.data, parsed.payloadOffset, payload, 0, parsed.payloadLength);
                    
                    Optional<String> host = HTTPHostExtractor.extract(payload, parsed.payloadLength);
                    if (host.isPresent()) {
                        flow.sni = host.get();
                        flow.appType = AppType.sniToAppType(host.get());
                    }
                }

                // DNS classification
                if (flow.appType == AppType.UNKNOWN && 
                    (parsed.destPort == 53 || parsed.srcPort == 53)) {
                    flow.appType = AppType.DNS;
                }

                // Fallback port checks
                if (flow.appType == AppType.UNKNOWN) {
                    if (parsed.destPort == 443) flow.appType = AppType.HTTPS;
                    else if (parsed.destPort == 80) flow.appType = AppType.HTTP;
                }

                // Check rules
                if (!flow.blocked) {
                    flow.blocked = rules.isBlocked(tuple.srcIp, flow.appType, flow.sni);
                    if (flow.blocked) {
                        System.out.print("[BLOCKED] " + parsed.srcIp + " -> " + parsed.destIp +
                                         " (" + flow.appType);
                        if (!flow.sni.isEmpty()) {
                            System.out.print(": " + flow.sni);
                        }
                        System.out.println(")");
                    }
                }

                // App Stats
                appStats.put(flow.appType, appStats.getOrDefault(flow.appType, 0L) + 1);

                // Forward or Drop
                if (flow.blocked) {
                    dropped++;
                } else {
                    forwarded++;

                    // Write packet header
                    byte[] pktHdrBytes = new byte[16];
                    if (bigEndian) {
                        ByteUtils.writeUint32BE(pktHdrBytes, 0, raw.header.tsSec);
                        ByteUtils.writeUint32BE(pktHdrBytes, 4, raw.header.tsUsec);
                        ByteUtils.writeUint32BE(pktHdrBytes, 8, raw.data.length);
                        ByteUtils.writeUint32BE(pktHdrBytes, 12, raw.data.length);
                    } else {
                        ByteUtils.writeUint32LE(pktHdrBytes, 0, raw.header.tsSec);
                        ByteUtils.writeUint32LE(pktHdrBytes, 4, raw.header.tsUsec);
                        ByteUtils.writeUint32LE(pktHdrBytes, 8, raw.data.length);
                        ByteUtils.writeUint32LE(pktHdrBytes, 12, raw.data.length);
                    }
                    output.write(pktHdrBytes);
                    output.write(raw.data);
                }
            }

            output.flush();

        } catch (IOException e) {
            System.err.println("File IO error: " + e.getMessage());
            System.exit(1);
        }

        // Print final report
        System.out.println();
        System.out.println("╔══════════════════════════════════════════════════════════════╗");
        System.out.println("║                      PROCESSING REPORT                       ║");
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.printf("║ Total Packets:      %10d                             ║\n", totalPackets);
        System.out.printf("║ Forwarded:          %10d                             ║\n", forwarded);
        System.out.printf("║ Dropped:            %10d                             ║\n", dropped);
        System.out.printf("║ Active Flows:       %10d                             ║\n", flows.size());
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.println("║                    APPLICATION BREAKDOWN                     ║");
        System.out.println("╠══════════════════════════════════════════════════════════════╣");

        // Sort app statistics by count desc
        List<Map.Entry<AppType, Long>> sortedApps = new ArrayList<>(appStats.entrySet());
        sortedApps.sort((a, b) -> Long.compare(b.getValue(), a.getValue()));

        for (Map.Entry<AppType, Long> entry : sortedApps) {
            double pct = totalPackets > 0 ? (100.0 * entry.getValue() / totalPackets) : 0.0;
            int barLen = (int) (pct / 5.0);
            String bar = "#".repeat(Math.max(0, barLen));

            System.out.printf("║ %-15s %8d %5.1f%% %-20s  ║\n",
                entry.getKey().toString(), entry.getValue(), pct, bar);
        }
        System.out.println("╚══════════════════════════════════════════════════════════════╝");

        // List unique domains
        System.out.println("\n[Detected Applications/Domains]");
        Map<String, AppType> uniqueSnis = new HashMap<>();
        for (Flow flow : flows.values()) {
            if (!flow.sni.isEmpty()) {
                uniqueSnis.put(flow.sni, flow.appType);
            }
        }
        for (Map.Entry<String, AppType> entry : uniqueSnis.entrySet()) {
            System.out.println("  - " + entry.getKey() + " -> " + entry.getValue());
        }

        System.out.println("\nOutput written to: " + outputFile);
    }

    private static void printUsage() {
        System.out.println("DPI Engine - Deep Packet Inspection System (Java)");
        System.out.println("=================================================");
        System.out.println("Usage: java packetanalyzer.MainWorking <input.pcap> <output.pcap> [options]");
        System.out.println("\nOptions:");
        System.out.println("  --block-ip <ip>        Block traffic from source IP");
        System.out.println("  --block-app <app>      Block application (YouTube, Facebook, etc.)");
        System.out.println("  --block-domain <dom>   Block domain (substring match)");
        System.out.println("\nExample:");
        System.out.println("  java packetanalyzer.MainWorking capture.pcap filtered.pcap --block-app YouTube --block-ip 192.168.1.50");
    }
}
