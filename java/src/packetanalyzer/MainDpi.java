package packetanalyzer;

import packetanalyzer.engine.DPIEngine;
import java.util.ArrayList;
import java.util.List;

public class MainDpi {
    public static void main(String[] args) {
        if (args.length < 2) {
            printUsage();
            System.exit(1);
        }

        String inputFile = args[0];
        String outputFile = args[1];

        // Default configurations
        DPIEngine.Config config = new DPIEngine.Config();
        config.numLoadBalancers = 2;
        config.fpsPerLb = 2;

        List<String> blockIps = new ArrayList<>();
        List<String> blockApps = new ArrayList<>();
        List<String> blockDomains = new ArrayList<>();

        for (int i = 2; i < args.length; i++) {
            String arg = args[i];

            if (arg.equals("--block-ip") && i + 1 < args.length) {
                blockIps.add(args[++i]);
            } else if (arg.equals("--block-app") && i + 1 < args.length) {
                blockApps.add(args[++i]);
            } else if (arg.equals("--block-domain") && i + 1 < args.length) {
                blockDomains.add(args[++i]);
            } else if (arg.equals("--rules") && i + 1 < args.length) {
                config.rulesFile = args[++i];
            } else if (arg.equals("--lbs") && i + 1 < args.length) {
                try {
                    config.numLoadBalancers = Integer.parseInt(args[++i]);
                } catch (NumberFormatException e) {
                    System.err.println("Warning: Invalid value for --lbs, using default: " + config.numLoadBalancers);
                }
            } else if (arg.equals("--fps") && i + 1 < args.length) {
                try {
                    config.fpsPerLb = Integer.parseInt(args[++i]);
                } catch (NumberFormatException e) {
                    System.err.println("Warning: Invalid value for --fps, using default: " + config.fpsPerLb);
                }
            } else if (arg.equals("--verbose")) {
                config.verbose = true;
            } else if (arg.equals("--help") || arg.equals("-h")) {
                printUsage();
                System.exit(0);
            }
        }

        // Instantiate and run multi-threaded engine
        DPIEngine engine = new DPIEngine(config);

        if (!engine.initialize()) {
            System.err.println("Failed to initialize DPI Engine");
            System.exit(1);
        }

        // Apply rules
        for (String ip : blockIps) {
            engine.blockIP(ip);
        }
        for (String app : blockApps) {
            engine.blockApp(app);
        }
        for (String dom : blockDomains) {
            engine.blockDomain(dom);
        }

        // Execute file processing
        if (!engine.processFile(inputFile, outputFile)) {
            System.err.println("Failed to process file");
            System.exit(1);
        }

        System.out.println("\nProcessing complete!");
        System.out.println("Output written to: " + outputFile);
    }

    private static void printUsage() {
        System.out.println("╔══════════════════════════════════════════════════════════════╗");
        System.out.println("║                DPI ENGINE v1.0 (Java MT)                     ║");
        System.out.println("║               Deep Packet Inspection System                   ║");
        System.out.println("╚══════════════════════════════════════════════════════════════╝");
        System.out.println();
        System.out.println("Usage: java packetanalyzer.MainDpi <input.pcap> <output.pcap> [options]");
        System.out.println("\nArguments:");
        System.out.println("  input.pcap     Input PCAP file (captured user traffic)");
        System.out.println("  output.pcap    Output PCAP file (filtered traffic to internet)");
        System.out.println("\nOptions:");
        System.out.println("  --block-ip <ip>        Block packets from source IP");
        System.out.println("  --block-app <app>      Block application (e.g., YouTube, Facebook)");
        System.out.println("  --block-domain <dom>   Block domain (supports wildcards: *.facebook.com)");
        System.out.println("  --rules <file>         Load blocking rules from file");
        System.out.println("  --lbs <n>              Number of load balancer threads (default: 2)");
        System.out.println("  --fps <n>              FP threads per LB (default: 2)");
        System.out.println("  --verbose              Enable verbose output");
        System.out.println("\nExamples:");
        System.out.println("  java packetanalyzer.MainDpi capture.pcap filtered.pcap");
        System.out.println("  java packetanalyzer.MainDpi capture.pcap filtered.pcap --block-app YouTube");
        System.out.println("  java packetanalyzer.MainDpi capture.pcap filtered.pcap --block-ip 192.168.1.50 --block-domain *.tiktok.com");
    }
}
