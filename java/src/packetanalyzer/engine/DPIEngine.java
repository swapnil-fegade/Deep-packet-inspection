package packetanalyzer.engine;

import packetanalyzer.parser.PacketParser;
import packetanalyzer.parser.ParsedPacket;
import packetanalyzer.reader.PcapGlobalHeader;
import packetanalyzer.reader.PcapReader;
import packetanalyzer.reader.RawPacket;
import packetanalyzer.rules.RuleManager;
import packetanalyzer.tracker.GlobalConnectionTable;
import packetanalyzer.types.*;
import packetanalyzer.utils.ByteUtils;

import java.io.BufferedOutputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;

public class DPIEngine {

    public static class Config {
        public int numLoadBalancers = 2;
        public int fpsPerLb = 2;
        public int queueSize = 10000;
        public String rulesFile = "";
        public boolean verbose = false;
    }

    private final Config config;
    
    // Shared components
    private RuleManager ruleManager;
    private GlobalConnectionTable globalConnTable;
    
    // Thread pools/Managers
    private FPManager fpManager;
    private LBManager lbManager;
    
    // Output handling
    private final ThreadSafeQueue<PacketJob> outputQueue = new ThreadSafeQueue<>(10000);
    private Thread outputThread;
    private BufferedOutputStream outputStream;
    private final Object outputMutex = new Object();
    private boolean outputBigEndian = false;
    
    // Statistics
    private final DPIStats stats = new DPIStats();
    
    // Control
    private final AtomicBoolean running = new AtomicBoolean(false);
    private final AtomicBoolean processingComplete = new AtomicBoolean(false);
    private Thread readerThread;

    public DPIEngine(Config config) {
        this.config = config;
        
        System.out.println("\n");
        System.out.println("╔══════════════════════════════════════════════════════════════╗");
        System.out.println("║                    DPI ENGINE v1.0                            ║");
        System.out.println("║               Deep Packet Inspection System                   ║");
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.println("║ Configuration:                                                ║");
        System.out.println(String.format("║   Load Balancers:    %3d                                     ║", config.numLoadBalancers));
        System.out.println(String.format("║   FPs per LB:        %3d                                     ║", config.fpsPerLb));
        System.out.println(String.format("║   Total FP threads:  %3d                                     ║", (config.numLoadBalancers * config.fpsPerLb)));
        System.out.println("╚══════════════════════════════════════════════════════════════╝");
    }

    public boolean initialize() {
        ruleManager = new RuleManager();
        
        // Load rules if specified
        if (config.rulesFile != null && !config.rulesFile.isEmpty()) {
            ruleManager.loadRules(config.rulesFile);
        }
        
        // Create output callback
        PacketOutputCallback outputCb = this::handleOutput;
        
        // Create FP Manager
        int totalFps = config.numLoadBalancers * config.fpsPerLb;
        fpManager = new FPManager(totalFps, ruleManager, outputCb);
        
        // Create LB Manager
        lbManager = new LBManager(
            config.numLoadBalancers,
            config.fpsPerLb,
            fpManager.getQueuePtrs()
        );
        
        // Global connection stats table
        globalConnTable = new GlobalConnectionTable(totalFps);
        for (int i = 0; i < totalFps; i++) {
            globalConnTable.registerTracker(i, fpManager.getFP(i).getConnectionTracker());
        }
        
        System.out.println("[DPIEngine] Initialized successfully");
        return true;
    }

    public void start() {
        if (running.compareAndSet(false, true)) {
            processingComplete.set(false);
            
            // Start output thread
            outputThread = new Thread(this::outputThreadFunc, "DPIEngine-Output");
            outputThread.start();
            
            // Start workers
            fpManager.startAll();
            lbManager.startAll();
            
            System.out.println("[DPIEngine] All threads started");
        }
    }

    public void stop() {
        if (running.compareAndSet(true, false)) {
            // Stop LB first
            if (lbManager != null) {
                lbManager.stopAll();
            }
            
            // Stop FP
            if (fpManager != null) {
                fpManager.stopAll();
            }
            
            // Stop output
            outputQueue.shutdown();
            if (outputThread != null) {
                try {
                    outputThread.join();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
            
            System.out.println("[DPIEngine] All threads stopped");
        }
    }

    public void waitForCompletion() {
        if (readerThread != null) {
            try {
                readerThread.join();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        
        // Wait a bit for queues to drain
        try {
            Thread.sleep(500);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        
        processingComplete.set(true);
    }

    public boolean processFile(String inputPath, String outputPath) {
        System.out.println("\n[DPIEngine] Processing: " + inputPath);
        System.out.println("[DPIEngine] Output to:  " + outputPath + "\n");
        
        if (ruleManager == null) {
            if (!initialize()) {
                return false;
            }
        }

        try {
            outputStream = new BufferedOutputStream(new FileOutputStream(outputPath));
        } catch (IOException e) {
            System.err.println("[DPIEngine] Error: Cannot open output file: " + e.getMessage());
            return false;
        }

        // Start processing threads
        start();
        
        // Start reader
        readerThread = new Thread(() -> readerThreadFunc(inputPath), "DPIEngine-Reader");
        readerThread.start();
        
        // Wait for reader and drain queues
        waitForCompletion();
        
        try {
            Thread.sleep(200);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        
        stop();
        
        // Close output
        try {
            if (outputStream != null) {
                outputStream.close();
            }
        } catch (IOException ignored) {}
        
        // Reports
        System.out.print(generateReport());
        System.out.print(fpManager.generateClassificationReport());
        
        return true;
    }

    private void readerThreadFunc(String inputPath) {
        try (PcapReader reader = new PcapReader()) {
            if (!reader.open(inputPath)) {
                System.err.println("[Reader] Error: Cannot open input file: " + inputPath);
                return;
            }
            
            outputBigEndian = reader.isBigEndian();
            writeOutputHeader(reader.getGlobalHeader(), outputBigEndian);
            
            RawPacket raw = new RawPacket();
            ParsedPacket parsed = new ParsedPacket();
            long packetId = 0;
            
            System.out.println("[Reader] Starting packet processing...");
            
            while (reader.readNextPacket(raw)) {
                if (!PacketParser.parse(raw, parsed)) {
                    continue;
                }
                
                // Keep only IP packets with TCP or UDP
                if (!parsed.hasIp || (!parsed.hasTcp && !parsed.hasUdp)) {
                    continue;
                }
                
                PacketJob job = createPacketJob(raw, parsed, packetId++);
                
                // Track global stats
                stats.totalPackets.incrementAndGet();
                stats.totalBytes.addAndGet(raw.data.length);
                
                if (parsed.hasTcp) {
                    stats.tcpPackets.incrementAndGet();
                } else {
                    stats.udpPackets.incrementAndGet();
                }
                
                // Route to LB
                LoadBalancer lb = lbManager.getLBForPacket(job.tuple);
                lb.getInputQueue().push(job);
            }
            
            System.out.println("[Reader] Finished reading " + packetId + " packets");
        }
    }

    private PacketJob createPacketJob(RawPacket raw, ParsedPacket parsed, long packetId) {
        PacketJob job = new PacketJob();
        job.packetId = packetId;
        job.tsSec = raw.header.tsSec;
        job.tsUsec = raw.header.tsUsec;
        
        job.tuple = new FiveTuple(
            ByteUtils.parseIP(parsed.srcIp),
            ByteUtils.parseIP(parsed.destIp),
            parsed.srcPort,
            parsed.destPort,
            parsed.protocol
        );
        
        job.tcpFlags = parsed.tcpFlags;
        job.data = raw.data;
        
        job.ethOffset = 0;
        job.ipOffset = 14;
        
        if (job.data.length > 14) {
            int ipIhl = job.data[14] & 0x0F;
            int ipHeaderLen = ipIhl * 4;
            job.transportOffset = 14 + ipHeaderLen;
            
            if (parsed.hasTcp && job.data.length > job.transportOffset) {
                int tcpDataOffset = ((job.data[job.transportOffset + 12] & 0xFF) >> 4) & 0x0F;
                int tcpHeaderLen = tcpDataOffset * 4;
                job.payloadOffset = job.transportOffset + tcpHeaderLen;
            } else if (parsed.hasUdp) {
                job.payloadOffset = job.transportOffset + 8;
            }
            
            if (job.payloadOffset < job.data.length) {
                job.payloadLength = job.data.length - job.payloadOffset;
            }
        }
        
        return job;
    }

    private void outputThreadFunc() {
        while (running.get() || !outputQueue.isEmpty()) {
            Optional<PacketJob> jobOpt = outputQueue.popWithTimeout(100);
            if (jobOpt.isPresent()) {
                writeOutputPacket(jobOpt.get(), outputBigEndian);
            }
        }
    }

    private void handleOutput(PacketJob job, PacketAction action) {
        if (action == PacketAction.DROP) {
            stats.droppedPackets.incrementAndGet();
            return;
        }
        
        stats.forwardedPackets.incrementAndGet();
        outputQueue.push(job);
    }

    private boolean writeOutputHeader(PcapGlobalHeader header, boolean bigEndian) {
        synchronized (outputMutex) {
            if (outputStream == null) return false;
            byte[] bytes = new byte[24];
            if (bigEndian) {
                // BE magic: [a1, b2, c3, d4]
                bytes[0] = (byte) 0xa1;
                bytes[1] = (byte) 0xb2;
                bytes[2] = (byte) 0xc3;
                bytes[3] = (byte) 0xd4;
                ByteUtils.writeUint16BE(bytes, 4, header.versionMajor);
                ByteUtils.writeUint16BE(bytes, 6, header.versionMinor);
                ByteUtils.writeUint32BE(bytes, 8, header.thiszone);
                ByteUtils.writeUint32BE(bytes, 12, header.sigfigs);
                ByteUtils.writeUint32BE(bytes, 16, header.snaplen);
                ByteUtils.writeUint32BE(bytes, 20, header.network);
            } else {
                // LE magic: [d4, c3, b2, a1]
                bytes[0] = (byte) 0xd4;
                bytes[1] = (byte) 0xc3;
                bytes[2] = (byte) 0xb2;
                bytes[3] = (byte) 0xa1;
                ByteUtils.writeUint16LE(bytes, 4, header.versionMajor);
                ByteUtils.writeUint16LE(bytes, 6, header.versionMinor);
                ByteUtils.writeUint32LE(bytes, 8, header.thiszone);
                ByteUtils.writeUint32LE(bytes, 12, header.sigfigs);
                ByteUtils.writeUint32LE(bytes, 16, header.snaplen);
                ByteUtils.writeUint32LE(bytes, 20, header.network);
            }
            try {
                outputStream.write(bytes);
                outputStream.flush();
                return true;
            } catch (IOException e) {
                System.err.println("Error writing global header: " + e.getMessage());
                return false;
            }
        }
    }

    private void writeOutputPacket(PacketJob job, boolean bigEndian) {
        synchronized (outputMutex) {
            if (outputStream == null) return;
            byte[] bytes = new byte[16];
            if (bigEndian) {
                ByteUtils.writeUint32BE(bytes, 0, job.tsSec);
                ByteUtils.writeUint32BE(bytes, 4, job.tsUsec);
                ByteUtils.writeUint32BE(bytes, 8, job.data.length);
                ByteUtils.writeUint32BE(bytes, 12, job.data.length);
            } else {
                ByteUtils.writeUint32LE(bytes, 0, job.tsSec);
                ByteUtils.writeUint32LE(bytes, 4, job.tsUsec);
                ByteUtils.writeUint32LE(bytes, 8, job.data.length);
                ByteUtils.writeUint32LE(bytes, 12, job.data.length);
            }
            try {
                outputStream.write(bytes);
                outputStream.write(job.data);
                outputStream.flush();
            } catch (IOException e) {
                System.err.println("Error writing packet: " + e.getMessage());
            }
        }
    }

    // ========== Rules API ==========
    public void blockIP(String ip) {
        if (ruleManager != null) ruleManager.blockIP(ip);
    }

    public void unblockIP(String ip) {
        if (ruleManager != null) ruleManager.unblockIP(ip);
    }

    public void blockApp(AppType app) {
        if (ruleManager != null) ruleManager.blockApp(app);
    }

    public void blockApp(String appName) {
        AppType app = AppType.fromString(appName);
        if (app != AppType.UNKNOWN) {
            blockApp(app);
        } else {
            System.err.println("[DPIEngine] Unknown app: " + appName);
        }
    }

    public void unblockApp(AppType app) {
        if (ruleManager != null) ruleManager.unblockApp(app);
    }

    public void blockDomain(String domain) {
        if (ruleManager != null) ruleManager.blockDomain(domain);
    }

    public void unblockDomain(String domain) {
        if (ruleManager != null) ruleManager.unblockDomain(domain);
    }

    public boolean loadRules(String filename) {
        return ruleManager != null && ruleManager.loadRules(filename);
    }

    public boolean saveRules(String filename) {
        return ruleManager != null && ruleManager.saveRules(filename);
    }

    // ========== Reporting ==========
    public String generateReport() {
        StringBuilder sb = new StringBuilder();
        
        sb.append("\n╔══════════════════════════════════════════════════════════════╗\n");
        sb.append("║                    DPI ENGINE STATISTICS                      ║\n");
        sb.append("╠══════════════════════════════════════════════════════════════╣\n");
        
        sb.append("║ PACKET STATISTICS                                             ║\n");
        sb.append(String.format("║   Total Packets:      %12d                        ║\n", stats.totalPackets.get()));
        sb.append(String.format("║   Total Bytes:        %12d                        ║\n", stats.totalBytes.get()));
        sb.append(String.format("║   TCP Packets:        %12d                        ║\n", stats.tcpPackets.get()));
        sb.append(String.format("║   UDP Packets:        %12d                        ║\n", stats.udpPackets.get()));
        
        sb.append("╠══════════════════════════════════════════════════════════════╣\n");
        sb.append("║ FILTERING STATISTICS                                          ║\n");
        sb.append(String.format("║   Forwarded:          %12d                        ║\n", stats.forwardedPackets.get()));
        sb.append(String.format("║   Dropped/Blocked:    %12d                        ║\n", stats.droppedPackets.get()));
        
        long total = stats.totalPackets.get();
        if (total > 0) {
            double dropRate = 100.0 * stats.droppedPackets.get() / total;
            sb.append(String.format("║   Drop Rate:          %11.2f%%                        ║\n", dropRate));
        }
        
        if (lbManager != null) {
            LBManager.AggregatedStats lbStats = lbManager.getAggregatedStats();
            sb.append("╠══════════════════════════════════════════════════════════════╣\n");
            sb.append("║ LOAD BALANCER STATISTICS                                      ║\n");
            sb.append(String.format("║   LB Received:        %12d                        ║\n", lbStats.totalReceived));
            sb.append(String.format("║   LB Dispatched:      %12d                        ║\n", lbStats.totalDispatched));
        }
        
        if (fpManager != null) {
            FPManager.AggregatedStats fpStats = fpManager.getAggregatedStats();
            sb.append("╠══════════════════════════════════════════════════════════════╣\n");
            sb.append("║ FAST PATH STATISTICS                                          ║\n");
            sb.append(String.format("║   FP Processed:       %12d                        ║\n", fpStats.totalProcessed));
            sb.append(String.format("║   FP Forwarded:       %12d                        ║\n", fpStats.totalForwarded));
            sb.append(String.format("║   FP Dropped:         %12d                        ║\n", fpStats.totalDropped));
            sb.append(String.format("║   Active Connections: %12d                        ║\n", fpStats.totalConnections));
        }
        
        if (ruleManager != null) {
            RuleManager.RuleStats ruleStats = ruleManager.getStats();
            sb.append("╠══════════════════════════════════════════════════════════════╣\n");
            sb.append("║ BLOCKING RULES                                                ║\n");
            sb.append(String.format("║   Blocked IPs:        %12d                        ║\n", ruleStats.blockedIps));
            sb.append(String.format("║   Blocked Apps:       %12d                        ║\n", ruleStats.blockedApps));
            sb.append(String.format("║   Blocked Domains:    %12d                        ║\n", ruleStats.blockedDomains));
            sb.append(String.format("║   Blocked Ports:      %12d                        ║\n", ruleStats.blockedPorts));
        }
        
        sb.append("╚══════════════════════════════════════════════════════════════╝\n");
        return sb.toString();
    }

    public String generateClassificationReport() {
        if (fpManager != null) {
            return fpManager.generateClassificationReport();
        }
        return "";
    }

    public DPIStats getStats() {
        return stats;
    }

    public void printStatus() {
        System.out.println("\n--- Live Status ---");
        System.out.println("Packets: " + stats.totalPackets.get()
                           + " | Forwarded: " + stats.forwardedPackets.get()
                           + " | Dropped: " + stats.droppedPackets.get());
        if (fpManager != null) {
            FPManager.AggregatedStats fpStats = fpManager.getAggregatedStats();
            System.out.println("Connections: " + fpStats.totalConnections);
        }
    }
}
