package packetanalyzer.engine;

import packetanalyzer.extractor.*;
import packetanalyzer.rules.RuleManager;
import packetanalyzer.tracker.ConnectionTracker;
import packetanalyzer.types.*;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

public class FastPathProcessor implements Runnable {
    private final int fpId;
    private final ThreadSafeQueue<PacketJob> inputQueue;
    private final ConnectionTracker connTracker;
    private final RuleManager ruleManager;
    private final PacketOutputCallback outputCallback;

    private final AtomicLong packetsProcessed = new AtomicLong(0);
    private final AtomicLong packetsForwarded = new AtomicLong(0);
    private final AtomicLong packetsDropped = new AtomicLong(0);
    private final AtomicLong sniExtractions = new AtomicLong(0);
    private final AtomicLong classificationHits = new AtomicLong(0);

    private final AtomicBoolean running = new AtomicBoolean(false);
    private Thread thread;

    public FastPathProcessor(int fpId, RuleManager ruleManager, PacketOutputCallback outputCallback) {
        this.fpId = fpId;
        this.inputQueue = new ThreadSafeQueue<>(10000);
        this.connTracker = new ConnectionTracker(fpId);
        this.ruleManager = ruleManager;
        this.outputCallback = outputCallback;
    }

    public void start() {
        if (running.compareAndSet(false, true)) {
            thread = new Thread(this, "FastPath-" + fpId);
            thread.start();
            System.out.println("[FP" + fpId + "] Started");
        }
    }

    public void stop() {
        if (running.compareAndSet(true, false)) {
            inputQueue.shutdown();
            if (thread != null) {
                try {
                    thread.join();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
            System.out.println("[FP" + fpId + "] Stopped (processed " + packetsProcessed.get() + " packets)");
        }
    }

    @Override
    public void run() {
        while (running.get()) {
            Optional<PacketJob> jobOpt = inputQueue.popWithTimeout(100);
            if (jobOpt.isEmpty()) {
                // Periodically clean up stale connections (300 seconds timeout)
                connTracker.cleanupStale(300000L);
                continue;
            }

            packetsProcessed.incrementAndGet();
            PacketJob job = jobOpt.get();

            // Process the packet
            PacketAction action = processPacket(job);

            // Forward to output
            if (outputCallback != null) {
                outputCallback.onOutput(job, action);
            }

            // Stats
            if (action == PacketAction.DROP) {
                packetsDropped.incrementAndGet();
            } else {
                packetsForwarded.incrementAndGet();
            }
        }
    }

    private PacketAction processPacket(PacketJob job) {
        Connection conn = connTracker.getOrCreateConnection(job.tuple);
        if (conn == null) {
            return PacketAction.FORWARD;
        }

        // Update connection stats (all user packets are treated as outbound in this simulator)
        connTracker.updateConnection(conn, job.data.length, true);

        // Update TCP state if applicable
        if (job.tuple.protocol == 6) { // TCP
            updateTCPState(conn, job.tcpFlags);
        }

        // Drop immediately if blocked
        if (conn.state == ConnectionState.BLOCKED) {
            return PacketAction.DROP;
        }

        // Classify if needed and payload exists
        if (conn.state != ConnectionState.CLASSIFIED && job.payloadLength > 0) {
            inspectPayload(job, conn);
        }

        // Check rules
        return checkRules(job, conn);
    }

    private void inspectPayload(PacketJob job, Connection conn) {
        if (job.payloadLength == 0 || job.payloadOffset >= job.data.length) {
            return;
        }

        // Copy slice of payload for extractors
        byte[] payload = new byte[job.payloadLength];
        System.arraycopy(job.data, job.payloadOffset, payload, 0, job.payloadLength);

        // Try SNI extraction (HTTPS / TLS)
        if (tryExtractSNI(job, conn, payload)) {
            return;
        }

        // Try HTTP Host extraction
        if (tryExtractHTTPHost(job, conn, payload)) {
            return;
        }

        // Check for DNS
        if (job.tuple.dstPort == 53 || job.tuple.srcPort == 53) {
            Optional<String> domain = DNSExtractor.extractQuery(payload, job.payloadLength);
            if (domain.isPresent()) {
                connTracker.classifyConnection(conn, AppType.DNS, domain.get());
                return;
            }
        }

        // Fallback port checks (don't mark as CLASSIFIED as SNI might arrive later)
        if (job.tuple.dstPort == 80) {
            connTracker.classifyConnection(conn, AppType.HTTP, "");
        } else if (job.tuple.dstPort == 443) {
            connTracker.classifyConnection(conn, AppType.HTTPS, "");
        }
    }

    private boolean tryExtractSNI(PacketJob job, Connection conn, byte[] payload) {
        if (job.tuple.dstPort != 443 && job.payloadLength < 50) {
            return false;
        }

        Optional<String> sni = SNIExtractor.extract(payload, job.payloadLength);
        if (sni.isPresent()) {
            sniExtractions.incrementAndGet();

            AppType app = AppType.sniToAppType(sni.get());
            connTracker.classifyConnection(conn, app, sni.get());

            if (app != AppType.UNKNOWN && app != AppType.HTTPS) {
                classificationHits.incrementAndGet();
            }

            return true;
        }
        return false;
    }

    private boolean tryExtractHTTPHost(PacketJob job, Connection conn, byte[] payload) {
        if (job.tuple.dstPort != 80) {
            return false;
        }

        Optional<String> host = HTTPHostExtractor.extract(payload, job.payloadLength);
        if (host.isPresent()) {
            AppType app = AppType.sniToAppType(host.get());
            connTracker.classifyConnection(conn, app, host.get());

            if (app != AppType.UNKNOWN && app != AppType.HTTP) {
                classificationHits.incrementAndGet();
            }

            return true;
        }
        return false;
    }

    private PacketAction checkRules(PacketJob job, Connection conn) {
        if (ruleManager == null) {
            return PacketAction.FORWARD;
        }

        Optional<RuleManager.BlockReason> reason = ruleManager.shouldBlock(
            job.tuple.srcIp,
            job.tuple.dstPort,
            conn.appType,
            conn.sni
        );

        if (reason.isPresent()) {
            // Log the block
            StringBuilder sb = new StringBuilder();
            sb.append("[FP").append(fpId).append("] BLOCKED packet: ");
            switch (reason.get().type) {
                case IP:
                    sb.append("IP ").append(reason.get().detail);
                    break;
                case APP:
                    sb.append("App ").append(reason.get().detail);
                    break;
                case DOMAIN:
                    sb.append("Domain ").append(reason.get().detail);
                    break;
                case PORT:
                    sb.append("Port ").append(reason.get().detail);
                    break;
            }
            System.out.println(sb.toString());

            // Block connection
            connTracker.blockConnection(conn);
            return PacketAction.DROP;
        }

        return PacketAction.FORWARD;
    }

    private void updateTCPState(Connection conn, int tcpFlags) {
        int SYN = 0x02;
        int ACK = 0x10;
        int FIN = 0x01;
        int RST = 0x04;

        if ((tcpFlags & SYN) != 0) {
            if ((tcpFlags & ACK) != 0) {
                conn.synAckSeen = true;
            } else {
                conn.synSeen = true;
            }
        }

        if (conn.synSeen && conn.synAckSeen && (tcpFlags & ACK) != 0) {
            if (conn.state == ConnectionState.NEW) {
                conn.state = ConnectionState.ESTABLISHED;
            }
        }

        if ((tcpFlags & FIN) != 0) {
            conn.finSeen = true;
        }

        if ((tcpFlags & RST) != 0) {
            conn.state = ConnectionState.CLOSED;
        }

        if (conn.finSeen && (tcpFlags & ACK) != 0) {
            conn.state = ConnectionState.CLOSED;
        }
    }

    public static class FPStats {
        public long packetsProcessed;
        public long packetsForwarded;
        public long packetsDropped;
        public long connectionsTracked;
        public long sniExtractions;
        public long classificationHits;
    }

    public FPStats getStats() {
        FPStats stats = new FPStats();
        stats.packetsProcessed = packetsProcessed.get();
        stats.packetsForwarded = packetsForwarded.get();
        stats.packetsDropped = packetsDropped.get();
        stats.connectionsTracked = connTracker.getActiveCount();
        stats.sniExtractions = sniExtractions.get();
        stats.classificationHits = classificationHits.get();
        return stats;
    }

    public ThreadSafeQueue<PacketJob> getInputQueue() {
        return inputQueue;
    }

    public ConnectionTracker getConnectionTracker() {
        return connTracker;
    }

    public int getId() {
        return fpId;
    }

    public boolean isRunning() {
        return running.get();
    }
}
