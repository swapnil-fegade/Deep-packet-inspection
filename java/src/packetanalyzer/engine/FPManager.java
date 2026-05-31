package packetanalyzer.engine;

import packetanalyzer.rules.RuleManager;
import packetanalyzer.types.AppType;
import packetanalyzer.types.PacketJob;
import java.util.*;

public class FPManager {
    private final List<FastPathProcessor> fps = new ArrayList<>();

    public FPManager(int numFps, RuleManager ruleManager, PacketOutputCallback outputCallback) {
        for (int i = 0; i < numFps; i++) {
            fps.add(new FastPathProcessor(i, ruleManager, outputCallback));
        }
        System.out.println("[FPManager] Created " + numFps + " fast path processors");
    }

    public void startAll() {
        for (FastPathProcessor fp : fps) {
            fp.start();
        }
    }

    public void stopAll() {
        for (FastPathProcessor fp : fps) {
            fp.stop();
        }
    }

    public FastPathProcessor getFP(int id) {
        return fps.get(id);
    }

    public ThreadSafeQueue<PacketJob> getFPQueue(int id) {
        return fps.get(id).getInputQueue();
    }

    public List<ThreadSafeQueue<PacketJob>> getQueuePtrs() {
        List<ThreadSafeQueue<PacketJob>> ptrs = new ArrayList<>();
        for (FastPathProcessor fp : fps) {
            ptrs.add(fp.getInputQueue());
        }
        return ptrs;
    }

    public int getNumFPs() {
        return fps.size();
    }

    public static class AggregatedStats {
        public long totalProcessed;
        public long totalForwarded;
        public long totalDropped;
        public long totalConnections;
    }

    public AggregatedStats getAggregatedStats() {
        AggregatedStats stats = new AggregatedStats();
        for (FastPathProcessor fp : fps) {
            FastPathProcessor.FPStats fpStats = fp.getStats();
            stats.totalProcessed += fpStats.packetsProcessed;
            stats.totalForwarded += fpStats.packetsForwarded;
            stats.totalDropped += fpStats.packetsDropped;
            stats.totalConnections += fpStats.connectionsTracked;
        }
        return stats;
    }

    public String generateClassificationReport() {
        Map<AppType, Long> appCounts = new HashMap<>();
        Map<String, Long> domainCounts = new HashMap<>();
        long totalClassified = 0;
        long totalUnknown = 0;

        for (FastPathProcessor fp : fps) {
            fp.getConnectionTracker().forEach(conn -> {
                appCounts.put(conn.appType, appCounts.getOrDefault(conn.appType, 0L) + 1);
                
                if (conn.appType == AppType.UNKNOWN) {
                    // Note: C++ counts connections with AppType::UNKNOWN as unknown
                    // but wait, in C++ it accumulates unknown vs classified as:
                    // if (conn.app_type == AppType::UNKNOWN) total_unknown++; else total_classified++;
                }
                
                if (conn.appType == AppType.UNKNOWN) {
                    // We increment this count outside in the code
                }

                if (!conn.sni.isEmpty()) {
                    domainCounts.put(conn.sni, domainCounts.getOrDefault(conn.sni, 0L) + 1);
                }
            });
        }

        // Calculate total classified vs unknown
        for (Map.Entry<AppType, Long> entry : appCounts.entrySet()) {
            if (entry.getKey() == AppType.UNKNOWN) {
                totalUnknown += entry.getValue();
            } else {
                totalClassified += entry.getValue();
            }
        }

        long total = totalClassified + totalUnknown;
        double classifiedPct = total > 0 ? (100.0 * totalClassified / total) : 0.0;
        double unknownPct = total > 0 ? (100.0 * totalUnknown / total) : 0.0;

        StringBuilder sb = new StringBuilder();
        sb.append("\n╔══════════════════════════════════════════════════════════════╗\n");
        sb.append("║                 APPLICATION CLASSIFICATION REPORT             ║\n");
        sb.append("╠══════════════════════════════════════════════════════════════╣\n");
        sb.append(String.format("║ Total Connections:    %10d                           ║\n", total));
        sb.append(String.format("║ Classified:           %10d (%5.1f%%)                  ║\n", totalClassified, classifiedPct));
        sb.append(String.format("║ Unidentified:         %10d (%5.1f%%)                  ║\n", totalUnknown, unknownPct));
        sb.append("╠══════════════════════════════════════════════════════════════╣\n");
        sb.append("║                    APPLICATION DISTRIBUTION                   ║\n");
        sb.append("╠══════════════════════════════════════════════════════════════╣\n");

        List<Map.Entry<AppType, Long>> sortedApps = new ArrayList<>(appCounts.entrySet());
        sortedApps.sort((a, b) -> Long.compare(b.getValue(), a.getValue()));

        for (Map.Entry<AppType, Long> entry : sortedApps) {
            double pct = total > 0 ? (100.0 * entry.getValue() / total) : 0.0;
            int barLen = (int) (pct / 5.0);
            String bar = "#".repeat(Math.max(0, barLen));

            sb.append(String.format("║ %-15s %8d %5.1f%% %-20s   ║\n",
                entry.getKey().toString(), entry.getValue(), pct, bar));
        }

        sb.append("╚══════════════════════════════════════════════════════════════╝\n");
        return sb.toString();
    }
}
