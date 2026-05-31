package packetanalyzer.tracker;

import packetanalyzer.types.AppType;
import packetanalyzer.types.Connection;
import java.util.*;
import java.util.concurrent.locks.ReentrantReadWriteLock;

public class GlobalConnectionTable {
    private final ConnectionTracker[] trackers;
    private final ReentrantReadWriteLock lock = new ReentrantReadWriteLock();

    public GlobalConnectionTable(int numFps) {
        this.trackers = new ConnectionTracker[numFps];
    }

    public void registerTracker(int fpId, ConnectionTracker tracker) {
        lock.writeLock().lock();
        try {
            if (fpId >= 0 && fpId < trackers.length) {
                trackers[fpId] = tracker;
            }
        } finally {
            lock.writeLock().unlock();
        }
    }

    public static class GlobalStats {
        public int totalActiveConnections;
        public long totalConnectionsSeen;
        public Map<AppType, Long> appDistribution = new HashMap<>();
        public List<Map.Entry<String, Long>> topDomains = new ArrayList<>();
    }

    public GlobalStats getGlobalStats() {
        lock.readLock().lock();
        try {
            GlobalStats stats = new GlobalStats();
            Map<String, Long> domainCounts = new HashMap<>();

            for (ConnectionTracker tracker : trackers) {
                if (tracker == null) continue;

                ConnectionTracker.TrackerStats tStats = tracker.getStats();
                stats.totalActiveConnections += tStats.activeConnections;
                stats.totalConnectionsSeen += tStats.totalConnectionsSeen;

                // Collect app distribution and domains
                tracker.forEach(conn -> {
                    stats.appDistribution.put(conn.appType, 
                        stats.appDistribution.getOrDefault(conn.appType, 0L) + 1);
                    
                    if (conn.sni != null && !conn.sni.isEmpty()) {
                        domainCounts.put(conn.sni, domainCounts.getOrDefault(conn.sni, 0L) + 1);
                    }
                });
            }

            // Sort domains by count desc
            List<Map.Entry<String, Long>> sortedDomains = new ArrayList<>(domainCounts.entrySet());
            sortedDomains.sort((a, b) -> Long.compare(b.getValue(), a.getValue()));

            // Take top 20
            int limit = Math.min(sortedDomains.size(), 20);
            stats.topDomains = sortedDomains.subList(0, limit);

            return stats;
        } finally {
            lock.readLock().unlock();
        }
    }

    public String generateReport() {
        GlobalStats stats = getGlobalStats();
        StringBuilder sb = new StringBuilder();

        sb.append("\n╔══════════════════════════════════════════════════════════════╗\n");
        sb.append("║               CONNECTION STATISTICS REPORT                    ║\n");
        sb.append("╠══════════════════════════════════════════════════════════════╣\n");
        
        sb.append(String.format("║ Active Connections:     %10d                           ║\n", stats.totalActiveConnections));
        sb.append(String.format("║ Total Connections Seen: %10d                           ║\n", stats.totalConnectionsSeen));
        
        sb.append("╠══════════════════════════════════════════════════════════════╣\n");
        sb.append("║                    APPLICATION BREAKDOWN                      ║\n");
        sb.append("╠══════════════════════════════════════════════════════════════╣\n");

        long total = 0;
        for (long count : stats.appDistribution.values()) {
            total += count;
        }

        // Sort apps by count desc
        List<Map.Entry<AppType, Long>> sortedApps = new ArrayList<>(stats.appDistribution.entrySet());
        sortedApps.sort((a, b) -> Long.compare(b.getValue(), a.getValue()));

        for (Map.Entry<AppType, Long> entry : sortedApps) {
            double pct = total > 0 ? (100.0 * entry.getValue() / total) : 0.0;
            sb.append(String.format("║ %-20s %10d (%5.1f%%)           ║\n", 
                entry.getKey().toString(), entry.getValue(), pct));
        }

        if (!stats.topDomains.isEmpty()) {
            sb.append("╠══════════════════════════════════════════════════════════════╣\n");
            sb.append("║                      TOP DOMAINS                             ║\n");
            sb.append("╠══════════════════════════════════════════════════════════════╣\n");

            for (Map.Entry<String, Long> entry : stats.topDomains) {
                String domain = entry.getKey();
                if (domain.length() > 35) {
                    domain = domain.substring(0, 32) + "...";
                }
                sb.append(String.format("║ %-40s %10d           ║\n", domain, entry.getValue()));
            }
        }

        sb.append("╚══════════════════════════════════════════════════════════════╝\n");
        return sb.toString();
    }
}
