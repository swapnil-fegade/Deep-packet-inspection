package packetanalyzer.rules;

import packetanalyzer.types.AppType;
import packetanalyzer.utils.ByteUtils;
import java.io.*;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

public class RuleManager {
    private final Set<Long> blockedIps = ConcurrentHashMap.newKeySet();
    private final Set<AppType> blockedApps = ConcurrentHashMap.newKeySet();
    private final Set<String> blockedDomains = ConcurrentHashMap.newKeySet();
    private final List<String> domainPatterns = new CopyOnWriteArrayList<>();
    private final Set<Integer> blockedPorts = ConcurrentHashMap.newKeySet();

    public RuleManager() {}

    // ========== IP Blocking ==========
    public void blockIP(long ip) {
        blockedIps.add(ip);
        System.out.println("[RuleManager] Blocked IP: " + ByteUtils.ipToString(ip));
    }

    public void blockIP(String ipStr) {
        blockIP(ByteUtils.parseIP(ipStr));
    }

    public void unblockIP(long ip) {
        blockedIps.remove(ip);
        System.out.println("[RuleManager] Unblocked IP: " + ByteUtils.ipToString(ip));
    }

    public void unblockIP(String ipStr) {
        unblockIP(ByteUtils.parseIP(ipStr));
    }

    public boolean isIPBlocked(long ip) {
        return blockedIps.contains(ip);
    }

    public List<String> getBlockedIPs() {
        List<String> result = new ArrayList<>();
        for (long ip : blockedIps) {
            result.add(ByteUtils.ipToString(ip));
        }
        return result;
    }

    // ========== Application Blocking ==========
    public void blockApp(AppType app) {
        blockedApps.add(app);
        System.out.println("[RuleManager] Blocked app: " + app);
    }

    public void unblockApp(AppType app) {
        blockedApps.remove(app);
        System.out.println("[RuleManager] Unblocked app: " + app);
    }

    public boolean isAppBlocked(AppType app) {
        return blockedApps.contains(app);
    }

    public List<AppType> getBlockedApps() {
        return new ArrayList<>(blockedApps);
    }

    // ========== Domain Blocking ==========
    public void blockDomain(String domain) {
        String lowerDomain = domain.toLowerCase();
        if (lowerDomain.contains("*")) {
            if (!domainPatterns.contains(lowerDomain)) {
                domainPatterns.add(lowerDomain);
            }
        } else {
            blockedDomains.add(lowerDomain);
        }
        System.out.println("[RuleManager] Blocked domain: " + domain);
    }

    public void unblockDomain(String domain) {
        String lowerDomain = domain.toLowerCase();
        if (lowerDomain.contains("*")) {
            domainPatterns.remove(lowerDomain);
        } else {
            blockedDomains.remove(lowerDomain);
        }
        System.out.println("[RuleManager] Unblocked domain: " + domain);
    }

    private static boolean domainMatchesPattern(String domain, String pattern) {
        if (pattern.length() >= 2 && pattern.startsWith("*.")) {
            String suffix = pattern.substring(1); // .example.com
            if (domain.endsWith(suffix)) {
                return true;
            }
            // bare domain check (example.com matches *.example.com)
            if (domain.equals(pattern.substring(2))) {
                return true;
            }
        }
        return false;
    }

    public boolean isDomainBlocked(String domain) {
        if (domain == null || domain.isEmpty()) {
            return false;
        }

        String lowerDomain = domain.toLowerCase();
        if (blockedDomains.contains(lowerDomain)) {
            return true;
        }

        for (String pattern : domainPatterns) {
            if (domainMatchesPattern(lowerDomain, pattern)) {
                return true;
            }
        }

        for (String blocked : blockedDomains) {
            if (lowerDomain.contains(blocked)) {
                return true;
            }
        }

        return false;
    }

    public List<String> getBlockedDomains() {
        List<String> result = new ArrayList<>(blockedDomains);
        result.addAll(domainPatterns);
        return result;
    }

    // ========== Port Blocking ==========
    public void blockPort(int port) {
        blockedPorts.add(port);
        System.out.println("[RuleManager] Blocked port: " + port);
    }

    public void unblockPort(int port) {
        blockedPorts.remove(port);
        System.out.println("[RuleManager] Unblocked port: " + port);
    }

    public boolean isPortBlocked(int port) {
        return blockedPorts.contains(port);
    }

    // ========== Block Reason & Check ==========
    public enum BlockType { IP, APP, DOMAIN, PORT }

    public static class BlockReason {
        public BlockType type;
        public String detail;

        public BlockReason(BlockType type, String detail) {
            this.type = type;
            this.detail = detail;
        }
    }

    public Optional<BlockReason> shouldBlock(long srcIp, int dstPort, AppType app, String domain) {
        if (isIPBlocked(srcIp)) {
            return Optional.of(new BlockReason(BlockType.IP, ByteUtils.ipToString(srcIp)));
        }

        if (isPortBlocked(dstPort)) {
            return Optional.of(new BlockReason(BlockType.PORT, String.valueOf(dstPort)));
        }

        if (isAppBlocked(app)) {
            return Optional.of(new BlockReason(BlockType.APP, app.toString()));
        }

        if (domain != null && !domain.isEmpty() && isDomainBlocked(domain)) {
            return Optional.of(new BlockReason(BlockType.DOMAIN, domain));
        }

        return Optional.empty();
    }

    // ========== Persistence ==========
    public boolean saveRules(String filename) {
        try (PrintWriter writer = new PrintWriter(new BufferedWriter(new FileWriter(filename)))) {
            writer.println("[BLOCKED_IPS]");
            for (String ip : getBlockedIPs()) {
                writer.println(ip);
            }

            writer.println("\n[BLOCKED_APPS]");
            for (AppType app : getBlockedApps()) {
                writer.println(app.toString());
            }

            writer.println("\n[BLOCKED_DOMAINS]");
            for (String domain : getBlockedDomains()) {
                writer.println(domain);
            }

            writer.println("\n[BLOCKED_PORTS]");
            for (int port : blockedPorts) {
                writer.println(port);
            }

            System.out.println("[RuleManager] Rules saved to: " + filename);
            return true;
        } catch (IOException e) {
            System.err.println("Error saving rules to " + filename + ": " + e.getMessage());
            return false;
        }
    }

    public boolean loadRules(String filename) {
        try (BufferedReader reader = new BufferedReader(new FileReader(filename))) {
            String line;
            String currentSection = "";

            while ((line = reader.readLine()) != null) {
                line = line.trim();
                if (line.isEmpty()) continue;

                if (line.startsWith("[") && line.endsWith("]")) {
                    currentSection = line;
                    continue;
                }

                switch (currentSection) {
                    case "[BLOCKED_IPS]":
                        blockIP(line);
                        break;
                    case "[BLOCKED_APPS]":
                        AppType app = AppType.fromString(line);
                        if (app != AppType.UNKNOWN) {
                            blockApp(app);
                        } else {
                            System.err.println("[RuleManager] Unknown app in rules: " + line);
                        }
                        break;
                    case "[BLOCKED_DOMAINS]":
                        blockDomain(line);
                        break;
                    case "[BLOCKED_PORTS]":
                        try {
                            blockPort(Integer.parseInt(line));
                        } catch (NumberFormatException e) {
                            System.err.println("[RuleManager] Invalid port in rules: " + line);
                        }
                        break;
                }
            }

            System.out.println("[RuleManager] Rules loaded from: " + filename);
            return true;
        } catch (IOException e) {
            System.err.println("Error loading rules from " + filename + ": " + e.getMessage());
            return false;
        }
    }

    public void clearAll() {
        blockedIps.clear();
        blockedApps.clear();
        blockedDomains.clear();
        domainPatterns.clear();
        blockedPorts.clear();
        System.out.println("[RuleManager] All rules cleared");
    }

    public static class RuleStats {
        public int blockedIps;
        public int blockedApps;
        public int blockedDomains;
        public int blockedPorts;
    }

    public RuleStats getStats() {
        RuleStats stats = new RuleStats();
        stats.blockedIps = blockedIps.size();
        stats.blockedApps = blockedApps.size();
        stats.blockedDomains = blockedDomains.size() + domainPatterns.size();
        stats.blockedPorts = blockedPorts.size();
        return stats;
    }
}
