package packetanalyzer.engine;

import packetanalyzer.types.FiveTuple;
import packetanalyzer.types.PacketJob;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

public class LoadBalancer implements Runnable {
    private final int lbId;
    private final int fpStartId;
    private final int numFps;
    private final ThreadSafeQueue<PacketJob> inputQueue;
    private final List<ThreadSafeQueue<PacketJob>> fpQueues;
    private final long[] perFpCounts;

    private final AtomicLong packetsReceived = new AtomicLong(0);
    private final AtomicLong packetsDispatched = new AtomicLong(0);

    private final AtomicBoolean running = new AtomicBoolean(false);
    private Thread thread;

    public LoadBalancer(int lbId, List<ThreadSafeQueue<PacketJob>> fpQueues, int fpStartId) {
        this.lbId = lbId;
        this.fpStartId = fpStartId;
        this.fpQueues = fpQueues;
        this.numFps = fpQueues.size();
        this.inputQueue = new ThreadSafeQueue<>(10000);
        this.perFpCounts = new long[numFps];
    }

    public void start() {
        if (running.compareAndSet(false, true)) {
            thread = new Thread(this, "LoadBalancer-" + lbId);
            thread.start();
            System.out.println("[LB" + lbId + "] Started (serving FP" + 
                               fpStartId + "-FP" + (fpStartId + numFps - 1) + ")");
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
            System.out.println("[LB" + lbId + "] Stopped");
        }
    }

    @Override
    public void run() {
        while (running.get()) {
            Optional<PacketJob> jobOpt = inputQueue.popWithTimeout(100);
            if (jobOpt.isEmpty()) {
                continue;
            }

            packetsReceived.incrementAndGet();
            PacketJob job = jobOpt.get();

            // Hash to select target FP
            int fpIndex = selectFP(job.tuple);

            // Dispatch
            fpQueues.get(fpIndex).push(job);
            
            packetsDispatched.incrementAndGet();
            perFpCounts[fpIndex]++;
        }
    }

    private int selectFP(FiveTuple tuple) {
        long hash = tuple.cxxHash();
        // Unsigned remainder matching C++ size_t hash % num_fps
        return (int) Long.remainderUnsigned(hash, numFps);
    }

    public static class LBStats {
        public long packetsReceived;
        public long packetsDispatched;
        public long[] perFpPackets;
    }

    public LBStats getStats() {
        LBStats stats = new LBStats();
        stats.packetsReceived = packetsReceived.get();
        stats.packetsDispatched = packetsDispatched.get();
        stats.perFpPackets = perFpCounts.clone();
        return stats;
    }

    public ThreadSafeQueue<PacketJob> getInputQueue() {
        return inputQueue;
    }

    public int getId() {
        return lbId;
    }

    public boolean isRunning() {
        return running.get();
    }
}
