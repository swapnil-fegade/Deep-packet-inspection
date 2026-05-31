package packetanalyzer.engine;

import java.util.Optional;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

public class ThreadSafeQueue<T> {
    private final LinkedBlockingQueue<T> queue;
    private final AtomicBoolean shutdown = new AtomicBoolean(false);

    public ThreadSafeQueue(int maxSize) {
        this.queue = new LinkedBlockingQueue<>(maxSize);
    }

    public ThreadSafeQueue() {
        this(10000);
    }

    public void push(T item) {
        if (shutdown.get()) return;
        try {
            // Blocks if full
            queue.put(item);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    public boolean tryPush(T item) {
        if (shutdown.get()) return false;
        return queue.offer(item);
    }

    public Optional<T> pop() {
        try {
            // Blocks if empty
            if (shutdown.get() && queue.isEmpty()) {
                return Optional.empty();
            }
            T item = queue.take();
            return Optional.ofNullable(item);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return Optional.empty();
        }
    }

    public Optional<T> popWithTimeout(long timeoutMs) {
        try {
            if (shutdown.get() && queue.isEmpty()) {
                return Optional.empty();
            }
            T item = queue.poll(timeoutMs, TimeUnit.MILLISECONDS);
            return Optional.ofNullable(item);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return Optional.empty();
        }
    }

    public boolean isEmpty() {
        return queue.isEmpty();
    }

    public int size() {
        return queue.size();
    }

    public void shutdown() {
        shutdown.set(true);
        // Wake up any threads blocked in take() or poll() by offering a dummy signal or let them timeout
        // Actually, LinkedBlockingQueue doesn't have a built-in wakeup other than thread interruption
        // or putting special sentinel values. Let's make sure threads popping with timeout can exit.
        // FastPath and LoadBalancer pop with timeout, so they naturally wake up and check their running flags.
    }

    public boolean isShutdown() {
        return shutdown.get();
    }
}
