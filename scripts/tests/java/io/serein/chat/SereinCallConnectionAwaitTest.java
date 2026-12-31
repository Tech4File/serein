package io.serein.chat;

import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;

/** Standalone JVM lifecycle regression tests; no Android device or network is simulated. */
public final class SereinCallConnectionAwaitTest {
    private static final class Connection implements AutoCloseable {
        final AtomicInteger closes = new AtomicInteger();
        public void close() { closes.incrementAndGet(); }
    }
    private static void check(boolean condition) { if (!condition) throw new AssertionError(); }
    public static void main(String[] args) throws Exception {
        Connection normal = new Connection();
        check(SereinCallConnectionAwait.await(CompletableFuture.completedFuture(normal), 1, TimeUnit.SECONDS) == normal);
        check(normal.closes.get() == 0);
        CompletableFuture<Connection> late = new CompletableFuture<>();
        try { SereinCallConnectionAwait.await(late, 1, TimeUnit.MILLISECONDS); throw new AssertionError(); }
        catch (TimeoutException expected) { }
        Connection eventual = new Connection(); late.complete(eventual); check(eventual.closes.get() == 1);
        CompletableFuture<Connection> interrupted = new CompletableFuture<>();
        Thread.currentThread().interrupt();
        try { SereinCallConnectionAwait.await(interrupted, 1, TimeUnit.SECONDS); throw new AssertionError(); }
        catch (InterruptedException expected) { }
        Connection afterInterrupt = new Connection(); interrupted.complete(afterInterrupt); check(afterInterrupt.closes.get() == 1);
        CompletableFuture<Connection> failed = new CompletableFuture<>(); failed.completeExceptionally(new IllegalStateException());
        try { SereinCallConnectionAwait.await(failed, 1, TimeUnit.SECONDS); throw new AssertionError(); }
        catch (ExecutionException expected) { }
        for (int i = 0; i < 1000; i++) {
            CompletableFuture<Connection> racing = new CompletableFuture<>(); Connection c = new Connection();
            Thread producer = new Thread(() -> racing.complete(c)); producer.start();
            try { check(SereinCallConnectionAwait.await(racing, 0, TimeUnit.NANOSECONDS) == c); check(c.closes.get() == 0); }
            catch (TimeoutException expected) { producer.join(); check(c.closes.get() == 1); }
            producer.join();
        }
        System.out.println("SereinCallConnectionAwaitTest passed");
    }
}
