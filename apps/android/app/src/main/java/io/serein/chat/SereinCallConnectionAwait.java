package io.serein.chat;

import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/** Transfers ownership of a connection only when the bounded wait succeeds. */
final class SereinCallConnectionAwait {
    private SereinCallConnectionAwait() { }

    static <T extends AutoCloseable> T await(CompletableFuture<T> future, long timeout, TimeUnit unit)
            throws InterruptedException, ExecutionException, TimeoutException {
        try {
            return future.get(timeout, unit);
        } catch (TimeoutException | InterruptedException abandoned) {
            // Do not cancel the future: native connection work may still finish and
            // cancelling its Java wrapper could hide the newly allocated handle.
            future.thenAccept(connection -> {
                if (connection != null) {
                    try { connection.close(); } catch (Exception ignored) { }
                }
            });
            throw abandoned;
        }
    }
}
