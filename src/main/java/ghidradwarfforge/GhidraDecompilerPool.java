package ghidradwarfforge;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.Consumer;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.data.MutabilitySettingsDefinition;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidra.util.task.TaskMonitorAdapter;

/** A decompiler and its result stay together until the caller consumes that function in order. */
final class GhidraDecompilerPool implements AutoCloseable {
    @FunctionalInterface
    interface Result {
        DecompileResults get() throws CancelledException;
    }

    @FunctionalInterface
    interface Receiver {
        void accept(DecompInterface owner, Result result) throws CancelledException;
    }

    private static final long CANCEL_GRACE_NANOS = TimeUnit.SECONDS.toNanos(2);

    private static final class Worker {
        final DecompInterface decompiler;
        final List<String> diagnostics;
        final Program program;
        private boolean active;
        private boolean retired;

        Worker(DecompInterface decompiler, List<String> diagnostics, Program program) {
            this.decompiler = decompiler;
            this.diagnostics = diagnostics;
            this.program = program;
        }

        synchronized void begin() throws CancelledException {
            if (retired || !program.addConsumer(this)) throw new CancelledException();
            active = true;
        }

        synchronized void end() {
            active = false;
            try {
                if (retired) decompiler.dispose();
            }
            catch (RuntimeException | Error failure) {
                // The caller has already left and will never read this worker's future.
                ghidra.util.Msg.error(this, "Failed to dispose decompiler after cancellation", failure);
                throw failure;
            }
            finally {
                program.release(this);
            }
        }

        synchronized void retire() {
            if (retired) return;
            retired = true;
            if (!active) decompiler.dispose();
        }
    }
    private record Pending(Worker worker, Future<DecompileResults> result, Receiver receiver) {}

    private final ExecutorService executor;
    private final List<Worker> workers = new ArrayList<>();
    private final ArrayDeque<Worker> available = new ArrayDeque<>();
    private final ArrayDeque<Pending> pending = new ArrayDeque<>();
    private final TaskMonitor monitor;
    private final TaskMonitor workerMonitor;
    private final Consumer<String> diagnostic;
    private final GhidraSyntheticSource.DecompileOperation operation;
    private boolean finished;

    GhidraDecompilerPool(int width, Program program, TaskMonitor monitor,
            GhidraParameterAllocation allocation, Consumer<String> diagnostic,
            GhidraSyntheticSource.DecompileOperation operation) throws CancelledException {
        if (width < 1) throw new IllegalArgumentException("positive decompiler count required");
        if (width > 1) prepareSharedReads(program);
        this.monitor = monitor;
        this.operation = operation;
        this.diagnostic = diagnostic;
        executor = width == 1 ? null : Executors.newFixedThreadPool(width,
            Thread.ofPlatform().daemon(true).name("Forge decompiler-", 0).factory());
        workerMonitor = executor == null ? monitor : new TaskMonitorAdapter(true);
        try {
            for (int i = 0; i < width; i++) {
                monitor.checkCancelled();
                var messages = new ArrayList<String>();
                var decompiler = configuredDecompiler(allocation, workerMonitor,
                    executor == null ? diagnostic : messages::add);
                var worker = new Worker(decompiler, messages, program);
                workers.add(worker);
                if (!decompiler.openProgram(program)) {
                    String reason = "decompiler could not open program: " + decompiler.getLastMessage();
                    if (available.isEmpty()) throw new IllegalStateException(reason);
                    workers.removeLast().retire();
                    diagnostic.accept("Using " + available.size() + " decompiler(s): " + reason);
                    break;
                }
                available.addLast(worker);
            }
        }
        catch (CancelledException | RuntimeException | Error failure) {
            suppressCleanupFailure(failure, this::close);
            throw failure;
        }
    }

    /**
     * Ghidra 12.2 builds a program's two setting-name maps on the first settings read, one after
     * the other, under a shared lock. A decompiler worker reading a data setting, such as
     * mutability, while another builds them can find the second map missing and fail that
     * function; one SQLite export did. Reading a setting here builds both before any worker runs.
     */
    static void prepareSharedReads(Program program) {
        var data = program.getListing().getDefinedData(true);
        if (data.hasNext()) {
            program.getDataTypeManager().getLongSettingsValue(data.next(), MutabilitySettingsDefinition.MUTABILITY);
        }
    }

    private static DecompInterface configuredDecompiler(GhidraParameterAllocation allocation,
            TaskMonitor monitor, Consumer<String> diagnostic) {
        DecompInterface decompiler = allocation.hasReturnCorrections()
            ? new GhidraAllocationDecompiler(allocation, monitor, diagnostic) : new DecompInterface();
        try {
            var options = new DecompileOptions();
            // Listing text is preserved separately with its exact category/address.
            // Native warnings remain part of the decompiler's synthetic output.
            options.setPRECommentIncluded(false);
            options.setPLATECommentIncluded(false);
            options.setPOSTCommentIncluded(false);
            options.setEOLCommentIncluded(false);
            options.setHeadCommentIncluded(false);
            options.setWARNCommentIncluded(true);
            if (!decompiler.setOptions(options)) {
                throw new IllegalStateException("decompiler rejected source comment options");
            }
            decompiler.toggleCCode(true);
            decompiler.toggleSyntaxTree(true);
            return decompiler;
        }
        catch (RuntimeException | Error failure) {
            suppressCleanupFailure(failure, decompiler::dispose);
            throw failure;
        }
    }

    void submit(Function function, int timeout, Receiver receiver) throws CancelledException {
        monitor.checkCancelled();
        if (executor == null) {
            var decompiler = available.getFirst().decompiler;
            receiver.accept(decompiler, () -> operation.decompile(decompiler, function, timeout, monitor));
            return;
        }
        Worker worker = available.isEmpty() ? consumeFirst() : available.removeFirst();
        monitor.checkCancelled();
        var result = executor.submit(() -> {
            worker.begin();
            try {
                workerMonitor.checkCancelled();
                return operation.decompile(worker.decompiler, function, timeout, workerMonitor);
            }
            catch (CancelledException | CancellationException cancelled) {
                // Cancellation from a later function must wake an earlier function
                // even though results are delivered in their original order.
                workerMonitor.cancel();
                throw cancelled;
            }
            finally {
                worker.end();
            }
        });
        pending.addLast(new Pending(worker, result, receiver));
    }

    void finish() throws CancelledException {
        while (!pending.isEmpty()) consumeFirst();
        finished = true;
    }

    private Worker consumeFirst() throws CancelledException {
        var next = pending.removeFirst();
        var worker = next.worker();
        Result completed;
        try {
            completed = completedResult(next.result());
        }
        finally {
            // An interrupted wait may leave the worker writing its private diagnostics.
            if (next.result().isDone()) {
                worker.diagnostics.forEach(diagnostic);
                worker.diagnostics.clear();
            }
        }
        next.receiver().accept(worker.decompiler, completed);
        return worker;
    }

    private Result completedResult(Future<DecompileResults> future) throws CancelledException {
        try {
            var result = await(future);
            return () -> result;
        }
        catch (CancellationException cancelled) {
            throw new CancelledException();
        }
        catch (RuntimeException failure) {
            // Deliver the failed operation to this function's normal symbol-only fallback.
            return () -> { throw failure; };
        }
    }

    private DecompileResults await(Future<DecompileResults> result) throws CancelledException {
        while (true) {
            monitor.checkCancelled();
            workerMonitor.checkCancelled();
            try {
                var value = result.get(100, TimeUnit.MILLISECONDS);
                workerMonitor.checkCancelled();
                return value;
            }
            catch (TimeoutException waiting) {
                // Some headless monitors report cancellation only when polled.
            }
            catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                throw new CancelledException();
            }
            catch (ExecutionException failure) {
                var cause = failure.getCause();
                if (cause instanceof CancelledException cancelled) throw cancelled;
                if (cause instanceof RuntimeException error) throw error;
                if (cause instanceof Error error) throw error;
                throw new IllegalStateException("decompiler worker failed", cause);
            }
        }
    }

    private void cancelWorkers() {
        workerMonitor.cancel();
        executor.shutdownNow();
        boolean interrupted = false;
        long started = System.nanoTime();
        try {
            while (!executor.isTerminated()) {
                // Ghidra can restart a stopped process inside decompileFunction while
                // cancellation is crossing its monitor registration and process check.
                cleanupEach(workers, worker -> worker.decompiler.stopProcess());
                if (System.nanoTime() - started >= CANCEL_GRACE_NANOS) {
                    diagnostic.accept("Decompiler worker still running after cancellation; it will release " +
                        "its interface and program reference when its call returns.");
                    break;
                }
                try {
                    executor.awaitTermination(100, TimeUnit.MILLISECONDS);
                }
                catch (InterruptedException stopping) {
                    interrupted = true;
                }
            }
        }
        finally {
            if (interrupted) Thread.currentThread().interrupt();
        }
    }

    private static void suppressCleanupFailure(Throwable primary, Runnable cleanup) {
        try { cleanup.run(); }
        catch (RuntimeException | Error failure) {
            if (failure != primary) primary.addSuppressed(failure);
        }
    }

    static <T> void cleanupEach(List<T> resources, Consumer<T> action) {
        var remaining = resources.iterator();
        try {
            while (remaining.hasNext()) action.accept(remaining.next());
        }
        catch (RuntimeException | Error failure) {
            remaining.forEachRemaining(resource -> suppressCleanupFailure(failure, () -> action.accept(resource)));
            throw failure;
        }
    }

    @Override
    public void close() {
        try {
            if (executor != null) {
                if (finished) executor.close();
                else cancelWorkers();
            }
        }
        catch (RuntimeException | Error failure) {
            suppressCleanupFailure(failure, () -> cleanupEach(workers, Worker::retire));
            throw failure;
        }
        cleanupEach(workers, Worker::retire);
    }
}
