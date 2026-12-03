package ghidradwarfforge.supervisor;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.TimeUnit;

/** Run as the sole child owner in a dedicated Linux JVM. */
public final class LinuxValidatorChildrenSmoke {
    public static void main(String[] args) throws Exception {
        LinuxValidatorChildren.prepare();
        LinuxValidatorPipeSmoke.check();
        var success = LinuxValidatorChildren.spawn(List.of("/bin/true"), 1, 2);
        awaitExit(success);
        require(success.exitCode() == 0 && success.exitSignal() == 0, "normal exit");

        var signalled = LinuxValidatorChildren.spawn(List.of("/bin/sh", "-c", "kill -TERM $$"), 1, 2);
        awaitExit(signalled);
        require(signalled.exitCode() == -1 && signalled.exitSignal() == 15, "signal status");

        Path pidFile = Files.createTempFile("forge-validator-orphan-", ".pid");
        try {
            var orphan = LinuxValidatorChildren.spawn(List.of("/bin/sh", "-c",
                "/bin/sleep 15 </dev/null >/dev/null 2>&1 & echo $! > \"$1\"; exit 7", "sh", pidFile.toString()), 1, 2);
            try {
                long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(3);
                while (!orphan.rootExited()) {
                    require(!orphan.reap(), "lost detached child");
                    require(System.nanoTime() < deadline, "root exit timeout");
                    Thread.sleep(5);
                }
                long pid = Long.parseLong(Files.readString(pidFile).strip());
                require(orphan.exitCode() == 7 && ProcessHandle.of(pid).isPresent(), "orphan identity");
                orphan.killChildren();
                awaitExit(orphan);
                require(ProcessHandle.of(pid).isEmpty(), "orphan survived cleanup");
            }
            finally {
                orphan.killChildren();
                awaitExit(orphan);
            }
        }
        finally {
            Files.deleteIfExists(pidFile);
        }
        System.out.println("linux-validator-child-ownership=PASS");
    }

    private static void awaitExit(LinuxValidatorChildren children) throws Exception {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(3);
        while (!children.reap()) {
            require(System.nanoTime() < deadline, "child exit timeout");
            Thread.sleep(5);
        }
        require(children.rootExited(), "missing root exit status");
    }

    private static void require(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
