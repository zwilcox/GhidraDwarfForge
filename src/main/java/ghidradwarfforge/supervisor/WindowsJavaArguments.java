package ghidradwarfforge.supervisor;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/** Carry helper arguments in the Windows Unicode environment across the JDK launcher. */
public final class WindowsJavaArguments {
    private static final String FLAG = "--windows-environment-arguments";
    private static final String PREFIX = "FORGE_VALIDATOR_ARGUMENT_";
    private static final int MAX_COUNT = 32767;

    private WindowsJavaArguments() { }

    public static void configure(ProcessBuilder builder, int firstArgument) {
        List<String> command = builder.command();
        int count = command.size() - firstArgument;
        if (count > MAX_COUNT) throw new IllegalArgumentException("too many validator arguments");
        for (int i = 0; i < count; i++) {
            // A prefix distinguishes an empty argument from a missing environment variable.
            builder.environment().put(PREFIX + i, "." + command.get(firstArgument + i));
        }
        var launch = new ArrayList<>(command.subList(0, firstArgument));
        launch.add(FLAG);
        launch.add(Integer.toString(count));
        builder.command(launch);
    }

    static boolean transported(String[] args) {
        return args.length == 2 && FLAG.equals(args[0]);
    }

    static String[] restore(String[] args, Map<String, String> environment) {
        if (args.length == 0 || !FLAG.equals(args[0])) return args;
        if (args.length != 2) throw new IllegalArgumentException("expected validator argument count");
        int count = Integer.parseInt(args[1]);
        if (count < 0 || count > MAX_COUNT) throw new IllegalArgumentException("invalid validator argument count");
        var restored = new String[count];
        for (int i = 0; i < count; i++) {
            String value = environment.get(PREFIX + i);
            if (value == null || !value.startsWith(".")) throw new IllegalArgumentException("missing validator argument " + i);
            restored[i] = value.substring(1);
        }
        return restored;
    }
}
