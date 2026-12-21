package ghidradwarfforge;

import java.lang.reflect.Proxy;
import java.util.ArrayList;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.ParameterImpl;
import ghidra.util.task.TaskMonitor;

/** Keep the real signature and every computed storage except the final argument. */
final class ArmParameterStorageMismatch {
    private ArmParameterStorageMismatch() { }

    static void verify(Function function, GhidraParameterAllocation policy) throws Exception {
        var parameters = function.getParameters().clone();
        int last = parameters.length - 1;
        var parameter = parameters[last];
        parameters[last] = new ParameterImpl(parameter.getName(), parameter.getFormalDataType(), function.getProgram());
        if (parameters[last].getVariableStorage().equals(parameter.getVariableStorage())) {
            throw new AssertionError("fixture did not change final storage");
        }
        var mismatch = (Function) Proxy.newProxyInstance(Function.class.getClassLoader(),
            new Class<?>[] {Function.class}, (proxy, method, args) ->
                method.getName().equals("getParameters") ? parameters : method.invoke(function, args));
        var diagnostics = new ArrayList<String>();
        var corrections = policy.corrections(mismatch, TaskMonitor.DUMMY, diagnostics::add);
        if (!corrections.isEmpty() || !diagnostics.isEmpty()) {
            throw new AssertionError("rejected allocation reported corrections: " + diagnostics);
        }
    }
}
