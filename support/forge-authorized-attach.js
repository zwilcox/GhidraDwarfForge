// Windows Script Host entry point installed by an administrator as attach.js.
// cscript.exe receives only ASCII selections after this fixed script pathname.
function pathArgument(value) {
    if (!value.length || value.length > 87384 || value.length % 4 !== 0 ||
            /[^A-Za-z0-9+/=]/.test(value) || !/^[A-Za-z0-9+/]+={0,2}$/.test(value)) {
        throw new Error("Invalid encoded attachment path");
    }
    return value;
}

function helperArguments(args) {
    if (args.length === 1 && args[0] === "--help") return ["--help"];
    if (args.length !== 4 || args[1].length !== 64 || /[^0-9a-f]/.test(args[1]) ||
            (args[2] !== "attach" && args[2] !== "recover")) {
        throw new Error("Expected encoded request, SHA-256, operation and cancellation selection");
    }
    var result = ["--request-utf8-base64", pathArgument(args[0]), "--request-sha256", args[1],
        "--confirm-target-change", "--enable-security-privilege"];
    if (args[2] === "recover") result.push("--recover");
    if (args[3] !== "-") result.push("--cancel-file-utf8-base64", pathArgument(args[3]));
    return result;
}

function run() {
    var args = [];
    for (var i = 0; i < WScript.Arguments.length; i++) args.push(WScript.Arguments.Item(i));
    var selection = helperArguments(args);
    var files = new ActiveXObject("Scripting.FileSystemObject");
    var shell = new ActiveXObject("WScript.Shell");
    var base = files.GetParentFolderName(WScript.ScriptFullName);
    var system = files.GetSpecialFolder(1).Path;
    var windows = files.GetSpecialFolder(0).Path;
    shell.CurrentDirectory = base;
    var env = shell.Environment("Process");
    var names = [];
    for (var it = new Enumerator(env); !it.atEnd(); it.moveNext()) {
        var entry = String(it.item());
        var equals = entry.indexOf("=");
        if (equals > 0) names.push(entry.substring(0, equals));
    }
    for (i = 0; i < names.length; i++) env.Remove(names[i]);
    env.Item("SystemRoot") = windows;
    env.Item("windir") = windows;
    env.Item("SystemDrive") = files.GetDriveName(windows);
    env.Item("ComSpec") = files.BuildPath(system, "cmd.exe");
    env.Item("PATH") = system;
    // Private, fresh JVM/JNA temporary directory inside the provisioned runtime.
    var scratch = files.CreateFolder(files.BuildPath(files.BuildPath(base, "temp"), files.GetTempName())).Path;
    try {
        env.Item("TEMP") = scratch;
        env.Item("TMP") = scratch;
        // Only the fixed command and validated Base64/hex data reach WshShell.Run.
        // Relative ASCII classpath entries resolve from the protected working directory.
        var command = ".\\jdk\\bin\\java.exe --disable-@files --enable-native-access=ALL-UNNAMED " +
            "-Dghidradwarfforge.authorizedAttachment=true -Duser.home=. " +
            "-cp GhidraDwarfForge.jar;jna.jar;gson.jar ghidradwarfforge.output.AttachmentHelper ";
        return shell.Run(command + selection.join(" "), 0, true);
    }
    finally { files.DeleteFolder(scratch, true); }
}

try { WScript.Quit(run()); }
catch (error) {
    WScript.StdErr.WriteLine("Authorized attachment failed: " + error.message);
    WScript.Quit(70);
}
