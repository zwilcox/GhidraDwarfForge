# Sourced by the installed Bash launchers after resolving the Ghidra and extension roots.
forge_java() {
    local ghidra=$1 selected=$2 bootstrap selected_home
    if [[ -z $selected ]]; then
        bootstrap=$(type -P java) || bootstrap="${JAVA_HOME:-}/bin/java"
        [[ -x $bootstrap ]] || fail 'Java is required to launch Ghidra'
        selected_home=$("$bootstrap" -cp "$ghidra/support/LaunchSupport.jar" LaunchSupport "$ghidra" -jdk_home) ||
            fail 'Ghidra could not select a supported JDK'
        [[ -n $selected_home ]] || fail 'Ghidra did not select a JDK'
        selected="$selected_home/bin/java"
    fi
    selected=$(realpath -e -- "$selected") || fail 'Java executable is missing'
    [[ -f $selected && -x $selected ]] || fail 'Java selection is not executable'
    printf '%s\n' "$selected"
}

forge_classpath() {
    local ghidra=$1 extension=$2 dependency classpath=
    for dependency in "$extension/lib/GhidraDwarfForge.jar" \
            "$ghidra/Ghidra/Framework/Pty/lib/jna-5.14.0.jar" \
            "$ghidra/Ghidra/Framework/Generic/lib/gson-2.13.2.jar"; do
        [[ -f $dependency ]] || fail "required installed dependency is missing: $dependency"
        [[ $dependency != *:* ]] || fail 'Java classpath installation paths cannot contain a colon'
        classpath+="${classpath:+:}$dependency"
    done
    printf '%s\n' "$classpath"
}
