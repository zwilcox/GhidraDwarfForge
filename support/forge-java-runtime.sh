# shellcheck shell=bash
# Shared by the installed report and recovery launchers.
fail() { printf '%s: %s\n' "${0##*/}" "$1" >&2; exit 64; }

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

forge_runtime_jar() {
    local directory=$1 name=$2 file version selected=
    for file in "$directory/$name-"[0-9]*.jar; do
        [[ -f $file ]] || continue
        version=${file##*/}
        version=${version#"$name-"}
        [[ ${version%.jar} =~ ^[0-9]+(\.[0-9]+)*$ ]] || continue
        [[ -z $selected ]] || fail "multiple installed $name runtime JARs in $directory"
        selected=$file
    done
    [[ -n $selected ]] || fail "missing installed $name runtime JAR in $directory"
    printf '%s\n' "$selected"
}

forge_classpath() {
    local ghidra=$1 extension=$2 dependency classpath='' jna gson
    jna=$(forge_runtime_jar "$ghidra/Ghidra/Framework/Pty/lib" jna) || return
    gson=$(forge_runtime_jar "$ghidra/Ghidra/Framework/Generic/lib" gson) || return
    for dependency in "$extension/lib/GhidraDwarfForge.jar" "$jna" "$gson"; do
        [[ -f $dependency ]] || fail "required installed dependency is missing: $dependency"
        [[ $dependency != *:* ]] || fail 'Java classpath installation paths cannot contain a colon'
        classpath+="${classpath:+:}$dependency"
    done
    printf '%s\n' "$classpath"
}
