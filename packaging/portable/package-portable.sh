#!/usr/bin/env bash

# Build, package and verify the portable Java 17 ZIP. It contains no executable launcher or Java runtime.
set -euo pipefail

usage() {
    echo "Usage: packaging/portable/package-portable.sh [--allow-uncommitted]" >&2
    exit 2
}
allow_uncommitted=false
if [[ $# -eq 1 && "$1" == "--allow-uncommitted" ]]; then
    allow_uncommitted=true
elif [[ $# -ne 0 ]]; then
    usage
fi

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$repo_root"

if [[ -z "${JAVA_HOME:-}" || ! -x "$JAVA_HOME/bin/javac" \
        || "$("$JAVA_HOME/bin/javac" -version 2>&1)" != javac\ 17.* ]]; then
    echo "Set JAVA_HOME to a Java 17 JDK before building CCT." >&2
    exit 1
fi
for command_name in zip zipinfo unzip shasum; do
    if ! command -v "$command_name" >/dev/null 2>&1; then
        echo "Required packaging command is missing: $command_name" >&2
        exit 1
    fi
done

version="$(tr -d '[:space:]' < tools/85b-swing-gui/src/main/resources/build.version)"
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-rc[0-9]+)?$ ]]; then
    echo "Invalid CCT version: $version" >&2
    exit 1
fi
for module in cardlib conformancelib; do
    module_version="$(tr -d '[:space:]' < "$module/src/main/resources/build.version")"
    if [[ "$module_version" != "$version" ]]; then
        echo "$module version $module_version does not match GUI version $version" >&2
        exit 1
    fi
done

# Record the exact source. A source archive has no Git metadata, so it must supply the commit.
source_note=""
if git -C "$repo_root" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    commit="$(git -C "$repo_root" rev-parse HEAD)"
    if [[ -n "$(git -C "$repo_root" status --porcelain)" ]]; then
        if [[ "$allow_uncommitted" != true ]]; then
            echo "The working tree has uncommitted changes. Commit them, or pass --allow-uncommitted for a labelled test build." >&2
            exit 1
        fi
        source_note=" plus uncommitted changes (test build, not for release)"
    fi
elif [[ -n "${CCT_GIT_COMMIT:-}" ]]; then
    commit="$CCT_GIT_COMMIT"
else
    echo "Set CCT_GIT_COMMIT when building a source archive." >&2
    exit 1
fi

expected_jks_hash="41496e64cb241c8f98bebee33ff2f1f98530d4febc2ab0b9d369910578628a10"
jks_path="conformancelib/src/main/resources/x509-certs/cacerts.jks"
actual_jks_hash="$(shasum -a 256 "$jks_path" | cut -d ' ' -f 1)"
if [[ "$actual_jks_hash" != "$expected_jks_hash" ]]; then
    echo "Trust store differs from the verified v1.0.9 release asset: $jks_path" >&2
    exit 1
fi

build_module() {
    local module="$1"
    shift
    (cd "$module" && ./gradlew --no-daemon clean "$@")
}

build_module cardlib check install
build_module conformancelib check install
build_module tools/85b-swing-gui test shadowJar

jar_name="gov.gsa.pivconformance.gui-${version}-shadow.jar"
jar_path="tools/85b-swing-gui/build/libs/$jar_name"
if [[ ! -f "$jar_path" ]]; then
    echo "Missing GUI Shadow JAR: $jar_path" >&2
    exit 1
fi

timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
output_dir="$repo_root/build/releases/portable-$timestamp${source_note:+-uncommitted}"
if [[ -e "$output_dir" ]]; then
    echo "Choose a new output directory: $output_dir" >&2
    exit 1
fi
mkdir -p "$output_dir"
work="$(mktemp -d "$repo_root/build/.cct-portable.XXXXXX")"
trap 'rm -rf -- "$work"' EXIT
stage="$work/stage"
mkdir "$stage"
archive_name="piv-conformance-v${version}-java17.zip"
archive="$output_dir/$archive_name"

cp "$jar_path" "$stage/"
cp cardlib/src/main/resources/user_log_config.xml "$stage/"
cp conformancelib/src/main/resources/pdval.properties "$stage/"
cp tools/85b-swing-gui/src/main/resources/build.version "$stage/"
for profile in PIV_ICAM_Test_Cards PIV_Production_Cards PIV-I_ICAM_Test_Cards PIV-I_Production_Cards; do
    cp "conformancelib/testdata/${profile}.db" "$stage/"
done
mkdir -p "$stage/x509-certs/valid"
cp "$jks_path" "$stage/x509-certs/cacerts.jks"
cp conformancelib/src/main/resources/x509-certs/valid/policy.xml "$stage/x509-certs/valid/"
cp conformancelib/src/main/resources/x509-certs/valid/valid.zip "$stage/x509-certs/valid/"
sed "s/__CCT_VERSION__/$version/g" tools/85b-swing-gui/packaging/README.txt > "$stage/README.txt"
cp docs/USER_GUIDE.md "$stage/USER_GUIDE.md"
cp LICENSE.md "$stage/LICENSE.md"
sed "s/__CCT_JAR__/$jar_name/g" tools/85b-swing-gui/packaging/run.bat \
    | awk '{ sub(/\r$/, ""); printf "%s\r\n", $0 }' > "$stage/run.bat"
sed "s/__CCT_JAR__/$jar_name/g" tools/85b-swing-gui/packaging/run.sh > "$stage/run.sh"
chmod 755 "$stage/run.sh"
build_jdk="$("$JAVA_HOME/bin/java" -version 2>&1 | sed -n 2p)"
printf '%s\r\n' "CCT $version" "Platform: Windows, macOS or Linux with a separately installed Java 17 runtime" \
    "Included Java runtime: none" "Source commit: $commit$source_note" "Build JDK: $build_jdk" > "$stage/BUILD-INFO.txt"
if grep -l "__CCT_" "$stage/README.txt" "$stage/run.bat" "$stage/run.sh"; then
    echo "Unreplaced packaging placeholder in the files above." >&2
    exit 1
fi

(cd "$stage" && zip -q -X -r "$archive" *)
(cd "$output_dir" && shasum -a 256 "$archive_name" > "$archive_name.sha256")

# Verify the bytes clients will extract: exact contents, launchers, and the regressions under both
# providers with this JDK's Java, from a path containing a space.
expected_entries="BUILD-INFO.txt
LICENSE.md
PIV-I_ICAM_Test_Cards.db
PIV-I_Production_Cards.db
PIV_ICAM_Test_Cards.db
PIV_Production_Cards.db
README.txt
USER_GUIDE.md
build.version
$jar_name
pdval.properties
run.bat
run.sh
user_log_config.xml
x509-certs/cacerts.jks
x509-certs/valid/policy.xml
x509-certs/valid/valid.zip"
actual_entries="$(zipinfo -1 "$archive" | grep -v '/$' | LC_ALL=C sort)"
if [[ "$actual_entries" != "$(LC_ALL=C sort <<< "$expected_entries")" ]]; then
    echo "Unexpected ZIP contents:" >&2
    echo "$actual_entries" >&2
    exit 1
fi
extracted="$work/CCT extracted package"
unzip -q "$archive" -d "$extracted"
if [[ ! -x "$extracted/run.sh" ]] || ! grep -q $'\r$' "$extracted/run.bat"; then
    echo "The extracted launchers lost their permissions or line endings." >&2
    exit 1
fi
case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) separator=";"; native() { cygpath -w "$1"; } ;;
    *) separator=":"; native() { printf '%s' "$1"; } ;;
esac
classpath="$(native "$repo_root/tools/85b-swing-gui/build/classes/java/test")$separator$(native \
    "$repo_root/conformancelib/build/classes/java/test")$separator$(native "$extracted/$jar_name")"
# Run from the work directory: the regressions write a trust-store copy relative to the current directory.
for provider_bc in false true; do
    (cd "$work" && "$JAVA_HOME/bin/java" "-Dcct.repository=$(native "$repo_root")" "-Dcct.regressionBC=$provider_bc" \
        -cp "$classpath" gov.gsa.pivconformance.gui.ReaderAndVersionRegressionTest \
        "$(native "$extracted")" "$(native "$work/data-$provider_bc")")
done

echo "Created $archive"
cat "$archive.sha256"
