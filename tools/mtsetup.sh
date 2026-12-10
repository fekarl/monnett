#!/bin/sh
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
PREFIX=/usr/local
CONFDIR=/etc/monnett
CHECK_ONLY=0
ASSUME_YES=0
BUILD_ONLY=0
UNINSTALL=0
PY_MAJOR=3
PY_MINOR=11
KERNEL_MAJOR=3
KERNEL_MINOR=14

usage() {
    cat <<USAGE
usage: $0 [-c] [-y] [-n] [-p PREFIX] [-u] [-h]
  -c          only check the dependencies, change nothing
  -y          install missing packages without asking
  -n          build only, do not install
  -p PREFIX   install under PREFIX (default /usr/local)
  -u          uninstall
  -h          this help
USAGE
}

while getopts cynp:uh opt; do
    case $opt in
    c) CHECK_ONLY=1 ;;
    y) ASSUME_YES=1 ;;
    n) BUILD_ONLY=1 ;;
    p) PREFIX=$OPTARG ;;
    u) UNINSTALL=1 ;;
    h) usage; exit 0 ;;
    *) usage >&2; exit 1 ;;
    esac
done
shift $((OPTIND - 1))
if [ $# -ne 0 ]; then
    usage >&2
    exit 1
fi

say() { printf '%s\n' "$*"; }
good() { printf '  ok       %s\n' "$*"; }
bad() { printf '  missing  %s\n' "$*"; }
warn() { printf '  warning  %s\n' "$*"; }
die() { printf 'mtsetup: %s\n' "$*" >&2; exit 1; }

TMPD=$(mktemp -d /tmp/monnett-setup-XXXXXX)
trap 'rm -rf "$TMPD"' EXIT

if [ "$(id -u)" -eq 0 ]; then
    SUDO=
else
    SUDO=sudo
fi

need_root() {
    if [ -n "$SUDO" ] && ! command -v sudo >/dev/null 2>&1; then
        die "this step needs root: run it as root or install sudo"
    fi
}

detect_pm() {
    for pm in apt-get dnf yum zypper pacman apk; do
        if command -v "$pm" >/dev/null 2>&1; then
            say "$pm"
            return
        fi
    done
    say none
}

package_for() {
    case "$1:$2" in
    apt-get:cc) say gcc ;;
    apt-get:pcap) say libpcap-dev ;;
    apt-get:cap) say libcap-dev ;;
    dnf:cc | yum:cc | zypper:cc) say gcc ;;
    dnf:pcap | yum:pcap | zypper:pcap) say libpcap-devel ;;
    dnf:cap | yum:cap | zypper:cap) say libcap-devel ;;
    pacman:cc) say gcc ;;
    pacman:pcap) say libpcap ;;
    pacman:cap) say libcap ;;
    pacman:python) say python ;;
    apk:cc) say gcc musl-dev linux-headers ;;
    apk:pcap) say libpcap-dev ;;
    apk:cap) say libcap-dev ;;
    *:make) say make ;;
    *:python) say python3 ;;
    esac
}

install_packages() {
    need_root
    case $PM in
    apt-get) $SUDO apt-get update && $SUDO apt-get install -y "$@" ;;
    dnf) $SUDO dnf install -y "$@" ;;
    yum) $SUDO yum install -y "$@" ;;
    zypper) $SUDO zypper --non-interactive install "$@" ;;
    pacman) $SUDO pacman -Syu --needed --noconfirm "$@" ;;
    apk) $SUDO apk add "$@" ;;
    esac
}

links() {
    printf '%s\n' "$1" > "$TMPD/t.c"
    gcc -o "$TMPD/t" "$TMPD/t.c" "$2" >/dev/null 2>&1
}

check_cc() { command -v gcc >/dev/null 2>&1 && links 'int main(void) { return 0; }' -lc; }
check_make() { command -v make >/dev/null 2>&1; }
check_pcap() {
    command -v gcc >/dev/null 2>&1 &&
        links '#include <pcap/pcap.h>
int main(void) { return pcap_lib_version() == 0; }' -lpcap
}
check_cap() {
    command -v gcc >/dev/null 2>&1 &&
        links '#include <sys/capability.h>
int main(void) { return cap_init() == 0; }' -lcap
}
check_python() { command -v python3 >/dev/null 2>&1; }

PYTHON=

py_ok() {
    "$1" -c "import sys; sys.exit(sys.version_info < ($PY_MAJOR, $PY_MINOR))" 2>/dev/null
}

py_version() {
    "$1" -c 'import platform; print(platform.python_version())'
}

find_python() {
    PYTHON=
    for c in python3 python3.14 python3.13 python3.12 python3.11; do
        if command -v "$c" >/dev/null 2>&1 && py_ok "$c"; then
            PYTHON=$c
            return 0
        fi
    done
    return 1
}

check_python_version() {
    if find_python; then
        good "$PYTHON $(py_version "$PYTHON") for the analyzer (needs $PY_MAJOR.$PY_MINOR or newer)"
    elif command -v python3 >/dev/null 2>&1; then
        warn "python3 $(py_version python3) is older than $PY_MAJOR.$PY_MINOR: the analyzer needs tomllib"
    fi
}

newer_python_packages() {
    case $PM in
    apt-get | dnf | yum) say "python3.13 python3.12 python3.11" ;;
    zypper) say "python313 python312 python311" ;;
    pacman) say "python" ;;
    apk) say "python3" ;;
    esac
}

install_one() {
    case $PM in
    apt-get) $SUDO apt-get install -y "$1" ;;
    dnf) $SUDO dnf install -y "$1" ;;
    yum) $SUDO yum install -y "$1" ;;
    zypper) $SUDO zypper --non-interactive install "$1" ;;
    pacman) $SUDO pacman -Syu --needed --noconfirm "$1" ;;
    apk) $SUDO apk add "$1" ;;
    esac
}

ensure_python() {
    if find_python || ! command -v python3 >/dev/null 2>&1; then
        return
    fi
    say "== python"
    say "the analyzer needs Python $PY_MAJOR.$PY_MINOR or newer, python3 here is $(py_version python3)"
    if [ "$PM" = none ]; then
        warn "no known package manager: install Python $PY_MAJOR.$PY_MINOR or newer by hand"
        return
    fi
    if ! ask "install a newer Python next to it (python3 stays as it is)?"; then
        warn "skipped: the engine works, the analyzer will not"
        return
    fi
    need_root
    if [ "$PM" = apt-get ]; then
        $SUDO apt-get update >/dev/null 2>&1 || true
    fi
    for pkg in $(newer_python_packages); do
        if install_one "$pkg" >/dev/null 2>&1 && find_python; then
            break
        fi
    done
    if find_python; then
        good "$PYTHON $(py_version "$PYTHON") installed for the analyzer"
    else
        warn "no package with Python $PY_MAJOR.$PY_MINOR or newer for $PM: the engine works, the analyzer will not"
    fi
}

describe() {
    case $1 in
    cc) say "C compiler (gcc)" ;;
    make) say "make" ;;
    pcap) say "libpcap and its headers" ;;
    cap) say "libcap and its headers" ;;
    python) say "python3 (for the analyzer)" ;;
    esac
}

MISSING=
check_all() {
    MISSING=
    for dep in cc make pcap cap python; do
        if "check_$dep"; then
            [ "$dep" = python ] || good "$(describe "$dep")"
        else
            bad "$(describe "$dep")"
            MISSING="$MISSING $dep"
        fi
    done
}

check_kernel() {
    rel=$(uname -r)
    major=${rel%%.*}
    rest=${rel#*.}
    minor=${rest%%[!0-9]*}
    if [ "$major" -gt "$KERNEL_MAJOR" ] ||
        { [ "$major" -eq "$KERNEL_MAJOR" ] && [ "$minor" -ge "$KERNEL_MINOR" ]; }; then
        good "Linux $rel (SCHED_DEADLINE needs $KERNEL_MAJOR.$KERNEL_MINOR or newer)"
    else
        warn "Linux $rel is older than $KERNEL_MAJOR.$KERNEL_MINOR: SCHED_DEADLINE will not work"
    fi
}

ask() {
    if [ "$ASSUME_YES" -eq 1 ]; then
        return 0
    fi
    if [ ! -t 0 ]; then
        return 1
    fi
    printf '%s [y/N] ' "$1"
    read -r answer
    case $answer in
    y | Y | yes | YES) return 0 ;;
    *) return 1 ;;
    esac
}

uninstall() {
    need_root
    if [ -e "$PREFIX/bin/monnett" ]; then
        $SUDO rm -f "$PREFIX/bin/monnett"
        say "removed $PREFIX/bin/monnett"
    else
        say "nothing at $PREFIX/bin/monnett"
    fi
    if [ -d "$PREFIX/share/monnett" ]; then
        $SUDO rm -rf "$PREFIX/share/monnett"
    fi
    if [ -d "$CONFDIR" ]; then
        say "kept $CONFDIR (remove it with: sudo rm -r $CONFDIR)"
    fi
}

build() {
    say "== build"
    make -C "$ROOT/engine" -s clean
    if [ "$BUILD_ONLY" -eq 1 ]; then
        make -C "$ROOT/engine" -s
    else
        make -C "$ROOT/engine" -s DEFINES="-DDEFAULT_CONFIG=\\\"$CONFDIR/default.toml\\\""
    fi
    if [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_UID:-}" ] && [ -n "${SUDO_GID:-}" ]; then
        chown -R "$SUDO_UID:$SUDO_GID" "$ROOT/engine/build"
    fi
    "$ROOT/engine/build/monnett" -h >/dev/null || die "the built binary does not run"
    good "$ROOT/engine/build/monnett"
}

write_merge_awk() {
    cat > "$TMPD/merge.awk" <<'AWK'
function trim(s) {
    sub(/^[ \t]+/, "", s)
    sub(/[ \t\r]+$/, "", s)
    return s
}
function is_header(t) { return t ~ /^\[[^]]*\]$/ }
function is_key(t) { return t ~ /^[A-Za-z0-9_-]+[ \t]*=/ }
function key_of(t,    k) { k = t; sub(/[ \t]*=.*/, "", k); return k }
function val_of(t,    v) { v = t; sub(/^[^=]*=/, "", v); return trim(v) }
function engine_owned(sec) { return sec == "[engine]" || sec == "[common]" }
function note(msg) { print msg > report }
function flush_extras(sec,    i, k) {
    for (i = 1; i <= ucount[sec]; i++) {
        k = ulist[sec, i]
        if (k in seen_new)
            continue
        if (engine_owned(sec)) {
            note("removed " uname[k] " (no longer used)")
        } else {
            print uline[k]
        }
    }
}
FNR == 1 { f++; cur = "" }
f < 3 {
    t = trim($0)
    if (is_header(t)) {
        cur = t
        if (f == 2 && !(cur in usec)) {
            usec[cur] = 1
            uorder[++nus] = cur
        }
        next
    }
    if (!is_key(t))
        next
    k = cur SUBSEP key_of(t)
    if (f == 1) {
        bval[k] = val_of(t)
    } else {
        uval[k] = val_of(t)
        uline[k] = $0
        uname[k] = key_of(t)
        ulist[cur, ++ucount[cur]] = k
    }
    next
}
{
    t = trim($0)
    if (t == "") {
        blanks++
        next
    }
    if (is_header(t)) {
        flush_extras(cur)
        cur = t
        nsec[cur] = 1
    }
    for (; blanks > 0; blanks--)
        print ""
    if (!is_header(t) && is_key(t)) {
        k = cur SUBSEP key_of(t)
        seen_new[k] = 1
        if (k in uval && !(k in bval && uval[k] == bval[k])) {
            print uline[k]
            if (uval[k] != val_of(t))
                note("kept your " key_of(t) " = " uval[k] " (default: " val_of(t) ")")
            next
        }
        if (!(k in uval))
            note("added " key_of(t) " = " val_of(t))
        else if (uval[k] != val_of(t))
            note("updated " key_of(t) " = " val_of(t) " (was the old default " uval[k] ")")
    }
    print
}
END {
    flush_extras(cur)
    for (i = 1; i <= nus; i++) {
        sec = uorder[i]
        if (sec in nsec || sec == "")
            continue
        if (engine_owned(sec)) {
            for (j = 1; j <= ucount[sec]; j++)
                note("removed " uname[ulist[sec, j]] " (no longer used)")
            continue
        }
        print ""
        print sec
        for (j = 1; j <= ucount[sec]; j++)
            print uline[ulist[sec, j]]
    }
}
AWK
}

legacy_base() {
    sed -e 's/^source = .*/source = "enp0s3"/' "$ROOT/configs/default.toml"
}

install_config() {
    NEW="$ROOT/configs/default.toml"
    CONF="$CONFDIR/default.toml"
    BASE="$PREFIX/share/monnett/default.toml"
    if [ -e "$CONFDIR/default.toml.new" ]; then
        $SUDO rm -f "$CONFDIR/default.toml.new"
    fi
    if [ ! -e "$CONF" ]; then
        $SUDO install -m 644 -o root -g root "$NEW" "$CONF"
        good "$CONF"
    else
        if [ -e "$BASE" ]; then
            cp "$BASE" "$TMPD/base.toml"
        else
            legacy_base > "$TMPD/base.toml"
        fi
        write_merge_awk
        : > "$TMPD/report.txt"
        awk -v report="$TMPD/report.txt" -f "$TMPD/merge.awk" \
            "$TMPD/base.toml" "$CONF" "$NEW" > "$TMPD/merged.toml" ||
            die "could not update $CONF"
        if cmp -s "$TMPD/merged.toml" "$CONF"; then
            good "$CONF (up to date)"
        else
            $SUDO cp -p "$CONF" "$CONF.bak"
            $SUDO install -m 644 -o root -g root "$TMPD/merged.toml" "$CONF"
            good "$CONF (updated, the old one is $CONF.bak)"
            sed 's/^/             /' "$TMPD/report.txt"
        fi
    fi
    $SUDO install -d -m 755 "$PREFIX/share/monnett"
    $SUDO install -m 644 "$NEW" "$BASE"
}

install_files() {
    say "== install"
    need_root
    $SUDO install -d -m 755 "$PREFIX/bin" "$CONFDIR"
    $SUDO install -m 755 "$ROOT/engine/build/monnett" "$PREFIX/bin/monnett"
    good "$PREFIX/bin/monnett"
    install_config
}

if [ "$UNINSTALL" -eq 1 ]; then
    uninstall
    exit 0
fi

PM=$(detect_pm)

say "== dependencies"
check_all
check_python_version
check_kernel

if [ -n "$MISSING" ]; then
    if [ "$CHECK_ONLY" -eq 1 ]; then
        say "missing:$MISSING"
        exit 1
    fi
    if [ "$PM" = none ]; then
        die "no known package manager (apt-get, dnf, yum, zypper, pacman, apk): install the missing parts by hand"
    fi
    PKGS=
    for dep in $MISSING; do
        PKGS="$PKGS $(package_for "$PM" "$dep")"
    done
    say "to install with $PM:$PKGS"
    if ! ask "install them now?"; then
        die "missing dependencies; run again with -y to install them"
    fi
    install_packages $PKGS
    say "== dependencies after install"
    check_all
    check_python_version
    case " $MISSING " in
    *" cc "* | *" make "* | *" pcap "* | *" cap "*) die "still missing:$MISSING" ;;
    *" python "*) warn "python3 is still missing: the engine works, the analyzer will not" ;;
    esac
fi

if [ "$CHECK_ONLY" -eq 1 ]; then
    say "all dependencies found"
    exit 0
fi

ensure_python

build

if [ "$BUILD_ONLY" -eq 1 ]; then
    say "built $ROOT/engine/build/monnett (not installed)"
    exit 0
fi

install_files

say
say "monnett is installed. The engine needs root for capture and SCHED_DEADLINE:"
say "  sudo monnett -i <interface>"
say "  sudo monnett -i <file.pcap>"
say "Settings: $CONFDIR/default.toml   Help: monnett -h"
if find_python; then
    say "Analyzer: $PYTHON analyzer/analyzer.py"
fi
