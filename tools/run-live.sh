#!/bin/sh
set -e

ROOT=$(cd "$(dirname "$0")/.." && pwd)
CFG=/tmp/monnett.toml

if [ -n "$1" ] && [ "${1#-}" = "$1" ]; then
    IFACE=$1
    shift
else
    IFACE=$(ip route | awk '/default/ {print $5; exit}')
fi

if [ -z "$IFACE" ]; then
    echo "no default interface, give one: $0 <iface> [options]" >&2
    exit 1
fi

make -C "$ROOT/engine" -s
sudo install -m 644 -o root -g root "$ROOT/configs/default.toml" "$CFG"
echo "live on $IFACE, Ctrl+C to stop"
exec sudo "$ROOT/engine/build/monnett" -c "$CFG" -i "$IFACE" "$@"
