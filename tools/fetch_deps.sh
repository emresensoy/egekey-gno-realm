#!/bin/sh
# Fetches the pinned third-party sources into third_party/ (not part of the EgeKey sources).
#   gnolang/gno        official Gno.land code, used by host/gnoverify (Apache-2.0 / GNO license)
#   NXP/plug-and-trust SE05x middleware mini package, built by firmware/components/se05x_mw (BSD-3-Clause)
set -e
ROOT=$(cd "$(dirname "$0")/.." && pwd)
fetch() { # dir url commit
    if [ ! -d "$ROOT/third_party/$1/.git" ]; then
        git clone -q "$2" "$ROOT/third_party/$1"
    fi
    git -C "$ROOT/third_party/$1" fetch -q --depth 1 origin "$3" 2>/dev/null || git -C "$ROOT/third_party/$1" fetch -q origin
    git -C "$ROOT/third_party/$1" checkout -q "$3"
    echo "$1 $(git -C "$ROOT/third_party/$1" rev-parse --short HEAD)"
}
fetch gno https://github.com/gnolang/gno.git 296f29ac3a70e2110bdc84c0975aa43625b31132
fetch plug-and-trust https://github.com/NXP/plug-and-trust.git 7102413e0457d3dfa4fc4be686ca8ec50bd9f5e2
