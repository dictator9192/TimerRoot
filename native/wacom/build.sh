#!/bin/sh
# Rebuild the arm64 Wacom port binaries embedded in assets/wacom-*.
# Requires Android NDK r30 (tested 30.0.16248370). Run from the repository root.
set -eu
NDK=${ANDROID_NDK_HOME:?set ANDROID_NDK_HOME to Android NDK r30}
case "$(uname -s)" in
  Darwin) HOST=darwin-x86_64 ;;
  Linux) HOST=linux-x86_64 ;;
  MINGW*|MSYS*|CYGWIN*) HOST=windows-x86_64 ;;
  *) echo "unsupported host; set CC and STRIP manually" >&2; exit 2 ;;
esac
BIN="$NDK/toolchains/llvm/prebuilt/$HOST/bin"
CC="$BIN/aarch64-linux-android29-clang"
STRIP="$BIN/llvm-strip"
[ -x "$CC" ] || CC="$CC.cmd"
S=$PWD/native/wacom
O=$PWD/build/native-wacom
mkdir -p "$O"

# Upstream woshigenm code is MIT; cl0925 Wacom port and our derived changes are GPL-2.0-only.
"$CC" -O2 -static -w -I "$S" -Dmain=agent_main -c "$S/W61258_agent.c" -o "$O/agent.o"
"$CC" -O2 -static -w -I "$S" -c "$S/songyuan_probe.c" -o "$O/probe.o"
"$CC" -static "$O/probe.o" "$O/agent.o" -o "$O/wacom-plant"
"$CC" -O2 -static -w -I "$S" -c "$S/songyuan_perm.c" -o "$O/perm.o"
"$CC" -static "$O/perm.o" "$O/agent.o" -o "$O/wacom-perm"
"$CC" -O2 -static -w "$S/ksu_load.c" -o "$O/wacom-load"
"$CC" -O2 -static -w "$PWD/native/legacy-ksu-loader/ko_patch.c" -o "$O/wacom-ko-patch"
for f in wacom-plant wacom-perm wacom-load wacom-ko-patch; do
  "$STRIP" --strip-all "$O/$f"
  cp "$O/$f" "$PWD/assets/$f"
done
echo "Native assets rebuilt. Run: sha256sum assets/wacom-plant assets/wacom-perm assets/wacom-load assets/wacom-ko-patch"
