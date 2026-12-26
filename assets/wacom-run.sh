#!/system/bin/sh
# TimerRoot v3 RAM-only KernelSU loader for OS4.0.100.4 songyuan.
# Runs as ADB shell uid2000 through Shizuku. No partition or disk image is
# written. The only kernel changes are the CVE-2026-98499/99491 UAF writes,
# a temporary SELinux permissive window with policy rebuild, and finit_module.
D=/data/local/tmp/timerroot-wacom
KREL=6.12.69-android16-6-gb1d12d482d76-ab16966461-4k
KO=$D/kernelsu-official.ko
SYMS=$D/ko-syms-$KREL.txt
HELPER=
CMD=
RES=
cd "$D" || { echo "[wacom] missing deployment directory"; exit 90; }

fail() {
    echo "[wacom] FAIL stage=$1 rc=$2"
    # Best effort: do not leave a permissive SELinux state or a live shell-root helper.
    if [ -n "$CMD" ] && [ -d /proc/$HELPER ]; then
        printf 'run /system/bin/setenforce 1\n' > "$CMD" 2>/dev/null
        sleep 1
    fi
    if [ "$(getenforce 2>/dev/null)" = Permissive ]; then
        su -c 'echo 1 > /sys/fs/selinux/enforce' >/dev/null 2>&1
        sleep 1
    fi
    if [ -n "$HELPER" ] && [ -d /proc/$HELPER ]; then
        su -c "kill -9 $HELPER" >/dev/null 2>&1
    fi
    echo "[wacom] enforce=$(getenforce 2>/dev/null) helper_present=$([ -n "$HELPER" ] && [ -d /proc/$HELPER ] && echo yes || echo no)"
    echo WACOM_KSU_CHAIN_FAIL
    exit "$2"
}

wait_for_text() {
    f=$1
    needle=$2
    n=0
    while [ "$n" -lt 400 ]; do
        if grep -q "$needle" "$f" 2>/dev/null; then return 0; fi
        sleep 0.1
        n=$((n + 1))
    done
    return 1
}

echo "[wacom] TimerRoot v3 begin KREL=$KREL"
rm -f "$D/ksu-patched.ko" "$D/wacom-plant.log" "$D/wacom-perm.log" "$D/wacom-patch.log"

echo "[wacom] 1/7 obtain our own temporary root helper via CVE-2026-98499/99491"
./wacom-plant -p > "$D/wacom-plant.log" 2>&1
rc=$?
cat "$D/wacom-plant.log"
[ "$rc" -eq 0 ] || fail plant "$rc"
HELPER=$(sed -n 's/^\[+\] HELPER=\([0-9][0-9]*\).*/\1/p' "$D/wacom-plant.log" | tail -n 1)
case "$HELPER" in
    ''|*[!0-9]*) fail helper-pid 21 ;;
esac
CMD=/data/local/tmp/agent.$HELPER.cmd
RES=/data/local/tmp/agent.$HELPER.res
[ -f "$RES" ] || sleep 0.5
[ -f "$RES" ] || fail helper-files 22
echo "[wacom] helper pid=$HELPER root creds patched; it is our own PoC child only"

echo "[wacom] 2/7 open SELinux permissive window and derive this boot's KASLR slide"
./wacom-perm __perm > "$D/wacom-perm.log" 2>&1
rc=$?
cat "$D/wacom-perm.log"
[ "$rc" -eq 0 ] || fail permissive "$rc"
grep -q '^PERM_ONLY rc=0' "$D/wacom-perm.log" || fail permissive-confirm 31
SLIDE=$(sed -n 's/^\[s\] slide=\(0x[0-9a-f][0-9a-f]*\).*/\1/p' "$D/wacom-perm.log" | tail -n 1)
case "$SLIDE" in
    0x*) ;;
    *) fail slide 32 ;;
esac
echo "[wacom] slide=$SLIDE enforce=$(getenforce)"

echo "[wacom] 3/7 relocate official KernelSU v3.3.2 LKM in a temporary RAM copy"
./wacom-ko-patch "$KO" "$D/ksu-patched.ko" "$SYMS" "$SLIDE" "$KREL" > "$D/wacom-patch.log" 2>&1
rc=$?
cat "$D/wacom-patch.log"
[ "$rc" -eq 0 ] || fail ko-patch "$rc"
grep -q 'PATCHED=243 MISSING=0' "$D/wacom-patch.log" || fail ko-symbols 33
grep -q 'TRACK_THRONE=patched' "$D/wacom-patch.log" || fail ko-track "$rc"
grep -q 'NOENFORCE=patched' "$D/wacom-patch.log" || fail ko-noenforce "$rc"
echo "[wacom] temporary patched module ready (official file and all images untouched)"

echo "[wacom] 4/7 rebuild SELinux policycap BEFORE loading LKM (critical repair step)"
printf 'reloadpolicy\n' > "$CMD" || fail helper-cmd-reload 41
wait_for_text "$RES" 'RELOADPOLICY wr=' || fail reloadpolicy-timeout 42
grep 'RELOADPOLICY' "$RES" | tail -n 1
grep -q 'RELOADPOLICY wr=[0-9][0-9]* len=[0-9][0-9]*' "$RES" || fail reloadpolicy-result 43
sleep 0.4

echo "[wacom] 5/7 finit_module the relocated official LKM into kernel RAM"
printf 'run %s/wacom-load\n' "$D" > "$CMD" || fail helper-cmd-load 51
wait_for_text "$RES" 'finit_module rc=' || fail load-timeout 52
tail -n 6 "$RES"
grep -q 'finit_module rc=0' "$RES" || fail finit-module 53
grep -q '^kernelsu ' /proc/modules || fail module-not-live 54
sleep 0.4

echo "[wacom] 6/7 restore SELinux Enforcing through KernelSU su and stop our helper"
su -c 'echo 1 > /sys/fs/selinux/enforce' >/dev/null 2>&1
sleep 0.3
if [ "$(getenforce)" != Enforcing ]; then
    echo "[wacom] su restore not effective yet; using our root helper for setenforce"
    printf 'run /system/bin/setenforce 1\n' > "$CMD" 2>/dev/null
    n=0
    while [ "$n" -lt 50 ] && [ "$(getenforce)" != Enforcing ]; do sleep 0.1; n=$((n + 1)); done
fi
[ "$(getenforce)" = Enforcing ] || fail restore-enforcing 61
su -c "kill -9 $HELPER" >/dev/null 2>&1
sleep 0.4
if [ -d /proc/$HELPER ]; then
    printf 'run /system/bin/kill -9 %s\n' "$HELPER" > "$CMD" 2>/dev/null
    sleep 0.4
fi
rm -f "$CMD" "$RES" "/data/local/tmp/agent.$HELPER.hb" "/data/local/tmp/agent.$HELPER.exit"

echo "[wacom] 7/7 verify"
echo "[wacom] enforce=$(getenforce)"
grep '^kernelsu ' /proc/modules
su -c 'id' 2>&1 | tail -n 1
su -c 'cat /proc/self/attr/current' 2>&1 | tail -n 1
echo "[wacom] helper_alive=$([ -d /proc/$HELPER ] && echo 1 || echo 0)"
echo "[wacom] uid0 KernelSU root is live until reboot; no partition/image was written"
echo WACOM_KSU_CHAIN_OK
exit 0
