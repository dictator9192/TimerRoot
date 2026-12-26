#!/system/bin/sh
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 woshigenm <woshigenm@gmail.com>

# Runs after GRANT_ROOT, as the KernelSU root profile (uid 0, u:r:ksu:s0).
# Installs the ksud userspace already staged by run.sh.
set -u
D=$(cd "$(dirname "$0")" && pwd)
log() { echo "[stage] $*"; }

log "uid=$(id -u) ctx=$(cat /proc/self/attr/current)"
if grep -q '^kernelsu ' /proc/modules; then
    log "kernelsu live"
else
    log "kernelsu missing"
fi
if [ "$(id -u)" != "0" ]; then
    log "not uid 0"
    echo STAGE_FAIL
    exit 1
fi

if [ -x "$D/ksud" ]; then
    # A userspace installed by a different injection chain (other ksud uapi)
    # leaves the live module's su hook unable to resolve /system/bin/su.
    # Move it aside so ksud install rebuilds a matching /data/adb/ksu.
    if [ -d /data/adb/ksu ] && [ ! -e /data/adb/ksu.bak ]; then
        mv /data/adb/ksu /data/adb/ksu.bak 2>>"$D/root_stage.log"
        log "ksu_moved=1 stale=$?"
    fi
    mkdir -p /data/adb/ksu/bin /data/adb/modules 2>>"$D/root_stage.log"
    cp -f "$D/ksud" /data/adb/ksud 2>>"$D/root_stage.log"
    chmod 755 /data/adb/ksud 2>>"$D/root_stage.log"
    log "ksud_version=$("$D/ksud" --version 2>&1 | head -1)"
fi
if [ -x /data/adb/ksud ]; then
    /data/adb/ksud install >>"$D/root_stage.log" 2>&1
    log "ksud_install_rc=$?"
    ln -sf /data/adb/ksud /data/adb/ksu/bin/su 2>>"$D/root_stage.log"
    ln -sf /data/adb/ksud /data/adb/ksu/bin/ksud 2>>"$D/root_stage.log"
    # Do not run "ksud late-load" here: it restarts the KernelSU manager,
    # which launches the manager UI and re-enables shell_su_adb_only.
    /data/adb/ksud feature set su_compat 1 >>"$D/root_stage.log" 2>&1
    log "su_compat_rc=$?"
    # Allow su from shell-uid processes spawned by the app/Shizuku, not only
    # from an adbd or ksu ancestor (MagicRoot uses allow_shell the same way).
    /data/adb/ksud feature set shell_su_adb_only 0 >>"$D/root_stage.log" 2>&1
    log "shell_su_adb_only_rc=$?"
    echo 1 > /sys/fs/selinux/enforce 2>>"$D/root_stage.log"
    log "enforce_rc=$? now=$(getenforce)"
    /data/adb/ksud debug mark refresh >>"$D/root_stage.log" 2>&1 || true
else
    log "ksud missing"
    echo STAGE_FAIL
    exit 1
fi
log "id: $(id)"
echo ROOT_STAGE_OK
