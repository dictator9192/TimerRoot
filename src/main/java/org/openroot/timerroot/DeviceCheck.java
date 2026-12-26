package org.openroot.timerroot;

import android.os.Build;
import android.system.Os;

import java.io.FileInputStream;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Two separate questions, deliberately not conflated:
 *
 * 1. CVE-2026-98260 THEORETICAL upstream affectedness from the Linux CVE
 *    record: introduced in 5.7; fixed per stable branch at 5.10.275,
 *    5.15.226, 6.1.191, 6.6.158, 6.12.112, 6.18.54, 7.2.8 and in mainline 7.3.
 *    This is a version-only hint. Backports/vendor patches can invalidate it.
 *
 * 2. Whether this APK can safely EXECUTE the address-dependent native chain.
 *    The embedded ELF only carries exact per-build profiles. A theoretically
 *    affected kernel without one is shown as affected but is never executed.
 */
final class DeviceCheck {
    enum CveVerdict {
        BEFORE_5_7,
        FIXED_STABLE_BRANCH,
        FIXED_MAINLINE,
        THEORETICALLY_AFFECTED,
        UNKNOWN_VERSION
    }

    /** Exact profiles compiled into assets/timer-arm64 (kbuild_table). */
    static final String[] SUPPORTED_RELEASES = {
            "6.1.138-android14-11-g7b9e94e37cfa-mi",
            "6.6.118-android15-8-gf72a02f47f4b-abogki551678766-4k",
            "6.12.69-android16-6-g5fd39602326e-ab16372235-4k",
            "6.12.69-android16-6-g242e1a07f878-ab15865446-4k",
            "6.12.69-android16-6-g0a1dc0413ec7-ab16271006-4k"
    };
    static final String LOCAL_TESTED_RELEASE =
            "6.12.69-android16-6-g0a1dc0413ec7-ab16271006-4k";
    /** Exact profile of the bundled, audited KernelSU RAM-only loader. */
    static final String KSU_LOADER_RELEASE = LOCAL_TESTED_RELEASE;
    /** OS4.0.100.4 port: Wacom UAF -> SELinux policy rebuild -> official v3.3.2 LKM. */
    static final String WACOM_KSU_LOADER_RELEASE =
            "6.12.69-android16-6-gb1d12d482d76-ab16966461-4k";

    private static final Pattern VERSION = Pattern.compile("^(\\d+)\\.(\\d+)\\.(\\d+)");

    final String model;
    final String device;
    final String fingerprint;
    final String release;
    final String securityPatch;
    final String sdk;
    final String selinux;

    final boolean versionParsed;
    final int major, minor, patch;
    final CveVerdict cveVerdict;
    final boolean theoreticalAffected;
    final String cveSummary;

    final boolean exploitProfile;
    final boolean ksuLoaderProfile;
    final boolean wacomKsuProfile;
    final String exploitReason;

    private DeviceCheck(String model, String device, String fingerprint, String release,
                        String securityPatch, String sdk, String selinux) {
        this.model = model;
        this.device = device;
        this.fingerprint = fingerprint;
        this.release = release;
        this.securityPatch = securityPatch;
        this.sdk = sdk;
        this.selinux = selinux;

        int ma = -1, mi = -1, pa = -1;
        Matcher m = VERSION.matcher(release);
        if (m.find()) {
            try {
                ma = Integer.parseInt(m.group(1));
                mi = Integer.parseInt(m.group(2));
                pa = Integer.parseInt(m.group(3));
            } catch (NumberFormatException ignored) {
                ma = mi = pa = -1;
            }
        }
        this.major = ma;
        this.minor = mi;
        this.patch = pa;
        this.versionParsed = pa >= 0;

        CveVerdict cv = CveVerdict.UNKNOWN_VERSION;
        String cs = "无法从 release 解析 major.minor.patch：" + release;
        boolean affected = false;
        if (versionParsed) {
            int[] fixed = fixedPatchFor(ma, mi);
            if (compare(ma, mi, pa, 5, 7, 0) < 0) {
                cv = CveVerdict.BEFORE_5_7;
                cs = "理论上不受影响：早于 5.7（该旧问题引入版本）";
            } else if (ma > 7 || (ma == 7 && mi >= 3)) {
                cv = CveVerdict.FIXED_MAINLINE;
                cs = "理论上不受影响：≥ 7.3，已含主线修复";
            } else if (fixed != null) {
                String branch = ma + "." + mi;
                if (pa < fixed[0]) {
                    cv = CveVerdict.THEORETICALLY_AFFECTED;
                    affected = true;
                    cs = "理论上受影响：" + ma + "." + mi + "." + pa + " < 修复版 "
                            + branch + "." + fixed[0] + "（该 stable 分支）";
                } else {
                    cv = CveVerdict.FIXED_STABLE_BRANCH;
                    cs = "理论上不受影响：" + ma + "." + mi + "." + pa + " ≥ 修复版 "
                            + branch + "." + fixed[0];
                }
            } else {
                // Linux CNA marks versions from 5.7 onward affected unless a
                // listed branch contains the fix. Interim/EOL lines not listed
                // here have no branch fix, so only a mainline fixed version or
                // an explicit vendor backport can clear them.
                cv = CveVerdict.THEORETICALLY_AFFECTED;
                affected = true;
                cs = "理论上受影响：" + ma + "." + mi + "." + pa + " 位于 5.7–7.2，" +
                        "且不在所列已修复 stable 分支/版本中（可能已 EOL）";
            }
        }
        if (WACOM_KSU_LOADER_RELEASE.equals(release)) {
            // The OS4.0.100.4 vendor build backported the timer fix even though
            // its version prefix is still 6.12.69. This build is supported by
            // the separate Wacom port, not by the old timer chain.
            cv = CveVerdict.FIXED_STABLE_BRANCH;
            affected = false;
            cs = "该厂商构建已静态核验：旧计时器链不适用";
        }
        this.cveVerdict = cv;
        this.theoreticalAffected = affected;
        this.cveSummary = cs;
        // A backport can make even a reported version below the boundary safe;
        // only static inspection of that exact kernel proves presence/absence.

        boolean exact = false;
        for (String candidate : SUPPORTED_RELEASES) {
            if (candidate.equals(release)) { exact = true; break; }
        }
        this.exploitProfile = exact;
        this.wacomKsuProfile = WACOM_KSU_LOADER_RELEASE.equals(release);
        this.ksuLoaderProfile = KSU_LOADER_RELEASE.equals(release) || wacomKsuProfile;
        this.exploitReason = exact ? "" :
                "没有此 release 的精确原生利用 profile；理论受影响不等于可以安全执行";
    }

    /**
     * Linux CVE-2026-98260 branch fixes (patch component for a matching
     * major.minor; null when that line has no listed stable fix).
     */
    private static int[] fixedPatchFor(int ma, int mi) {
        if (ma == 5 && mi == 10) return new int[]{275};
        if (ma == 5 && mi == 15) return new int[]{226};
        if (ma == 6 && mi == 1) return new int[]{191};
        if (ma == 6 && mi == 6) return new int[]{158};
        if (ma == 6 && mi == 12) return new int[]{112};
        if (ma == 6 && mi == 18) return new int[]{54};
        if (ma == 7 && mi == 2) return new int[]{8};
        return null;
    }

    private static int compare(int a, int b, int c, int x, int y, int z) {
        if (a != x) return Integer.compare(a, x);
        if (b != y) return Integer.compare(b, y);
        return Integer.compare(c, z);
    }

    static DeviceCheck inspect() {
        String release = "unknown";
        try {
            release = Os.uname().release;
        } catch (Throwable ignored) {
            // Keep "unknown"; both gates fail closed.
        }
        return new DeviceCheck(
                String.valueOf(Build.MODEL),
                String.valueOf(Build.DEVICE),
                String.valueOf(Build.FINGERPRINT),
                release,
                String.valueOf(Build.VERSION.SECURITY_PATCH),
                Build.VERSION.RELEASE + " / API " + Build.VERSION.SDK_INT,
                readSelinux());
    }

    private static String readSelinux() {
        try (FileInputStream in = new FileInputStream("/sys/fs/selinux/enforce")) {
            int c = in.read();
            if (c == '1') return "Enforcing";
            if (c == '0') return "Permissive";
        } catch (Throwable ignored) {
        }
        return "App 无权限读取（不参与门禁）";
    }
}
