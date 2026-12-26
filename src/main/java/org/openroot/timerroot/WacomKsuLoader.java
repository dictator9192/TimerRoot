package org.openroot.timerroot;

import android.content.Context;

import java.io.InputStream;

/**
 * Assets for the second Songyuan port (OS4.0.100.4, kernel gb1d12d482d76).
 *
 * The first stage is the open-source Wacom CVE-2026-98499/99491 chain adapted
 * to this exact vmlinux. It gives our own helper uid0 credentials; that helper
 * rebuilds the SELinux policy after the permissive window, loads a relocated
 * copy of official KernelSU v3.3.2 with finit_module, and is then stopped.
 * Only RAM and /data/local/tmp are changed; every effect disappears on reboot.
 */
final class WacomKsuLoader {
    private WacomKsuLoader() {}

    static final String DIR = "/data/local/tmp/timerroot-wacom";
    static final String RELEASE = DeviceCheck.WACOM_KSU_LOADER_RELEASE;
    static final String SYMS_REMOTE = "ko-syms-" + RELEASE + ".txt";

    static final class FileSpec {
        final String asset, remote;
        final int mode;
        final String sha256;

        FileSpec(String asset, String remote, int mode, String sha256) {
            this.asset = asset;
            this.remote = remote;
            this.mode = mode;
            this.sha256 = sha256;
        }
    }

    static final FileSpec[] FILES = {
            new FileSpec("wacom-plant", "wacom-plant", 0755,
                    "c5f6f9495d741d3b7f6933295cb9cdb267e81fdb9288fb3b66fe9f45c1ed0bba"),
            new FileSpec("wacom-perm", "wacom-perm", 0755,
                    "9d7e113f96e0b77e359eef92b6f8a7b4ca569d4db68c7e227befc7c929e82d14"),
            new FileSpec("wacom-ko-patch", "wacom-ko-patch", 0755,
                    "ba1e62c97e5929cd73d84184cec7af88cd45990a28b25cf03ff5774dcc982cdd"),
            new FileSpec("wacom-load", "wacom-load", 0755,
                    "227d9ff315df2e50a77f96c1278ab2a7c71a89ac4913a6c8cfa512aabdc31e47"),
            new FileSpec("wacom-official.ko", "kernelsu-official.ko", 0644,
                    "88dfa46395894a77bce9faeb617546a602f6b415c919c6253ffe7c8e5946ff85"),
            new FileSpec("wacom-ko-syms.txt", SYMS_REMOTE, 0644,
                    "01e7927d243051c90eb94cd576056ad51e767d3ea53b1efefc4b9bd74b261456"),
            new FileSpec("wacom-run.sh", "wacom-run.sh", 0755,
                    "16a4cd00c9e3b648f3d7ea8251f2286f95a291e2f40cfb7b665fe816b7630e9f")
    };

    static boolean supported(String release) {
        return RELEASE.equals(release);
    }

    static void deployAll(Context context, KsuLoader.Sink sink) throws Exception {
        for (FileSpec f : FILES) {
            byte[] data;
            try (InputStream in = context.getAssets().open(f.asset)) {
                data = ShizukuBridge.readAll(in);
            }
            String localSha = KsuLoader.sha256(data);
            if (!f.sha256.equalsIgnoreCase(localSha)) {
                throw new SecurityException("内嵌 Wacom KernelSU 加载资产哈希不符：" + f.asset);
            }
            String remoteSha = ShizukuBridge.writeVerified(
                    data, DIR + "/" + f.remote, f.sha256, f.mode);
            sink.line("[app] deploy " + f.remote + " (" + data.length + " B) sha256=" +
                    remoteSha + " ✅");
        }
    }
}
