package org.openroot.timerroot;

import android.content.Context;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Locale;

/**
 * Assets for the mature, memory-only KernelSU late-load chain adapted from
 * woshigenm/CVE-2026-98260 v1.4.7-app. The APK only carries the loader, the
 * official LKM's symbol map and scripts. At run time run.sh extracts ksud and
 * the unmodified official android16-6.12 LKM from the installed KernelSU
 * Manager. Nothing here writes a partition or a boot/vendor image.
 */
final class KsuLoader {
    private KsuLoader() {}

    static final String DIR = "/data/local/tmp/cve98260-woshigenm";
    static final String SYMS = "ko-syms-6.12.69-android16-6-g0a1dc0413ec7-ab16271006-4k.txt";

    interface Sink {
        void line(String text);
    }

    static final class AssetFile {
        final String name;
        final int mode;
        final String sha256;

        AssetFile(String name, int mode, String sha256) {
            this.name = name;
            this.mode = mode;
            this.sha256 = sha256;
        }
    }

    // Modes are Unix permission bits (0755 / 0644).
    static final AssetFile[] FILES = {
            new AssetFile("magicroot", 0755,
                    "52a7cab2648617cb2afb0e8269c982591b11234b0c482da5be91a7dd089d49ba"),
            new AssetFile("libmagicroot.so", 0755,
                    "a8b923441197bae0c3b650fd1e0bf1a9ac2a389a111261fac6a6cb3b19321a69"),
            new AssetFile("run.sh", 0755,
                    "35e6052c2a9f1953198a98ef6016d55018459b6459b59bd88ef30960abda87a7"),
            new AssetFile("root_stage.sh", 0755,
                    "48e83534c42ef72e9265e9e0f2a394c74350cb56a6edec121b322a758fb60bc1"),
            new AssetFile(SYMS, 0644,
                    "fe99ef51725fba74a69a7d5aaa23c491baae2968f6ff1d706bd5678f7c03777c")
    };

    static boolean supported(String release) {
        return DeviceCheck.KSU_LOADER_RELEASE.equals(release);
    }

    static void deployAll(Context context, Sink sink) throws Exception {
        for (AssetFile f : FILES) {
            byte[] data;
            // Keep loader assets flat at the assets root: aapt2 on Windows
            // otherwise records nested -A paths with backslashes, which
            // AssetManager cannot open. The remote file name stays canonical.
            try (InputStream in = context.getAssets().open("ksu-" + f.name)) {
                data = ShizukuBridge.readAll(in);
            }
            String localSha = sha256(data);
            if (!f.sha256.equalsIgnoreCase(localSha)) {
                throw new SecurityException("内嵌 KernelSU 加载资产哈希不符：" + f.name);
            }
            String remoteSha = ShizukuBridge.writeVerified(data, DIR + "/" + f.name, f.sha256, f.mode);
            sink.line("[app] deploy " + f.name + " (" + data.length + " B) sha256=" +
                    remoteSha + " ✅");
        }
    }

    static String sha256(byte[] bytes) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] digest = md.digest(bytes);
        StringBuilder sb = new StringBuilder(digest.length * 2);
        for (byte b : digest) sb.append(String.format(Locale.US, "%02x", b & 0xff));
        return sb.toString();
    }
}
