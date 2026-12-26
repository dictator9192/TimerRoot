package org.openroot.timerroot;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;

/**
 * Probes the real KernelSU superuser path from this app's own UID.
 *
 * No exploit is involved here. If KernelSU is active (for example loaded into
 * RAM by the separate open-source late-load chain) and the user has authorized
 * this app in KernelSU Manager, "su -c ..." returns uid 0 in u:r:ksu:s0.
 * Otherwise the probe fails closed and the temporary CVE button remains the
 * fallback after a reboot.
 */
final class KernelSu {
    private KernelSu() {}

    static final class Result {
        final boolean authorized;
        final String output;
        final String reason;

        Result(boolean authorized, String output, String reason) {
            this.authorized = authorized;
            this.output = output;
            this.reason = reason;
        }
    }

    static Result probe() {
        Process p = null;
        try {
            ProcessBuilder pb = new ProcessBuilder(
                    "su", "-c",
                    "id; printf '\\nKSU_CTX='; cat /proc/self/attr/current; " +
                    "printf '\\nENFORCE='; getenforce; printf '\\n'");
            pb.redirectErrorStream(true);
            p = pb.start();
            boolean done = p.waitFor(8, TimeUnit.SECONDS);
            if (!done) {
                try { p.destroyForcibly(); } catch (Throwable ignored) {}
                return new Result(false, "", "等待 KernelSU su 返回超时（未激活或授权弹窗未确认）");
            }
            String output;
            try (InputStream in = p.getInputStream()) {
                output = new String(ShizukuBridge.readAll(in), StandardCharsets.UTF_8)
                        .replace("\u0000", "\n").replace("\r", "").trim();
            }
            int exit = p.exitValue();
            boolean ok = exit == 0
                    && output.contains("uid=0(root)")
                    && output.contains("u:r:ksu:s0");
            if (ok) return new Result(true, output, "");
            return new Result(false, output, "su exit=" + exit +
                    (output.isEmpty() ? "（无输出）" : "：" + output));
        } catch (Throwable t) {
            if (p != null) {
                try { p.destroy(); } catch (Throwable ignored) {}
            }
            return new Result(false, "", t.getClass().getSimpleName() + ": " + t.getMessage());
        }
    }
}
