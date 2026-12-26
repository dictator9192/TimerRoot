package org.openroot.timerroot;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.Locale;

import rikka.shizuku.Shizuku;
import rikka.shizuku.ShizukuRemoteProcess;

/** Minimal, deliberately narrow bridge between the app and Shizuku's shell process API. */
final class ShizukuBridge {
    static final String REMOTE_DIR = "/data/local/tmp/cve98260-songyuan";
    static final String REMOTE_BIN = REMOTE_DIR + "/timer";
    private static final String REMOTE_TMP = REMOTE_DIR + "/timer.new";

    private ShizukuBridge() {}

    /**
     * Shizuku API 13.1.5 still contains newProcess (the server supports it), but
     * the method is private in that artifact. It is invoked reflectively here
     * without touching Android hidden APIs. No other reflection is used.
     */
    static synchronized ShizukuRemoteProcess spawn(String[] command, String[] env, String cwd)
            throws Exception {
        Method m = Shizuku.class.getDeclaredMethod(
                "newProcess", String[].class, String[].class, String.class);
        m.setAccessible(true);
        try {
            return (ShizukuRemoteProcess) m.invoke(null, command, env, cwd);
        } catch (InvocationTargetException e) {
            Throwable cause = e.getCause();
            if (cause instanceof Exception) throw (Exception) cause;
            if (cause instanceof Error) throw (Error) cause;
            throw e;
        }
    }

    /**
     * Deploy the embedded ELF through a Shizuku-spawned shell process. The ELF
     * bytes go over stdin, so no app-private file has to be readable by shell.
     */
    static String deploy(byte[] elf, String expectedSha256) throws Exception {
        String cmd = "umask 077; mkdir -p " + REMOTE_DIR
                + " && chmod 700 " + REMOTE_DIR
                + " && cat > " + REMOTE_TMP
                + " && chmod 700 " + REMOTE_TMP
                + " && mv -f " + REMOTE_TMP + " " + REMOTE_BIN
                + " && sha256sum " + REMOTE_BIN;
        ShizukuRemoteProcess p = spawn(
                new String[]{"/system/bin/sh", "-c", cmd},
                new String[]{"PATH=/system/bin:/system/xbin", "HOME=/data/local/tmp"},
                "/data/local/tmp");
        final ByteArrayOutputStream err = new ByteArrayOutputStream();
        Thread errReader = new Thread(() -> {
            try {
                copy(p.getErrorStream(), err);
            } catch (Throwable ignored) {
            }
        }, "timerroot-deploy-stderr");
        errReader.start();

        OutputStream stdin = p.getOutputStream();
        stdin.write(elf);
        stdin.flush();
        stdin.close();

        String stdout = new String(readAll(p.getInputStream()), "UTF-8");
        int exit = p.waitFor();
        errReader.join();
        String stderr = new String(err.toByteArray(), "UTF-8").trim();
        if (exit != 0) {
            throw new IOException("部署失败，exit=" + exit + (stderr.isEmpty() ? "" : "：" + stderr));
        }
        String first = stdout.trim();
        int nl = first.indexOf('\n');
        if (nl >= 0) first = first.substring(0, nl);
        int ws = first.indexOf(' ');
        String remoteSha = (ws > 0 ? first.substring(0, ws) : first).toLowerCase(Locale.US);
        if (!expectedSha256.equalsIgnoreCase(remoteSha)) {
            throw new IOException("设备端 ELF 校验不一致：" + remoteSha);
        }
        return stdout.trim();
    }

    /**
     * Write one pinned asset to a fixed /data/local/tmp path through a shell
     * spawned by Shizuku, then verify it with the device's sha256sum.
     */
    static String writeVerified(byte[] data, String dest, String expectedSha256, int mode)
            throws Exception {
        int slash = dest.lastIndexOf('/');
        if (slash <= 0) throw new IOException("invalid destination " + dest);
        String parent = dest.substring(0, slash);
        String tmp = dest + ".new";
        String octal = Integer.toOctalString(mode);
        String cmd = "umask 077; mkdir -p " + parent + " && chmod 711 " + parent
                + " && cat > " + tmp + " && chmod " + octal + " " + tmp
                + " && mv -f " + tmp + " " + dest + " && sha256sum " + dest;
        ShizukuRemoteProcess p = spawn(
                new String[]{"/system/bin/sh", "-c", cmd},
                new String[]{"PATH=/system/bin:/system/xbin", "HOME=/data/local/tmp"},
                "/data/local/tmp");
        final ByteArrayOutputStream err = new ByteArrayOutputStream();
        Thread errReader = new Thread(() -> {
            try { copy(p.getErrorStream(), err); } catch (Throwable ignored) {}
        }, "timerroot-deploy-stderr");
        errReader.start();
        OutputStream stdin = p.getOutputStream();
        stdin.write(data);
        stdin.flush();
        stdin.close();
        String stdout = new String(readAll(p.getInputStream()), "UTF-8");
        int exit = p.waitFor();
        errReader.join();
        String stderr = new String(err.toByteArray(), "UTF-8").trim();
        if (exit != 0) {
            throw new IOException("部署 " + dest + " 失败 exit=" + exit +
                    (stderr.isEmpty() ? "" : "：" + stderr));
        }
        String[] parts = stdout.trim().split("\\s+");
        String remoteSha = parts.length == 0 ? "" : parts[0].toLowerCase(Locale.US);
        if (!expectedSha256.equalsIgnoreCase(remoteSha)) {
            throw new IOException("设备端校验不一致 " + dest + "：" + remoteSha);
        }
        return remoteSha;
    }

    static byte[] readAll(InputStream in) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        copy(in, out);
        return out.toByteArray();
    }

    static void copy(InputStream in, OutputStream out) throws IOException {
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
    }
}
