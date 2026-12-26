package org.openroot.timerroot;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.TextUtils;
import android.util.Log;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import rikka.shizuku.Shizuku;
import rikka.shizuku.ShizukuRemoteProcess;

/**
 * One-screen, offline front end for the verified CVE-2026-98260 timer exploit.
 *
 * The app itself has no privileges. It asks Shizuku (running as ADB shell, uid
 * 2000) to run the embedded, hash-pinned native ELF and streams the original
 * exploit output back to the user. No closed-source component is downloaded or
 * executed, and the app has no INTERNET permission.
 */
public class MainActivity extends Activity {
    private static final String TAG = "TimerRoot";
    private static final String APP_VERSION = "3.0.2";
    private static final String ASSET_NAME = "timer-arm64";
    private static final String EXPECTED_ELF_SHA256 =
            "c5f01b2412c4b6fc400a76f30746e6c665fe7fad94abb74b32bca331c0435676";
    private static final int REQUEST_SHIZUKU = 0x5348;
    private static final int ACTION_NONE = 0;
    private static final int ACTION_CVE = 1;
    private static final int ACTION_KSU_LOAD = 2;

    private static final int BG = 0xFF07111F;
    private static final int CARD = 0xFF0D1A2D;
    private static final int CARD_ALT = 0xFF102036;
    private static final int BORDER = 0xFF203550;
    private static final int TEXT = 0xFFF2F7FD;
    private static final int MUTED = 0xFF9CB0CA;
    private static final int SUBTLE = 0xFF6F87A5;
    private static final int ACCENT = 0xFF31E0B2;
    private static final int AMBER = 0xFFFFCB76;
    private static final int DANGER = 0xFFFF7385;
    private static final int LOG_BG = 0xFF040A13;
    private static final int LOG_TEXT = 0xFFC5D8ED;

    private final ExecutorService executor = Executors.newSingleThreadExecutor();
    private final Handler ui = new Handler(Looper.getMainLooper());
    private final Object logLock = new Object();
    private final StringBuilder transcript = new StringBuilder();

    private DeviceCheck device;
    private boolean running;
    private boolean loadingKsu;
    private boolean ksuLoadAttempted;
    private boolean cveAttempted;
    private int pendingAction = ACTION_NONE;
    private boolean lastSuccess;
    private boolean ksuAuthorized;
    private boolean ksuChecking;

    private ScrollView scrollView;
    private LinearLayout statusCard;
    private TextView statusTitle;
    private TextView statusDetail;
    private TextView shizukuValue;
    private TextView ksuValue;
    private TextView logView;
    private Button actionButton;
    private Button cveButton;
    private Button copyButton;
    private ProgressBar progressBar;

    private final Shizuku.OnBinderReceivedListener binderReceivedListener = () -> {
        Log.i(TAG, "Shizuku binder received");
        refreshShizukuState();
    };
    private final Shizuku.OnBinderDeadListener binderDeadListener = () -> {
        Log.i(TAG, "Shizuku binder died");
        refreshShizukuState();
    };
    private final Shizuku.OnRequestPermissionResultListener permissionListener =
            (requestCode, grantResult) -> {
                if (requestCode != REQUEST_SHIZUKU) return;
                boolean granted = grantResult == PackageManager.PERMISSION_GRANTED;
                appendLog("[app] Shizuku 授权结果：" + (granted ? "已允许" : "被拒绝"));
                refreshShizukuState();
                if (granted && pendingAction != ACTION_NONE) {
                    int action = pendingAction;
                    pendingAction = ACTION_NONE;
                    if (action == ACTION_KSU_LOAD) startKsuLoadNow();
                    else startRootNow();
                } else if (!granted) {
                    pendingAction = ACTION_NONE;
                    setStage("未获得 Shizuku 授权", "请在 Shizuku 中允许本应用后再次点击按钮。", DANGER);
                }
            };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().setStatusBarColor(BG);
        getWindow().setNavigationBarColor(BG);
        device = DeviceCheck.inspect();
        buildUi();

        Shizuku.addBinderReceivedListenerSticky(binderReceivedListener);
        Shizuku.addBinderDeadListener(binderDeadListener);
        Shizuku.addRequestPermissionResultListener(permissionListener);

        appendLog("[app] TimerRoot " + APP_VERSION + " · 本地临时内核 root / KernelSU 纯内存加载");
        appendLog("[app] 旧计时器链提示：" + device.cveSummary);
        appendLog("[app] 旧版精确原生 profile=" + device.exploitProfile +
                " · KernelSU 内存加载 profile=" + device.ksuLoaderProfile);
        if (device.ksuLoaderProfile) {
            setStage("检查 Shizuku 服务", "等待 Shizuku；授权后可由本应用一键加载纯内存 KernelSU。", ACCENT);
        } else if (device.exploitProfile && device.theoreticalAffected) {
            setStage("检查 Shizuku 服务", "已有此内核的精确原生 profile；等待 Shizuku 授权。", ACCENT);
        } else if (device.theoreticalAffected) {
            setStage("理论上受影响，但没有精确 profile",
                    device.cveSummary + "\n" + device.exploitReason +
                            "\n版本范围只是线索，不能把其它内核的写入地址套用到此内核；已禁用一键利用。",
                    AMBER);
        } else if (device.cveVerdict != DeviceCheck.CveVerdict.UNKNOWN_VERSION) {
            setStage("旧版计时器链：不适用",
                    device.cveSummary + "\n这是上游版本规则与构建核验；本应用不会对该内核执行旧计时器利用。" +
                            (device.ksuLoaderProfile ? "" : "\n此 release 也没有内置 KernelSU 加载 profile。"),
                    ACCENT);
        } else {
            setStage("无法判断内核版本", device.cveSummary, DANGER);
        }
        refreshShizukuState();
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (device != null) refreshShizukuState();
        if (device != null) refreshKernelSuState();
    }

    @Override
    protected void onDestroy() {
        Shizuku.removeBinderReceivedListener(binderReceivedListener);
        Shizuku.removeBinderDeadListener(binderDeadListener);
        Shizuku.removeRequestPermissionResultListener(permissionListener);
        if (!running) executor.shutdown();
        super.onDestroy();
    }

    @Override
    public void onBackPressed() {
        if (running) {
            Toast.makeText(this, "提权正在进行，请保持应用在前台，不要退出或用强杀。", Toast.LENGTH_LONG).show();
            return;
        }
        super.onBackPressed();
    }

    // ---------------------------------------------------------------------
    // UI
    // ---------------------------------------------------------------------

    private int dp(float value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }

    private GradientDrawable rounded(int fill, float radiusDp, int stroke, float strokeDp) {
        GradientDrawable d = new GradientDrawable();
        d.setShape(GradientDrawable.RECTANGLE);
        d.setColor(fill);
        d.setCornerRadius(dp(radiusDp));
        if (stroke != 0) d.setStroke(dp(strokeDp), stroke);
        return d;
    }

    private TextView text(CharSequence value, float sizeSp, int color, boolean bold, boolean mono) {
        TextView v = new TextView(this);
        v.setText(value);
        v.setTextSize(TypedValue.COMPLEX_UNIT_SP, sizeSp);
        v.setTextColor(color);
        v.setLineSpacing(0f, 1.12f);
        if (mono) v.setTypeface(Typeface.MONOSPACE);
        else if (bold) v.setTypeface(Typeface.create("sans-serif-medium", Typeface.BOLD));
        else v.setTypeface(Typeface.create("sans-serif", Typeface.NORMAL));
        return v;
    }

    private LinearLayout.LayoutParams matchWrap(int topMarginDp, int bottomMarginDp) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(topMarginDp);
        lp.bottomMargin = dp(bottomMarginDp);
        return lp;
    }

    private LinearLayout card(int fill, int stroke, int paddingDp) {
        LinearLayout v = new LinearLayout(this);
        v.setOrientation(LinearLayout.VERTICAL);
        v.setPadding(dp(paddingDp), dp(paddingDp), dp(paddingDp), dp(paddingDp));
        v.setBackground(rounded(fill, 18, stroke, 1));
        return v;
    }

    private void addInfoRow(LinearLayout parent, String label, TextView value) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.VERTICAL);
        TextView key = text(label, 11.5f, SUBTLE, true, false);
        key.setLetterSpacing(0.04f);
        row.addView(key);
        LinearLayout.LayoutParams vp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        vp.topMargin = dp(3);
        row.addView(value, vp);
        parent.addView(row, matchWrap(10, 0));
    }

    private void buildUi() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(BG);
        root.setPadding(dp(20), dp(14), dp(20), dp(12));

        TextView eyebrow = text("SOURCE-AVAILABLE  ·  LOCAL RESEARCH BUILD", 11f, ACCENT, true, true);
        eyebrow.setLetterSpacing(0.12f);
        root.addView(eyebrow);
        TextView title = text("TimerRoot", 30f, TEXT, true, false);
        root.addView(title, matchWrap(2, 0));
        TextView subtitle = text("临时内核 root  ·  KernelSU 纯内存加载", 14f, MUTED, false, false);
        root.addView(subtitle, matchWrap(3, 0));

        scrollView = new ScrollView(this);
        scrollView.setFillViewport(true);
        scrollView.setClipToPadding(false);
        scrollView.setVerticalScrollBarEnabled(false);
        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(0, 0, 0, dp(6));
        scrollView.addView(content, new ScrollView.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        root.addView(scrollView, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f) {{ topMargin = dp(14); }});

        // Current state / final verdict.
        statusCard = card(CARD_ALT, ACCENT, 18);
        statusTitle = text("准备就绪", 22f, TEXT, true, false);
        statusDetail = text("", 14f, MUTED, false, false);
        statusDetail.setLineSpacing(0f, 1.22f);
        statusCard.addView(statusTitle);
        statusCard.addView(statusDetail, matchWrap(6, 0));
        content.addView(statusCard, matchWrap(0, 13));

        // Device and runtime state.
        LinearLayout deviceCard = card(CARD, BORDER, 18);
        TextView deviceHeader = text("设备与运行环境", 14f, ACCENT, true, false);
        deviceHeader.setLetterSpacing(0.04f);
        deviceCard.addView(deviceHeader);

        addInfoRow(deviceCard, "设备（仅展示）", text(device.model + " / " + device.device,
                14f, TEXT, false, false));
        addInfoRow(deviceCard, "系统", text("Android " + device.sdk + "  ·  补丁 " + device.securityPatch,
                14f, TEXT, false, false));
        addInfoRow(deviceCard, "内核 release", text(device.release, 13f, TEXT, false, true));
        addInfoRow(deviceCard, "系统指纹（仅展示）", text(device.fingerprint, 11.5f, MUTED, false, true));
        addInfoRow(deviceCard, "旧版计时器利用 profile",
                text(device.exploitProfile ? "✅ 已内置此 release 的旧版 profile" :
                                "— 此 release 不使用旧版计时器链",
                        13f, device.exploitProfile ? ACCENT : MUTED, false, false));
        String ksuProfileText = device.wacomKsuProfile
                ? "✅ 已内置 OS4.0.100.4 Wacom→KernelSU 链"
                : (device.ksuLoaderProfile ? "✅ 已内置 OS4.0.100.1 Songyuan 适配"
                : "— 当前 release 未内置加载 profile");
        addInfoRow(deviceCard, "KernelSU 纯内存加载链",
                text(ksuProfileText, 13f, device.ksuLoaderProfile ? ACCENT : MUTED, false, false));
        shizukuValue = text("检测中…", 14f, AMBER, false, false);
        addInfoRow(deviceCard, "Shizuku", shizukuValue);
        ksuValue = text("检测中…", 13f, MUTED, false, false);
        addInfoRow(deviceCard, "KernelSU（本应用 UID）", ksuValue);
        addInfoRow(deviceCard, "SELinux（仅展示）", text(device.selinux, 13f,
                device.selinux.startsWith("Enforcing") ? ACCENT : MUTED, false, false));
        content.addView(deviceCard, matchWrap(0, 13));

        // Safety / expectation setting.
        LinearLayout warning = card(0xFF261B0E, 0xFF684818, 16);
        TextView warningTitle = text("⚠  先读：两种模式与安全边界", 14f, AMBER, true, false);
        warning.addView(warningTitle);
        TextView warningBody = text(
                "· 每个内核构建需要独立精确 profile；版本前缀相同不代表可利用或可执行。界面只展示实际内置、经过审计的构建，不按版本号猜测可利用性。\n" +
                "· OS4.0.100.4 使用独立开源链：Wacom HID 受控写 → 打开 SELinux 临时窗口并重建策略 → 重定位官方 KernelSU v3.3.2 LKM → finit_module → 恢复 Enforcing。真实 KernelSU root 仅到重启。\n" +
                "· OS4.0.100.1 保留旧版真实 cred / KernelSU 加载 profile；其它未适配版本禁用按钮，不套用其它内核地址。\n" +
                "· 不写任何分区、boot/vendor 镜像，不解锁 BL。内核 UAF/模块加载有重启或数据风险；运行中请保持前台，失败或挂起时硬重启恢复。",
                12.5f, 0xFFFFD9A3, false, false);
        warningBody.setLineSpacing(0f, 1.25f);
        warning.addView(warningBody, matchWrap(7, 0));
        content.addView(warning, matchWrap(0, 13));

        // Raw exploit transcript.
        LinearLayout logHeader = new LinearLayout(this);
        logHeader.setOrientation(LinearLayout.HORIZONTAL);
        logHeader.setGravity(Gravity.CENTER_VERTICAL);
        TextView logTitle = text("运行日志", 14f, ACCENT, true, false);
        logHeader.addView(logTitle, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        copyButton = new Button(this);
        copyButton.setText("复制日志");
        copyButton.setAllCaps(false);
        copyButton.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
        copyButton.setTextColor(MUTED);
        copyButton.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        copyButton.setBackground(rounded(CARD_ALT, 10, BORDER, 1));
        copyButton.setPadding(dp(12), dp(5), dp(12), dp(5));
        copyButton.setMinHeight(0);
        copyButton.setMinimumHeight(0);
        copyButton.setOnClickListener(v -> copyTranscript());
        logHeader.addView(copyButton);
        content.addView(logHeader, matchWrap(2, 8));

        logView = text("", 11f, LOG_TEXT, false, true);
        logView.setLineSpacing(0f, 1.16f);
        logView.setTextIsSelectable(true);
        logView.setPadding(dp(13), dp(13), dp(13), dp(13));
        logView.setBackground(rounded(LOG_BG, 13, BORDER, 1));
        logView.setMinHeight(dp(190));
        logView.append("等待开始。日志会保留原生利用程序的原始 stdout / stderr。\n");
        content.addView(logView);

        // Fixed bottom action area.
        progressBar = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        progressBar.setIndeterminate(true);
        progressBar.setIndeterminateTintList(android.content.res.ColorStateList.valueOf(ACCENT));
        progressBar.setVisibility(View.GONE);
        LinearLayout.LayoutParams plp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(3));
        plp.topMargin = dp(10);
        root.addView(progressBar, plp);

        actionButton = new Button(this);
        actionButton.setAllCaps(false);
        actionButton.setText("检查 Shizuku…");
        actionButton.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16f);
        actionButton.setTypeface(Typeface.create("sans-serif-medium", Typeface.BOLD));
        actionButton.setGravity(Gravity.CENTER);
        actionButton.setMinHeight(dp(54));
        actionButton.setPadding(dp(16), dp(12), dp(16), dp(12));
        actionButton.setOnClickListener(v -> onActionClicked());
        root.addView(actionButton, matchWrap(8, 0));

        cveButton = new Button(this);
        cveButton.setAllCaps(false);
        cveButton.setText("备用：旧版临时 root 验证");
        cveButton.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f);
        cveButton.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        cveButton.setGravity(Gravity.CENTER);
        cveButton.setMinHeight(dp(44));
        cveButton.setMinimumHeight(dp(44));
        cveButton.setPadding(dp(12), dp(7), dp(12), dp(7));
        cveButton.setOnClickListener(v -> onCveClicked());
        root.addView(cveButton, matchWrap(6, 0));

        TextView footer = text("按精确内核构建适配  ·  KernelSU 3.0 · 无网络权限 · v" + APP_VERSION,
                10.5f, SUBTLE, false, false);
        footer.setGravity(Gravity.CENTER);
        root.addView(footer, matchWrap(7, 0));

        setContentView(root);
        styleActionButton(false);
        styleSecondaryButton(false);
    }

    private void styleActionButton(boolean enabled) {
        actionButton.setEnabled(enabled);
        actionButton.setBackground(rounded(enabled ? ACCENT : 0xFF203149, 16, 0, 0));
        actionButton.setTextColor(enabled ? BG : 0xFF7890AD);
        actionButton.setAlpha(enabled ? 1f : 0.9f);
    }

    private void styleSecondaryButton(boolean enabled) {
        if (cveButton == null) return;
        cveButton.setEnabled(enabled);
        cveButton.setBackground(rounded(enabled ? CARD_ALT : 0xFF142033, 13, enabled ? ACCENT : BORDER, 1));
        cveButton.setTextColor(enabled ? ACCENT : 0xFF637B97);
        cveButton.setAlpha(enabled ? 1f : 0.85f);
    }

    /** Must run on the main thread. */
    private void setStage(String title, String detail, int accent) {
        if (statusTitle == null) return;
        statusTitle.setText(title);
        statusTitle.setTextColor(accent == DANGER ? DANGER : TEXT);
        statusDetail.setText(detail);
        statusCard.setBackground(rounded(CARD_ALT, 18, accent, 1.2f));
    }

    private void setStageFromWorker(String title, String detail, int accent) {
        ui.post(() -> {
            if (!isDestroyed() && running) setStage(title, detail, accent);
        });
    }

    private void appendUi(String line) {
        logView.append(line);
        logView.append("\n");
        // Do not move the initial view away from the status card. While a run
        // is active, follow the raw exploit output so progress is visible.
        if (running) scrollView.post(() -> scrollView.fullScroll(View.FOCUS_DOWN));
    }

    private void appendLog(String raw) {
        String clean = raw == null ? "" : raw.replace("\u0000", "\n").replace("\r", "");
        synchronized (logLock) {
            transcript.append(clean).append('\n');
        }
        Log.i(TAG, clean);
        ui.post(() -> {
            if (!isDestroyed() && logView != null) appendUi(clean);
        });
    }

    private String snapshotTranscript() {
        synchronized (logLock) {
            return transcript.toString();
        }
    }

    private void copyTranscript() {
        ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (cm != null) {
            cm.setPrimaryClip(ClipData.newPlainText("TimerRoot log", snapshotTranscript()));
            Toast.makeText(this, "日志已复制到剪贴板", Toast.LENGTH_SHORT).show();
        }
    }

    // ---------------------------------------------------------------------
    // Shizuku state / authorization
    // ---------------------------------------------------------------------

    private boolean shizukuPermissionGranted() {
        try {
            return Shizuku.pingBinder()
                    && Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED;
        } catch (Throwable t) {
            Log.w(TAG, "permission state unavailable", t);
            return false;
        }
    }

    /** Must run on the main thread. */
    private void refreshShizukuState() {
        boolean binder = false;
        try {
            binder = Shizuku.pingBinder();
        } catch (Throwable ignored) {
        }
        if (!binder) {
            shizukuValue.setText("未连接 · 请先启动 Shizuku 服务");
            shizukuValue.setTextColor(AMBER);
            if (!running && !lastSuccess && !ksuAuthorized && !ksuLoadAttempted && !cveAttempted &&
                    (device.ksuLoaderProfile || device.exploitProfile)) {
                setStage("等待 Shizuku 服务", "请确认已安装并启动 Shizuku（本机检测到 13.6.0）；连接后会自动刷新。", AMBER);
            }
        } else if (!shizukuPermissionGranted()) {
            shizukuValue.setText("服务已连接 · 尚未授权给本应用");
            shizukuValue.setTextColor(AMBER);
            if (!running && !lastSuccess && !ksuAuthorized && !ksuLoadAttempted && !cveAttempted &&
                    (device.ksuLoaderProfile || device.exploitProfile)) {
                setStage("需要 Shizuku 授权", "点击下方按钮，在 Shizuku 弹窗中允许本应用；授权一次后即可一键加载或验证。", AMBER);
            }
        } else {
            String info = "已授权";
            try {
                info = "已授权 · server API " + Shizuku.getVersion() + " · uid " + Shizuku.getUid()
                        + "\n" + Shizuku.getSELinuxContext();
            } catch (Throwable t) {
                info = "已授权 · 服务状态读取异常";
            }
            shizukuValue.setText(info);
            shizukuValue.setTextColor(ACCENT);
            if (!running && !lastSuccess && !ksuAuthorized && !ksuLoadAttempted && !cveAttempted &&
                    (device.ksuLoaderProfile || device.exploitProfile)) {
                setStage("准备就绪", device.ksuLoaderProfile
                                ? "Shizuku 已授权。点击“一键加载 KernelSU（纯内存）”；下方另有旧版临时 root 备用验证。"
                                : "Shizuku 已授权。点击下方按钮运行此内核精确 profile 的旧版临时 root 验证。",
                        ACCENT);
            }
        }
        updateActionState(binder);
    }

    /**
     * Check KernelSU using this app's own UID.  This is a real su request: it
     * only succeeds after KernelSU is active in the kernel and this UID has
     * been allowed in KernelSU Manager.  It never triggers the CVE exploit.
     */
    private void refreshKernelSuState() {
        if (running || ksuChecking || ksuValue == null) return;
        ksuChecking = true;
        ksuValue.setText("正在通过本应用 UID 检测 KernelSU su…");
        ksuValue.setTextColor(MUTED);
        executor.execute(() -> {
            KernelSu.Result r = KernelSu.probe();
            appendLog("[app] KernelSU probe: " + (r.authorized
                    ? "AUTHORIZED uid=0 context=u:r:ksu:s0 | "
                    + r.output.replace('\n', ' ')
                    : "not available | " + r.reason.replace('\n', ' ')));
            ui.post(() -> {
                ksuChecking = false;
                if (isDestroyed()) return;
                ksuAuthorized = r.authorized;
                if (r.authorized) {
                    ksuValue.setText("✅ 已激活 · 本应用已获 KernelSU 超级用户授权\n" + r.output);
                    ksuValue.setTextColor(ACCENT);
                    if (!running) {
                        setStage("KernelSU root 已授权",
                                "本应用 UID 已通过 KernelSU 的 su 实测：uid=0(root) · u:r:ksu:s0。\n" +
                                "这是 KernelSU 提供的真实 root（仅直到重启）。" +
                                "已暂时禁用漏洞按钮，避免在已加载 LKM 的内核上叠加 UAF。", ACCENT);
                    }
                } else {
                    ksuValue.setText("未激活或尚未授权给本应用\n" + r.reason);
                    ksuValue.setTextColor(AMBER);
                }
                updateActionState(Shizuku.pingBinder());
            });
        });
    }

    /** Must run on the main thread. */
    private void updateActionState(boolean binder) {
        if (running) {
            styleActionButton(false);
            styleSecondaryButton(false);
            actionButton.setText(loadingKsu ? "正在加载 KernelSU，请保持前台…" : "正在提权，请保持前台…");
            cveButton.setText("运行中，请勿操作…");
            return;
        }
        if (ksuAuthorized) {
            styleActionButton(false);
            styleSecondaryButton(false);
            actionButton.setText("KernelSU 已授权 · 无需再触发漏洞");
            cveButton.setText("KernelSU 活跃时禁用旧版临时 root 按钮");
            return;
        }
        if (ksuLoadAttempted) {
            styleActionButton(false);
            styleSecondaryButton(false);
            actionButton.setText("KernelSU 加载已尝试 · 请查看状态/到管理器授权");
            cveButton.setText("同一次启动内已禁用其它 UAF · 重启后再试");
            return;
        }
        if (cveAttempted) {
            styleActionButton(false);
            styleSecondaryButton(false);
            actionButton.setText(device.ksuLoaderProfile
                    ? "旧版路径已尝试 · 同一次启动不再加载 KernelSU" : "旧版路径本次已尝试 · 重启后再试");
            cveButton.setText("为防同次启动叠加 UAF，其它内核写入已禁用");
            return;
        }
        boolean hasPrimary = device.ksuLoaderProfile || device.exploitProfile;
        if (!hasPrimary) {
            styleActionButton(false);
            styleSecondaryButton(false);
            actionButton.setText(device.theoreticalAffected
                    ? "理论上受影响，但没有此内核的精确原生适配" : "此内核不需要/不支持一键利用");
            cveButton.setText("版本规则不替代精确 profile 与厂商补丁核验");
            return;
        }
        if (!binder) {
            styleActionButton(false);
            styleSecondaryButton(false);
            actionButton.setText("等待 Shizuku 服务连接…");
            cveButton.setText(device.exploitProfile ? "备用：旧版临时 root 验证（等待 Shizuku）" : "旧版链未适配此内核");
            return;
        }
        styleActionButton(true);
        boolean granted = shizukuPermissionGranted();
        if (device.ksuLoaderProfile) {
            actionButton.setText(granted ? "一键加载 KernelSU（纯内存）" : "授权 Shizuku 并一键加载 KernelSU");
            if (device.exploitProfile) {
                styleSecondaryButton(true);
                cveButton.setText(granted ? "备用：旧版临时 root 验证" : "备用：授权后运行旧版临时 root 验证");
            } else {
                styleSecondaryButton(false);
                cveButton.setText("此内核无旧版精确 profile");
            }
        } else {
            actionButton.setText(granted ? "一键临时提权（旧版验证）" : "授权 Shizuku 并一键提权");
            styleSecondaryButton(false);
            cveButton.setText("旧版临时 root 验证已作为上方主按钮");
        }
    }

    private void onActionClicked() {
        if (running || ksuAuthorized || ksuLoadAttempted || cveAttempted) return;
        if (device.ksuLoaderProfile) {
            requestOrStart(ACTION_KSU_LOAD);
        } else if (device.exploitProfile) {
            requestOrStart(ACTION_CVE);
        }
    }

    private void onCveClicked() {
        if (running || ksuAuthorized || ksuLoadAttempted || cveAttempted || !device.exploitProfile) return;
        requestOrStart(ACTION_CVE);
    }

    private void requestOrStart(int action) {
        if (running || ksuAuthorized || ksuLoadAttempted || cveAttempted) return;
        if (!Shizuku.pingBinder()) {
            refreshShizukuState();
            return;
        }
        if (shizukuPermissionGranted()) {
            if (action == ACTION_KSU_LOAD) startKsuLoadNow();
            else startRootNow();
            return;
        }
        pendingAction = action;
        setStage("等待你在 Shizuku 中确认",
                action == ACTION_KSU_LOAD
                        ? "即将弹出 Shizuku 授权窗口。允许后将自动开始纯内存 KernelSU 加载。"
                        : "即将弹出 Shizuku 授权窗口。允许后将自动开始旧版临时 root 验证。", AMBER);
        appendLog("[app] 请求 Shizuku 授权（requestCode=" + REQUEST_SHIZUKU + "）");
        try {
            Shizuku.requestPermission(REQUEST_SHIZUKU);
        } catch (Throwable t) {
            pendingAction = ACTION_NONE;
            appendLog("[app] 请求授权失败：" + t);
            setStage("请求 Shizuku 授权失败", String.valueOf(t), DANGER);
            refreshShizukuState();
        }
    }

    // ---------------------------------------------------------------------
    // One-click KernelSU RAM-only LKM loader (integrated mature open source chain)
    // ---------------------------------------------------------------------

    /** Must run on the main thread. */
    private void startKsuLoadNow() {
        if (running || ksuAuthorized || ksuLoadAttempted || cveAttempted || !device.ksuLoaderProfile) return;
        if (!shizukuPermissionGranted()) return;
        running = true;
        loadingKsu = true;
        ksuLoadAttempted = true;
        lastSuccess = false;
        pendingAction = ACTION_NONE;
        synchronized (logLock) {
            transcript.setLength(0);
        }
        logView.setText("");
        progressBar.setVisibility(View.VISIBLE);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        setStage("正在准备纯内存 KernelSU 加载",
                "校验内嵌加载链资产，并通过 Shizuku 部署到 /data/local/tmp；不写分区或镜像。", ACCENT);
        updateActionState(Shizuku.pingBinder());
        executor.execute(this::runKsuLoad);
    }

    private void runKsuLoad() {
        try {
            appendLog("[app] === TimerRoot " + APP_VERSION + " · mode=KERNELSU_RAM_LOAD ===");
            boolean wacomMode = device.wacomKsuProfile;
            int serverUid = Shizuku.getUid();
            String serverContext = Shizuku.getSELinuxContext();
            appendLog("[app] Shizuku uid=" + serverUid + " · SELinux=" + serverContext
                    + " · API=" + Shizuku.getVersion());
            if (serverUid != 2000) {
                throw new SecurityException("KernelSU 纯内存加载链只支持 ADB uid2000 的 Shizuku，当前=" + serverUid);
            }
            if (serverContext == null || !serverContext.startsWith("u:r:shell:s0")) {
                throw new SecurityException("Shizuku 上下文不是 u:r:shell:s0：" + serverContext);
            }
            setStageFromWorker("01 · 部署开源 KernelSU 加载链",
                    wacomMode
                            ? "校验并部署 Wacom 利用/策略重建/模块加载工具、官方 LKM 与新的 243 条符号表…"
                            : "部署 magicroot / libmagicroot.so / run.sh / root_stage.sh 与 243 条符号表；逐项校验 SHA-256…",
                    ACCENT);
            if (wacomMode) WacomKsuLoader.deployAll(getApplicationContext(), this::appendLog);
            else KsuLoader.deployAll(getApplicationContext(), this::appendLog);
            appendLog("[app] 内置 KernelSU 加载资产已全部部署并设备端校验 ✅");

            String dir = wacomMode ? WacomKsuLoader.DIR : KsuLoader.DIR;
            String command = wacomMode ? "cd " + dir + " && sh wacom-run.sh" :
                    "cd " + dir + " && sh run.sh";
            setStageFromWorker(wacomMode ? "02 · Wacom UAF → 策略重建 → KernelSU LKM" : "02 · 执行真实-cred KernelSU 链",
                    wacomMode
                            ? "流程：只修补本工具 helper → SELinux临时窗口并重建 policycap → " +
                            "按本次 KASLR slide 修补官方 LKM 副本 → finit_module → Enforcing。约30–90秒，保持前台。"
                            : "运行成熟开源链：SELinux permissive → CAP_SYS_MODULE → 真实 cred uid/gid → " +
                            "修补临时模块副本 → finit_module。可能需约 30–90 秒，保持前台，勿强杀。", AMBER);
            ShizukuRemoteProcess process = ShizukuBridge.spawn(
                    new String[]{"/system/bin/sh", "-c", command},
                    new String[]{"PATH=/system/bin:/system/xbin", "HOME=" + dir}, dir);
            Thread errReader = new Thread(() -> {
                BufferedReader br = null;
                try {
                    br = new BufferedReader(new InputStreamReader(process.getErrorStream(), StandardCharsets.UTF_8));
                    String line;
                    while ((line = br.readLine()) != null) appendLog("[stderr] " + line);
                } catch (Throwable ignored) {
                } finally {
                    try { if (br != null) br.close(); } catch (Throwable ignored) {}
                }
            }, "timerroot-ksu-stderr");
            errReader.start();
            BufferedReader out = new BufferedReader(new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8));
            String line;
            while ((line = out.readLine()) != null) {
                appendLog(line);
                progressFromKsuLine(line);
            }
            out.close();
            int exit = process.waitFor();
            errReader.join();
            appendLog("[app] KernelSU loader shell exited, exit=" + exit);
            String all = snapshotTranscript();
            boolean ok = exit == 0 && (wacomMode
                    ? all.contains("WACOM_KSU_CHAIN_OK")
                    : all.contains("KSU_CHAIN_OK") && all.contains("DONE"));
            appendLog(ok ? (wacomMode
                            ? "[app] RESULT: KERNELSU_LOAD_OK — WACOM_KSU_CHAIN_OK"
                            : "[app] RESULT: KERNELSU_LOAD_OK — KSU_CHAIN_OK / DONE")
                    : "[app] RESULT: KERNELSU_LOAD_NOT_CONFIRMED");
            finishKsuLoad(ok, exit, null);
        } catch (Throwable t) {
            Log.e(TAG, "KernelSU loader failed", t);
            appendLog("[app] KernelSU loader exception: " + t.getClass().getSimpleName() + ": " + t.getMessage());
            finishKsuLoad(false, -1, t.getMessage());
        }
    }

    private void progressFromKsuLine(String line) {
        if (line.contains("[wacom] 1/7")) {
            setStageFromWorker("02 · Wacom UAF 修补本工具 helper", "通过只读泄露和受控 8 字节写，给本次启动的临时 helper uid0/caps…", AMBER);
        } else if (line.contains("[wacom] 2/7")) {
            setStageFromWorker("03 · 打开 SELinux 临时窗口并读取 slide", "Wacom UAF 写 selinux_state；随后必须重建 policycap…", AMBER);
        } else if (line.contains("[wacom] 3/7")) {
            setStageFromWorker("04 · 修补官方 LKM 的临时副本", "按新 vmlinux 的 243 条符号与本次 slide 重定位并改 vermagic；官方文件与原镜像不变。", ACCENT);
        } else if (line.contains("[wacom] 4/7")) {
            setStageFromWorker("05 · 重建 SELinux 策略状态（防框架崩溃）", "root helper 重载当前策略以恢复 policycap，再准备加载官方 LKM…", ACCENT);
        } else if (line.contains("[wacom] 5/7")) {
            setStageFromWorker("06 · finit_module 加载官方 KernelSU LKM", "由已修补的临时 helper 把模块副本加载进内核 RAM…", ACCENT);
        } else if (line.contains("[wacom] 6/7")) {
            setStageFromWorker("07 · 恢复 Enforcing 并停止临时 helper", "通过 KernelSU su 恢复 SELinux，只保留 KernelSU 授权入口…", ACCENT);
        } else if (line.contains("WACOM_KSU_CHAIN_OK")) {
            setStageFromWorker("08 · 新系统 KernelSU root 链成功", "Wacom→KernelSU 链已完成，正在验证本应用授权…", ACCENT);
        } else if (line.contains("WACOM_KSU_CHAIN_FAIL")) {
            setStageFromWorker("新系统 Wacom→KernelSU 链报告失败", "正在查看开源源码输出；保持前台，若 SELinux Permissive 未恢复请硬重启。", DANGER);
        } else if (line.contains("[ksu] extracting")) {
            setStageFromWorker("01 · 提取官方 KernelSU 用户态/内核模块",
                    "从已安装的官方管理器中提取 libksud 内嵌的 android16-6.12 LKM；不改官方文件。", ACCENT);
        } else if (line.contains("PATCHED=") && line.contains("MISSING=0")) {
            setStageFromWorker("02 · 临时模块副本修补成功",
                    "全部符号已按本次 KASLR slide 重定位；正在执行真实 cred 写入。", ACCENT);
        } else if (line.contains("[ksu] selinux permissive")) {
            setStageFromWorker("03 · 第一步写入已验证",
                    "selinux_state 零写成功，SELinux 暂时 Permissive；继续给真实 cred 写 CAP_SYS_MODULE。", AMBER);
        } else if (line.contains("cap_effective <-")) {
            setStageFromWorker("03 · CAP_SYS_MODULE 写入已验证",
                    "真实 cred 的 cap_effective 已包含 bit16；继续写 loader 的 uid/gid。", AMBER);
        } else if (line.contains("finit_module(") && line.contains("=0")) {
            setStageFromWorker("04 · LKM 已加载到内核内存",
                    "finit_module 返回 0；正在执行 KernelSU 用户态安装并恢复 SELinux Enforcing…", ACCENT);
        } else if (line.equals("KSU_CHAIN_OK") || line.equals("ROOT_STAGE_OK")) {
            setStageFromWorker("05 · KernelSU root 链成功", "原生链报告 " + line + "，正在收尾并验证授权…", ACCENT);
        } else if (line.contains("KSU_CHAIN_FAIL") || line.startsWith("FAIL=")) {
            setStageFromWorker("加载链报告失败", "正在收集退出码与原生日志；若已 PARKED，请勿强杀，硬重启后再试。", DANGER);
        }
    }

    /** Worker thread finalization for the RAM-only KernelSU loader. */
    private void finishKsuLoad(boolean ok, int exit, String error) {
        String full = snapshotTranscript();
        saveLog(full);
        ui.post(() -> {
            if (isDestroyed()) return;
            running = false;
            loadingKsu = false;
            getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
            progressBar.setVisibility(View.GONE);
            if (ok) {
                setStage("✅ KernelSU LKM 已加载（仅本次启动）",
                        (device.wacomKsuProfile
                                ? "新系统 Wacom→KernelSU 链返回 WACOM_KSU_CHAIN_OK，官方 LKM 已在 RAM 中，Enforcing 已恢复，临时 helper 已停止。\n"
                                : "开源链返回 KSU_CHAIN_OK / ROOT_STAGE_OK，模块已在 RAM 中。\n") +
                                "正在从本应用 UID 请求 KernelSU 超级用户授权：若出现 KernelSU 弹窗，请选择“始终允许”。\n" +
                                "若已手动到 KernelSU Manager 授权，本应用返回前台后会自动复查。\n" +
                                (device.wacomKsuProfile
                                        ? "临时 helper 已由脚本停止；下次硬重启后 LKM 消失，可再次一键加载。"
                                        : "不要 kill magicroot；下次硬重启后 LKM 消失，可再次一键加载。"), ACCENT);
                appendLog("[app] KernelSU loaded; requesting real KernelSU authorization for this UID…");
                refreshKernelSuState();
            } else {
                String extra = error == null ? ("退出码 " + exit) : error;
                setStage("❌ KernelSU 内存加载未确认成功",
                        extra + "\n请查看上方开源源码输出。若日志出现 PARKED=1 / 内核重启，请勿强杀；" +
                                "硬重启后重新点击。此流程没有写任何分区或镜像。", DANGER);
            }
            updateActionState(Shizuku.pingBinder());
            scrollView.postDelayed(() -> {
                if (!isDestroyed()) scrollView.fullScroll(View.FOCUS_UP);
            }, 350);
        });
    }

    // ---------------------------------------------------------------------
    // One-click exploit run
    // ---------------------------------------------------------------------

    /** Must run on the main thread. */
    private void startRootNow() {
        if (running || ksuAuthorized || ksuLoadAttempted) return;
        if (!device.exploitProfile) return;
        if (!shizukuPermissionGranted()) return;
        running = true;
        loadingKsu = false;
        cveAttempted = true;
        lastSuccess = false;
        pendingAction = ACTION_NONE;
        synchronized (logLock) {
            transcript.setLength(0);
        }
        logView.setText("");
        progressBar.setVisibility(View.VISIBLE);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        setStage("正在准备临时提权", "校验内嵌 ELF，并通过 Shizuku 部署到 /data/local/tmp…", ACCENT);
        styleActionButton(false);
        actionButton.setText("正在提权，请保持前台…");
        executor.execute(this::runExploit);
    }

    private void runExploit() {
        try {
            appendLog("[app] === TimerRoot " + APP_VERSION + " · legacy timer root run start ===");
            int serverUid = Shizuku.getUid();
            String serverContext = Shizuku.getSELinuxContext();
            appendLog("[app] Shizuku uid=" + serverUid + " · SELinux=" + serverContext
                    + " · API=" + Shizuku.getVersion());
            if (serverUid != 2000) {
                throw new SecurityException("仅支持经 ADB 启动的 Shizuku（uid 2000），当前 uid=" + serverUid);
            }
            if (serverContext == null || !serverContext.startsWith("u:r:shell:s0")) {
                throw new SecurityException("Shizuku 进程上下文不是 u:r:shell:s0：" + serverContext);
            }
            setStageFromWorker("正在校验内嵌原生程序", "读取 assets/" + ASSET_NAME + " 并核对 SHA-256…", ACCENT);
            byte[] elf;
            try (InputStream in = getAssets().open(ASSET_NAME)) {
                elf = ShizukuBridge.readAll(in);
            }
            String embeddedSha = sha256Hex(elf);
            appendLog("[app] 内嵌 ELF " + elf.length + " bytes · SHA-256=" + embeddedSha);
            if (!EXPECTED_ELF_SHA256.equalsIgnoreCase(embeddedSha)) {
                throw new SecurityException("内嵌 ELF 与已审核版本的 SHA-256 不一致，已拒绝执行");
            }
            appendLog("[app] ELF 哈希与已审核值一致 ✅");

            setStageFromWorker("正在通过 Shizuku 部署", "向 /data/local/tmp 传输 ELF，并让设备端 sha256sum 复核…", ACCENT);
            String deployed = ShizukuBridge.deploy(elf, EXPECTED_ELF_SHA256);
            appendLog("[app] 设备端部署并校验成功：" + deployed.replace('\n', ' '));

            setStageFromWorker("正在执行旧版计时器临时 root 链",
                    "原生程序输出会实时显示在下方。关键阶段请保持前台，不要退出或强行停止应用。", ACCENT);
            runNativeExploit();
        } catch (Throwable t) {
            Log.e(TAG, "run failed", t);
            appendLog("[app] 异常：" + t.getClass().getSimpleName() + ": " + t.getMessage());
            finishRun(false, -1, "应用侧异常：" + t.getMessage());
        }
    }

    private void runNativeExploit() throws Exception {
        final ByteArrayOutputStream err = new ByteArrayOutputStream();
        ShizukuRemoteProcess process = ShizukuBridge.spawn(
                new String[]{ShizukuBridge.REMOTE_BIN},
                new String[]{"PATH=/system/bin:/system/xbin", "HOME=" + ShizukuBridge.REMOTE_DIR},
                ShizukuBridge.REMOTE_DIR);
        Thread errReader = new Thread(() -> {
            BufferedReader br = null;
            try {
                br = new BufferedReader(new InputStreamReader(process.getErrorStream(), StandardCharsets.UTF_8));
                String line;
                while ((line = br.readLine()) != null) {
                    err.write((line + "\n").getBytes(StandardCharsets.UTF_8));
                    appendLog("[stderr] " + line);
                }
            } catch (Throwable ignored) {
            } finally {
                try {
                    if (br != null) br.close();
                } catch (Throwable ignored) {
                }
            }
        }, "timerroot-native-stderr");
        errReader.start();

        BufferedReader out = new BufferedReader(new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8));
        String line;
        while ((line = out.readLine()) != null) {
            appendLog(line);
            progressFromNativeLine(line);
        }
        out.close();
        int exit = process.waitFor();
        errReader.join();
        appendLog("[app] 原生程序已退出，exit code = " + exit);

        String all = snapshotTranscript();
        boolean ok = exit == 0
                && all.contains("uid=0(root)")
                && all.contains("ROOT_SHELL_OK")
                && all.contains("[+] done");
        if (ok) appendLog("[app] RESULT: SUCCESS — 已实测 uid=0(root)，ROOT_SHELL_OK");
        else appendLog("[app] RESULT: NOT CONFIRMED — 请查看上方原生日志与退出码");
        finishRun(ok, exit, null);
    }

    private void progressFromNativeLine(String line) {
        if (line.startsWith("[+] trace buffer")) {
            setStageFromWorker("01 · 初始化 tracefs", "已临时扩大 ftrace 环形缓冲区，正在探测页事件与 KASLR 信息…", ACCENT);
        } else if (line.startsWith("[base]") && line.contains("best=0x") && !line.contains("best=0 count")) {
            setStageFromWorker("01 · 内核地址已校准", "已从 timer slab 与 PFN 关联得到线性映射基址；继续泄漏 cred…", ACCENT);
        } else if (line.startsWith("[cred] attempt=") && !line.contains("failed")) {
            String addr = "";
            int at = line.indexOf("R=0x");
            if (at >= 0) {
                int end = line.indexOf(' ', at);
                addr = end > at ? line.substring(at, end) : line.substring(at);
            }
            setStageFromWorker("02 · 已泄漏真实 cred 地址", "捕获 exec 的 cred_jar 分配：" + addr + "。下一步触发 POSIX timer UAF。", ACCENT);
        } else if (line.startsWith("[+] plant attempt")) {
            setStageFromWorker("03 · 正在触发 UAF 并回收 slab",
                    "关键阶段：正在执行 exec/timer 竞态和 order-1 页回收。请勿退出或操作应用。", AMBER);
        } else if (line.contains("spray armed")) {
            setStageFromWorker("03 · 正在竞争 UAF 窗口", "spray 已就绪，目标即将被释放；等待受害者 timer slab 回到 buddy。", AMBER);
        } else if (line.contains("free_seen=1") && line.contains("burst hit=1")) {
            setStageFromWorker("03 · 已回收目标页并命中", "凭据零写即将落地，正在等待子进程确认…", ACCENT);
        } else if (line.contains("cred writes landed")) {
            setStageFromWorker("04 · 凭据写入成功", "uid/gid 已清零，正在唤醒 root 子进程并执行 id 验证…", ACCENT);
        } else if (line.contains("uid=0(root)")) {
            setStageFromWorker("05 · 已取得 root", "原生程序正在完成 uid=0 / SELinux 上下文验证…", ACCENT);
        }
    }

    /** Called from a worker thread; posts the final UI transition. */
    private void finishRun(boolean ok, int exit, String error) {
        appendLog("[app] run end · exit=" + exit + " · success=" + ok);
        String full = snapshotTranscript();
        saveLog(full);
        ui.post(() -> {
            if (isDestroyed()) return;
            running = false;
            lastSuccess = ok;
            getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
            progressBar.setVisibility(View.GONE);
            if (ok) {
                setStage("✅ 临时 root 成功",
                        "已由原生程序实测：uid=0(root) · ROOT_SHELL_OK\n" +
                        "此 real-cred 路径不写 selinux_state；本机实测全程 Enforcing，上下文 u:r:shell:s0。\n" +
                        "子进程已退出：仅当前启动周期有效，未持久化、无 su 守护。", ACCENT);
            } else {
                String extra = error == null ? ("原生退出码 " + exit) : error;
                setStage("❌ 本次未确认成功",
                        extra + "\n请查看原生日志。若利用已进入 UAF 后挂起：不要强杀此应用或目标进程，硬重启手机后再试。", DANGER);
            }
            updateActionState(Shizuku.pingBinder());
            // The verdict belongs at the top, while the raw transcript stays
            // below for scrolling. Text layout can settle a frame or two after
            // the final append, so pin the scroll position again once idle.
            scrollView.postDelayed(() -> {
                if (!isDestroyed()) scrollView.fullScroll(View.FOCUS_UP);
            }, 250);
            scrollView.postDelayed(() -> {
                if (!isDestroyed()) scrollView.fullScroll(View.FOCUS_UP);
            }, 700);
        });
    }

    private void saveLog(String full) {
        try {
            File dir = getExternalFilesDir(null);
            if (dir == null) dir = getFilesDir();
            if (!dir.exists()) dir.mkdirs();
            File file = new File(dir, "last-run.log");
            try (FileOutputStream out = new FileOutputStream(file)) {
                out.write(full.getBytes(StandardCharsets.UTF_8));
            }
            Log.i(TAG, "log saved: " + file.getAbsolutePath());
            try (FileOutputStream out = new FileOutputStream(new File(getFilesDir(), "last-run.log"))) {
                out.write(full.getBytes(StandardCharsets.UTF_8));
            }
        } catch (Throwable t) {
            Log.w(TAG, "cannot save log", t);
        }
    }

    private static String sha256Hex(byte[] bytes) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] digest = md.digest(bytes);
        StringBuilder sb = new StringBuilder(digest.length * 2);
        for (byte b : digest) sb.append(String.format(Locale.US, "%02x", b & 0xff));
        return sb.toString();
    }
}
