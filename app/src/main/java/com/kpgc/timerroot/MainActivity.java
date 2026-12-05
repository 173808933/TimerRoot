package com.kpgc.timerroot;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ComponentName;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.ServiceConnection;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Build;
import android.content.Intent;
import android.database.Cursor;
import android.database.ContentObserver;
import android.net.Uri;
import android.provider.Settings;
import android.provider.OpenableColumns;
import android.os.Bundle;
import android.os.Handler;
import android.os.SystemClock;
import android.os.IBinder;
import android.os.Looper;
import android.text.InputFilter;
import android.text.TextUtils;
import android.util.Log;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.Toast;
import android.widget.TextView;

import java.io.File;
import java.util.regex.Pattern;
import java.util.regex.Matcher;
import java.io.InputStream;
import java.io.FileOutputStream;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.Locale;

import com.kpgc.timerroot.adb.AdbFlow;
import com.kpgc.timerroot.adb.AdbLink;
import com.kpgc.timerroot.adb.PairingNotification;
import com.kpgc.timerroot.adb.PairingReceiver;

import io.github.muntashirakon.adb.android.AdbMdns;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicBoolean;

import rikka.shizuku.Shizuku;

import java.lang.reflect.Method;

/**
 * Front end for CVE-2026-98260 (posix CPU timer UAF).
 *
 * The exploit cannot run in this process (an app is untrusted_app and cannot
 * read /sys/kernel/tracing), so it runs through a Shizuku user service that
 * Shizuku starts as the shell user (uid 2000, u:r:shell:s0).
 */
public class MainActivity extends Activity {

    private static final String TAG = "TimerRoot";
    public static final String ACTION_ADB_CONNECTED =
            "com.kpgc.timerroot.action.ADB_CONNECTED";
    public static final String ACTION_ADB_PAIRED =
            "com.kpgc.timerroot.action.ADB_PAIRED";
    private static final int REQUEST_CODE = 1001;

    private final Handler ui = new Handler(Looper.getMainLooper());
    private final SimpleDateFormat clock = new SimpleDateFormat("HH:mm:ss", Locale.US);

    private IUserService service;
    private boolean bound;
    /** 准备阶段正在跑，防止自动+手动同时触发两次 install。 */
    private boolean preparing;
    /** 本次进程是否已经自动准备过（失败也置位，避免反复清后台）。 */
    private boolean autoPrepared;
    private volatile boolean shizukuPrepared;
    private volatile boolean adbPrepared;
    private boolean adbAutoPrepared;
    private boolean rootOpen;
    /** 用户点过"停掉 root"。内核里 park 的进程还在，但本进程不再声称已 root。 */
    private volatile boolean rootClosed;
    /** 启动时后台预准备：只做一次，预准备期间到来的重复触发直接丢掉。 */
    private boolean prewarmStarted;
    private volatile boolean prewarming;
    private volatile String prewarmState = "pending";
    private volatile String prewarmDetail = "";
    private TextView statusPrewarm;

    // ---- 状态总览卡 (A) ----
    private TextView statusTitle;
    private TextView statusSubtitle;
    private TextView statusSummary;

    // ---- 引导/依赖卡 (B) ----
    private LinearLayout guideCard;
    private TextView[] stepDots;
    private TextView[] stepLabels;
    private LinearLayout guideBanner;
    private TextView bannerText;
    private TextView guideActionBtn;

    // ---- 主操作区 (C) ----
    private LinearLayout actionsCard;
    private LinearLayout adbCard;
    private TextView adbStatus;
    private volatile boolean adbReadyCache;
    private volatile boolean adbPairingPending;
    private boolean adbWirelessHintActive;
    private volatile boolean adbInfoLoading;
    private final AtomicInteger adbStatusGeneration = new AtomicInteger();
    private final AtomicBoolean adbStatusProbeInFlight = new AtomicBoolean();
    private final AtomicBoolean adbStatusProbeRerunRequested = new AtomicBoolean();
    /** 系统无线调试刚打开时，即使此前没有成功端点缓存，也立即尝试 TLS/mDNS。 */
    private final AtomicBoolean adbImmediateConnectRequested = new AtomicBoolean();
    private volatile long adbLastSuccessfulProbeAt;
    /** 本次无线调试引导走到了哪一级：wireless/devfragment/developer/settings/none。 */
    private volatile String adbGuideLevel = "";
    private volatile String adbGuideText = "";
    private static final String ADB_WIFI_ENABLED_SETTING = "adb_wifi_enabled";
    private volatile boolean adbToggleReturnArmed;
    private int adbToggleSettingBeforeGuide;
    private long adbToggleReturnDeadline;
    private ContentObserver adbToggleObserver;
    private final Runnable adbTogglePoll = new Runnable() {
        @Override
        public void run() {
            if (!adbToggleReturnArmed) {
                return;
            }
            if (SystemClock.elapsedRealtime() >= adbToggleReturnDeadline) {
                disarmWirelessToggleReturn();
                AdbLink.stopConnectWatcher();
                addLog("[adb] wireless toggle observer expired");
                return;
            }
            checkWirelessToggleAndReturn("poll");
            if (adbToggleReturnArmed) {
                ui.postDelayed(this, 200);
            }
        }
    };
    private boolean adbGuidePulseOn;
    private LinearLayout guideHLayout;
    private View guideHBullet;
    private TextView guideHText;
    /** 用户在配对时拒绝了通知权限，本次进程内不再自动弹。 */
    private boolean notifDeniedThisRun;
    /** 通知权限弹窗正在等结果，避免用户连点时叠两个 requestPermissions。 */
    private boolean notifRequestInFlight;
    private TextView adbDropBtn;
    private TextView actionShellOnlyBtn;
    private TextView actionShellOnlyHint;
    private TextView actionOneTapBtn;
    private TextView actionOneTapHint;
    private TextView actionStopBtn;

    /** SELinux 宽容模式开关（root 之后可点） */
    private TextView selinuxBtn;
    private TextView selinuxHint;
    private boolean selinuxPermissive;

    /** 本次连接是否已经自动切回过主界面（断开时重置） */
    private boolean adbReturnedToApp;

    /** 是否正在后台探测 su 状态（防止重复发起） */
    private boolean rootProbing;

    private volatile boolean rootOperationRunning;
    /** 本次进程内是否已经展示过「临时 root 成功」界面，避免 applyDetails 反复刷。 */
    private volatile boolean rootSuccessShown;
    /** openDeveloperOptions 里：无线调试已开且已授权时，阻止继续跳设置页。 */
    private volatile boolean adbSkipSettingsJump;
    private LinearLayout rootProgressCard;
    private ProgressBar rootProgressBar;
    private TextView rootProgressStage;
    private TextView rootProgressPercentText;
    private TextView rootProgressElapsed;
    private TextView rootProgressLog;
    private final ArrayList<String> rootProgressLines = new ArrayList<>();
    private final AtomicLong logSequence = new AtomicLong();
    private long rootProgressStartedAt;
    private long lastRootOperationElapsedMs;
    private long rootProgressStageStartedAt;
    private String rootProgressStageName = "";
    private int rootProgressPercent;
    private boolean rootProgressIndeterminate;
    private final Runnable rootProgressTicker = new Runnable() {
        @Override
        public void run() {
            if (!rootOperationRunning || rootProgressCard == null
                    || rootProgressCard.getVisibility() != View.VISIBLE) {
                return;
            }
            refreshRootProgressElapsed();
            ui.postDelayed(this, 1000);
        }
    };

    // ---- 设备详情卡 (D) ----
    private LinearLayout detailBody;
    private TextView detailChevron;
    private TextView detailModel;
    private TextView detailKernel;
    private TextView detailKernelVer;
    private TextView detailKsud;
    private TextView detailKsu;
    private TextView detailMgr;
    private TextView detailVivo;
    private TextView detailLink;
    private TextView detailSelinux;
    private TextView detailSeccomp;
    private TextView detailRootState;

    // ---- 日志 (Log 页) ----
    private TextView logText;
    private LinearLayout homePage;
    private LinearLayout logPage;
    private TextView tabHome;
    private TextView tabLog;
    private ScrollView logScroll;
    private boolean autoScroll = true;
    private final Object uiLogLock = new Object();
    private final StringBuilder pendingUiLog = new StringBuilder();
    private boolean uiLogFlushQueued;
    private final ExecutorService logcatWriter = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "TimerRoot-Logcat");
        t.setDaemon(true);
        return t;
    });
    private static final int MAX_VISIBLE_LOG_CHARS = 512 * 1024;
    private TextView backToBottomBtn;
    private FrameLayout logContainer;

    private String ksud = "-";
    private String ksu = "unknown";
    private String mgr = "auto";
    private String selinux = "-";
    private String seccomp = "-";

    private int colorBg;
    private int colorTextPrimary;
    private int colorTextSecondary;
    private int colorTextWeak;
    private int colorGreen;
    private int colorRed;
    private int colorAmber;

    private final ServiceConnection connection = new ServiceConnection() {
        @Override
        public void onServiceConnected(ComponentName name, IBinder binder) {
            service = IUserService.Stub.asInterface(binder);
            bound = true;
            addLog("用户服务已连接");
            pushVivoMode();
            refreshDetails();
            maybeAutoPrepare();
        }

        @Override
        public void onServiceDisconnected(ComponentName name) {
            service = null;
            bound = false;
            shizukuPrepared = false;
            addLog("用户服务已断开");
            refreshDetails();
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        Log.i(TAG, "onCreate");

        // 背景模糊：API 31+ 用窗口级模糊，API 30 降级为玻璃 solid alpha 提到 18%。
        // setBackgroundBlur* 是隐藏 API（@hide），不能直接引用（纯 SDK 编译会失败），
        // 故走反射，失败则静默降级为 solid alpha 玻璃。
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            applyBackgroundBlur();
        }

        loadColors();

        final FrameLayout root = new FrameLayout(this);
        // 背景：风景照（居中裁剪铺满），玻璃卡片叠在其上
        android.widget.ImageView bg = new android.widget.ImageView(this);
        bg.setScaleType(android.widget.ImageView.ScaleType.CENTER_CROP);
        bg.setImageResource(R.drawable.bg_landscape);
        bg.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        root.addView(bg, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        root.setOnApplyWindowInsetsListener((v, insets) -> {
            v.setPadding(0, insets.getSystemWindowInsetTop(), 0,
                    insets.getSystemWindowInsetBottom());
            return insets;
        });

        homePage = buildHome();
        logPage = buildLog();
        logPage.setVisibility(View.GONE);

        FrameLayout.LayoutParams fill = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT);
        fill.bottomMargin = dp(58);
        root.addView(homePage, fill);
        root.addView(logPage, fill);

        LinearLayout bottom = buildBottomBar();
        FrameLayout.LayoutParams barParams = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(58), Gravity.BOTTOM);
        root.addView(bottom, barParams);

        setContentView(root);
        showTab(0);
        refreshDetails();
        applyLinkMode();
        addLog("TimerRoot Next 已就绪");
        if (safePing() && safePermission() == 0) {
            bindService();
        }
        // 配对码要在通知栏里输入：打开应用就请求一次通知权限。
        ui.postDelayed(this::requestNotifPermissionOnLaunch, 400);
        // 启动即预准备：ADB 模式下一进应用就在后台部署 timer/conf，点一键 root 时直接复用。
        ui.postDelayed(this::startPrewarmIfPossible, 800);
    }

    /**
     * 随机动态背景：每次启动抽一组配色，两层径向光斑缓慢漂移。
     * 纯 Canvas 绘制，无图片资源，无额外线程。
     */
    private static final class BackdropView extends View {
        private final android.graphics.Paint paint =
                new android.graphics.Paint(android.graphics.Paint.ANTI_ALIAS_FLAG);
        private final int[] tone = new int[3];
        private final float[] phase = new float[3];
        private final long startedAt = SystemClock.elapsedRealtime();

        BackdropView(Context ctx) {
            super(ctx);
            final int[][] palettes = {
                    {0xFF070B12, 0xFF14324D, 0xFF1E5E57},
                    {0xFF0A0712, 0xFF2A1B4A, 0xFF55286B},
                    {0xFF060F12, 0xFF12404D, 0xFF2A6E52},
                    {0xFF120810, 0xFF3A1F3F, 0xFF65304A},
                    {0xFF080F0A, 0xFF1D4A36, 0xFF3F7550},
                    {0xFF0B0A14, 0xFF243056, 0xFF3E4E8C},
            };
            java.util.Random rnd = new java.util.Random();
            int[] p = palettes[rnd.nextInt(palettes.length)];
            tone[0] = p[0];
            tone[1] = p[1];
            tone[2] = p[2];
            for (int i = 0; i < 3; i++) {
                phase[i] = rnd.nextFloat() * 6.2831855f;
            }
        }

        @Override
        protected void onDraw(android.graphics.Canvas canvas) {
            float w = getWidth();
            float h = getHeight();
            if (w <= 0 || h <= 0) {
                return;
            }
            float t = (SystemClock.elapsedRealtime() - startedAt) % 60000L / 60000f;
            /* 底色：左上到右下的线性渐变 */
            paint.setShader(new android.graphics.LinearGradient(
                    0, 0, w, h, tone[0], tone[2],
                    android.graphics.Shader.TileMode.CLAMP));
            canvas.drawRect(0, 0, w, h, paint);
            /* 两团缓慢漂移的光斑 */
            for (int i = 0; i < 2; i++) {
                float ang = t * 6.2831855f + phase[i];
                float cx = w * (0.5f + 0.34f * (float) Math.cos(ang));
                float cy = h * (0.45f + 0.30f * (float) Math.sin(ang * 1.3f + phase[i]));
                float radius = Math.max(w, h) * (0.38f + 0.12f * (float) Math.sin(ang * 0.7f));
                int core = i == 0
                        ? (tone[1] | 0xFF000000)
                        : (tone[2] | 0xFF000000);
                int edge = core & 0x00FFFFFF;
                paint.setShader(new android.graphics.RadialGradient(
                        cx, cy, radius, core, edge,
                        android.graphics.Shader.TileMode.CLAMP));
                canvas.drawRect(0, 0, w, h, paint);
            }
            paint.setShader(null);
            postInvalidateOnAnimation();
        }
    }

    private void loadColors() {
        colorBg = getResources().getColor(R.color.bg);
        colorTextPrimary = getResources().getColor(R.color.text_primary);
        colorTextSecondary = getResources().getColor(R.color.text_secondary);
        colorTextWeak = getResources().getColor(R.color.text_weak);
        colorGreen = getResources().getColor(R.color.state_green);
        colorRed = getResources().getColor(R.color.state_red);
        colorAmber = getResources().getColor(R.color.state_amber);
    }

    /** 反射调用 Window#setBackgroundBlurEnabled / setBackgroundBlurRadius（隐藏 API）。 */
    private void applyBackgroundBlur() {
        try {
            android.view.Window w = getWindow();
            Method enable = android.view.Window.class.getMethod("setBackgroundBlurEnabled", boolean.class);
            enable.invoke(w, true);
            Method radius = android.view.Window.class.getMethod("setBackgroundBlurRadius", int.class);
            radius.invoke(w, 64);
        } catch (Throwable t) {
            Log.i(TAG, "background blur unavailable (fallback to solid alpha): " + t);
        }
    }

    // ------------------------------------------------------------------ UI

    private LinearLayout buildHome() {
        LinearLayout page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);
        page.setBackgroundColor(android.graphics.Color.TRANSPARENT);

        ScrollView scroll = new ScrollView(this);
        scroll.setVerticalScrollBarEnabled(false);
        LinearLayout body = new LinearLayout(this);
        body.setOrientation(LinearLayout.VERTICAL);
        body.setPadding(dp(20), dp(12), dp(20), dp(20));
        scroll.addView(body);
        page.addView(scroll, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        // 大标题
        TextView title = new TextView(this);
        title.setText(R.string.title_home);
        title.setTextColor(colorTextPrimary);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 28);
        title.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        title.setLineSpacing(0f, 1.3f);
        body.addView(title);
        body.addView(spacer(12));

        // ---- A 状态总览卡（置顶不折叠） ----
        body.addView(buildStatusCard());
        body.addView(spacer(12));

        // ---- B 引导/依赖卡 ----
        guideCard = buildGuideCard();
        body.addView(guideCard);
        body.addView(spacer(12));

        // Root progress stays in the page flow directly below the guide steps.
        rootProgressCard = buildRootProgressCard();
        body.addView(rootProgressCard);
        body.addView(spacer(12));

        // ---- C 主操作区 ----
        actionsCard = buildActionsCard();
        body.addView(actionsCard);
        body.addView(spacer(12));

        // ---- C2 ADB 直连（仅 ADB 模式显示） ----
        adbCard = buildAdbCard();
        body.addView(adbCard);
        body.addView(spacer(12));

        // ---- D 设备详情卡（默认折叠） ----
        body.addView(buildDetailsCard());
        body.addView(spacer(12));

        // ---- E 工具区 ----
        body.addView(buildToolsCard());

        return page;
    }

    private LinearLayout buildStatusCard() {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(16), dp(16), dp(16), dp(16));
        card.setBackgroundResource(R.drawable.bg_glass_card);

        statusTitle = new TextView(this);
        statusTitle.setText(R.string.status_disconnected);
        statusTitle.setTextColor(colorTextPrimary);
        statusTitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 28);
        statusTitle.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        statusTitle.setLineSpacing(0f, 1.3f);
        card.addView(statusTitle);

        statusSubtitle = new TextView(this);
        statusSubtitle.setText(R.string.status_disconnected);
        statusSubtitle.setTextColor(colorTextSecondary);
        statusSubtitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16);
        statusSubtitle.setLineSpacing(0f, 1.5f);
        card.addView(statusSubtitle);

        TextView authorCredit = new TextView(this);
        authorCredit.setText(R.string.about_message);
        authorCredit.setTextColor(0xFFE53935);
        authorCredit.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        authorCredit.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        authorCredit.setLineSpacing(0f, 1.35f);
        LinearLayout.LayoutParams authorParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        authorParams.topMargin = dp(6);
        card.addView(authorCredit, authorParams);

        card.addView(spacer(8));

        // 预准备状态：ADB 模式 + 无线调试已授权密钥时，一打开应用就在后台部署
        // timer 与 conf；点「一键 root」时直接复用，省掉一次部署往返。
        statusPrewarm = new TextView(this);
        statusPrewarm.setTextColor(colorTextWeak);
        statusPrewarm.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        statusPrewarm.setLineSpacing(0f, 1.4f);
        statusPrewarm.setVisibility(View.GONE);
        card.addView(statusPrewarm);

        statusSummary = new TextView(this);
        statusSummary.setTextColor(colorTextWeak);
        statusSummary.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        statusSummary.setLineSpacing(0f, 1.5f);
        card.addView(statusSummary);

        return card;
    }

    private LinearLayout buildGuideCard() {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(16), dp(16), dp(16), dp(16));
        card.setBackgroundResource(R.drawable.bg_glass_card);

        TextView title = new TextView(this);
        title.setText(R.string.guide_title);
        title.setTextColor(colorTextPrimary);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 17);
        title.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        title.setLineSpacing(0f, 1.3f);
        card.addView(title);
        card.addView(spacer(12));

        // 3 步进度：当前连接方式 → 准备 → 一键 root + KernelSU
        String[] labels = {
                getString(R.string.step_shizuku),
                getString(R.string.step_prepare),
                getString(R.string.step_root)
        };
        stepDots = new TextView[labels.length];
        stepLabels = new TextView[labels.length];
        for (int i = 0; i < labels.length; i++) {
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setGravity(Gravity.CENTER_VERTICAL);
            row.setPadding(0, dp(6), 0, dp(6));

            TextView dot = new TextView(this);
            dot.setText("•");
            dot.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16);
            dot.setGravity(Gravity.CENTER);
            dot.setLayoutParams(new LinearLayout.LayoutParams(dp(24), dp(24)));
            dot.setTextColor(colorTextWeak);
            stepDots[i] = dot;
            row.addView(dot);

            TextView label = new TextView(this);
            label.setText(labels[i]);
            label.setTextColor(colorTextSecondary);
            label.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16);
            label.setLineSpacing(0f, 1.5f);
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0,
                    ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
            lp.leftMargin = dp(12);
            row.addView(label, lp);
            stepLabels[i] = label;

            card.addView(row);
        }

        card.addView(spacer(4));

        // 未授权时的琥珀提示条 + 去授权按钮（默认隐藏）
        guideBanner = new LinearLayout(this);
        guideBanner.setOrientation(LinearLayout.VERTICAL);
        guideBanner.setPadding(dp(12), dp(12), dp(12), dp(12));
        GradientDrawable bannerBg = new GradientDrawable();
        bannerBg.setColor(0x1AFFB020);
        bannerBg.setCornerRadius(dp(16));
        bannerBg.setStroke(dp(1), 0x33FFB020);
        guideBanner.setBackground(bannerBg);
        bannerText = new TextView(this);
        bannerText.setTextColor(colorAmber);
        bannerText.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        bannerText.setLineSpacing(0f, 1.5f);
        guideBanner.addView(bannerText);
        guideBanner.addView(spacer(8));
        guideActionBtn = new TextView(this);
        guideActionBtn.setText(R.string.grant_shizuku);
        guideActionBtn.setTextColor(colorAmber);
        guideActionBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        guideActionBtn.setGravity(Gravity.CENTER);
        guideActionBtn.setPadding(dp(12), dp(10), dp(12), dp(10));
        GradientDrawable grantBg = new GradientDrawable();
        grantBg.setColor(0x26FFB020);
        grantBg.setCornerRadius(dp(999));
        guideActionBtn.setBackground(grantBg);
        guideActionBtn.setOnClickListener(v -> {
            if (adbMode()) {
                startAdbPairing();
            } else {
                showShizuku();
            }
        });
        guideBanner.addView(guideActionBtn);
        guideBanner.setVisibility(View.GONE);
        card.addView(guideBanner);

        return card;
    }

    private LinearLayout buildRootProgressCard() {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(16), dp(14), dp(16), dp(14));
        card.setBackgroundResource(R.drawable.bg_glass_card);
        card.setVisibility(View.GONE);

        rootProgressStage = new TextView(this);
        rootProgressStage.setTextColor(colorTextPrimary);
        rootProgressStage.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        rootProgressStage.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        card.addView(rootProgressStage);

        // 阶段标题右边挂一个百分比，比只有一根进度条直观
        LinearLayout stageRow = new LinearLayout(this);
        stageRow.setOrientation(LinearLayout.HORIZONTAL);
        stageRow.setGravity(Gravity.CENTER_VERTICAL);
        card.removeView(rootProgressStage);
        stageRow.addView(rootProgressStage, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        rootProgressPercentText = new TextView(this);
        rootProgressPercentText.setText("0%");
        rootProgressPercentText.setTextColor(colorGreen);
        rootProgressPercentText.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        rootProgressPercentText.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        stageRow.addView(rootProgressPercentText);
        card.addView(stageRow);

        rootProgressBar = new ProgressBar(this, null,
                android.R.attr.progressBarStyleHorizontal);
        rootProgressBar.setMax(100);
        if (Build.VERSION.SDK_INT >= 21) {
            rootProgressBar.setProgressTintList(
                    android.content.res.ColorStateList.valueOf(colorGreen));
            rootProgressBar.setIndeterminateTintList(
                    android.content.res.ColorStateList.valueOf(colorAmber));
        }
        LinearLayout.LayoutParams progressParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(14));
        progressParams.topMargin = dp(10);
        card.addView(rootProgressBar, progressParams);

        rootProgressElapsed = new TextView(this);
        rootProgressElapsed.setTextColor(colorTextWeak);
        rootProgressElapsed.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        rootProgressElapsed.setPadding(0, dp(5), 0, dp(8));
        card.addView(rootProgressElapsed);

        ScrollView details = new ScrollView(this);
        details.setFillViewport(false);
        details.setVerticalScrollBarEnabled(false);
        rootProgressLog = new TextView(this);
        rootProgressLog.setTextColor(colorTextSecondary);
        rootProgressLog.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        rootProgressLog.setLineSpacing(0f, 1.25f);
        rootProgressLog.setMinHeight(dp(48));
        rootProgressLog.setText("\u7b49\u5f85\u9636\u6bb5\u65e5\u5fd7...");
        details.addView(rootProgressLog);
        card.addView(details, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(180)));
        return card;
    }

    private LinearLayout buildActionsCard() {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(16), dp(16), dp(16), dp(16));
        card.setBackgroundResource(R.drawable.bg_glass_card);

        // 主路径：一次跑完 提权 + KernelSU（fake cred 那条本来就自带 rootd）
        actionOneTapBtn = actionButton(R.string.action_ksu, true, v -> {
            addLog("[ui] 点击：一键 root + KernelSU · ksu=" + ksu
                    + " rootOpen=" + rootOpen + " adb=" + adbReadyCache
                    + " running=" + rootOperationRunning);
            confirmOneTap();
        });
        card.addView(actionOneTapBtn);
        actionOneTapHint = actionHint(R.string.action_ksu);
        card.addView(actionOneTapHint);
        card.addView(spacer(10));

        // 备选：只要一个 uid=0 的 shell，不碰 KernelSU（调试/排障用）
        actionShellOnlyBtn = secondaryButton(R.string.action_root, v -> {
            addLog("[ui] 点击：只获取 root shell · adb=" + adbReadyCache
                    + " running=" + rootOperationRunning);
            confirmShellOnly();
        });
        card.addView(actionShellOnlyBtn);
        actionShellOnlyHint = actionHint(R.string.action_root);
        card.addView(actionShellOnlyHint);
        card.addView(spacer(12));

        // 停止
        actionStopBtn = actionButton(R.string.action_stop, false, v -> {
            addLog("[ui] 点击：停止提权 · running=" + rootOperationRunning
                    + " preparing=" + preparing);
            stopRoot();
        });
        card.addView(actionStopBtn);
        card.addView(spacer(12));

        // SELinux 宽容开
        selinuxBtn = secondaryButton(R.string.action_selinux, v -> toggleSelinux());
        card.addView(selinuxBtn);
        selinuxHint = actionHint(R.string.action_selinux_hint);
        card.addView(selinuxHint);
        card.addView(spacer(4));

        // 常驻风险提示
        TextView risk = new TextView(this);
        risk.setText(R.string.risk_hint);
        risk.setTextColor(colorTextWeak);
        risk.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        risk.setLineSpacing(0f, 1.5f);
        card.addView(risk);

        return card;
    }

    private TextView actionButton(int textRes, boolean primary, View.OnClickListener click) {
        TextView view = new TextView(this);
        view.setText(textRes);
        view.setTextColor(primary ? colorBg : 0xFFFFFFFF);
        view.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16);
        view.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        view.setGravity(Gravity.CENTER);
        view.setPadding(dp(16), dp(14), dp(16), dp(14));
        view.setMinimumHeight(dp(48));
        view.setBackgroundResource(primary
                ? R.drawable.bg_primary_btn_selector : R.drawable.bg_danger_btn);
        view.setOnClickListener(click);
        return view;
    }

    /** 次级按钮：玻璃胶囊底，字号小一号，用来放"备选路径"。 */
    private TextView secondaryButton(int textRes, View.OnClickListener click) {
        TextView view = new TextView(this);
        view.setText(textRes);
        view.setTextColor(colorTextPrimary);
        view.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        view.setGravity(Gravity.CENTER);
        view.setPadding(dp(16), dp(12), dp(16), dp(12));
        view.setMinimumHeight(dp(48));
        view.setBackgroundResource(R.drawable.bg_glass_pill_selector);
        view.setOnClickListener(click);
        return view;
    }

    private TextView actionHint(int textRes) {
        TextView view = new TextView(this);
        view.setText(textRes);
        view.setTextColor(colorTextWeak);
        view.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        view.setLineSpacing(0f, 1.5f);
        view.setPadding(0, dp(4), 0, 0);
        return view;
    }

    private LinearLayout buildAdbCard() {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(16), dp(16), dp(16), dp(16));
        card.setBackgroundResource(R.drawable.bg_glass_card);

        TextView title = new TextView(this);
        title.setText("ADB 直连");
        title.setTextColor(colorTextPrimary);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 17);
        title.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        card.addView(title);
        card.addView(spacer(6));

        TextView hint = new TextView(this);
        hint.setText("不用 Shizuku。打开开发者选项里的无线调试和配对弹窗，"
                + "再点配对按钮并从通知栏输入 6 位码。通知关闭时可手动填写配对端口和配对码；"
                + "连接端口会自动发现。");
        hint.setTextColor(colorTextWeak);
        hint.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        hint.setLineSpacing(0f, 1.5f);
        card.addView(hint);
        card.addView(spacer(10));

        adbStatus = new TextView(this);
        adbStatus.setTextColor(colorTextSecondary);
        adbStatus.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        adbStatus.setText("未连接");
        card.addView(adbStatus);
        card.addView(spacer(10));

        // 参照 Shizuku：跳系统设置之后，在应用内把"下一步点哪里"钉出来并呼吸闪烁，
        // 用户回来时不需要再翻日志确认自己走到了哪一层。
        guideHLayout = new LinearLayout(this);
        guideHLayout.setOrientation(LinearLayout.HORIZONTAL);
        guideHLayout.setGravity(Gravity.TOP);
        guideHLayout.setPadding(dp(12), dp(10), dp(12), dp(10));
        GradientDrawable hlBg = new GradientDrawable();
        hlBg.setColor(0x26FFB020);
        hlBg.setCornerRadius(dp(14));
        hlBg.setStroke(dp(2), 0xCCFFB020);
        guideHLayout.setBackground(hlBg);
        guideHBullet = new View(this);
        GradientDrawable dot = new GradientDrawable();
        dot.setShape(GradientDrawable.OVAL);
        dot.setColor(0xFFFFB020);
        guideHBullet.setBackground(dot);
        LinearLayout.LayoutParams dotParams = new LinearLayout.LayoutParams(dp(10), dp(10));
        dotParams.topMargin = dp(5);
        dotParams.rightMargin = dp(10);
        guideHLayout.addView(guideHBullet, dotParams);
        guideHText = new TextView(this);
        guideHText.setTextColor(colorAmber);
        guideHText.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        guideHText.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        guideHText.setLineSpacing(0f, 1.45f);
        guideHLayout.addView(guideHText, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        guideHLayout.setVisibility(View.GONE);
        card.addView(guideHLayout);
        card.addView(spacer(10));

        card.addView(actionButton(R.string.adb_pair, true, v -> startAdbPairing()));
        card.addView(spacer(10));

        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.addView(toolPill(R.string.adb_manual, v -> showAdbPairDialog()), rowParams());
        row.addView(spacerX(8));
        adbDropBtn = toolPill(R.string.adb_drop, v -> new Thread(() -> {
            try {
                addLog(AdbFlow.closeRoot());
                AdbLink.get(this).drop();
                addLog("[adb] 已断开");
            } catch (Throwable t) {
                addLog("[adb] 断开失败：" + t);
            }
            refreshAdbStatus();
        }).start());
        row.addView(adbDropBtn, rowParams());
        card.addView(row);

        return card;
    }

    private LinearLayout buildDetailsCard() {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackgroundResource(R.drawable.bg_glass_card);

        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        header.setPadding(dp(16), dp(14), dp(16), dp(14));
        header.setMinimumHeight(dp(48));

        TextView title = new TextView(this);
        title.setText(R.string.detail_title);
        title.setTextColor(colorTextPrimary);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 17);
        title.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        title.setLineSpacing(0f, 1.3f);
        header.addView(title, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        detailChevron = new TextView(this);
        detailChevron.setCompoundDrawablesWithIntrinsicBounds(0, 0, R.drawable.ic_chevron_down, 0);
        header.addView(detailChevron);

        header.setOnClickListener(v -> toggleDetails());
        card.addView(header);

        detailBody = new LinearLayout(this);
        detailBody.setOrientation(LinearLayout.VERTICAL);
        detailBody.setPadding(dp(16), 0, dp(16), dp(12));

        detailModel = addRow(detailBody, R.string.detail_model, "-");
        detailKernel = addRow(detailBody, R.string.detail_kernel, "-");
        detailKernelVer = addRow(detailBody, R.string.detail_kernel_ver, "-");
        detailKsud = addRow(detailBody, R.string.detail_ksud, "-");
        detailKsu = addRow(detailBody, R.string.detail_ksu, "-");
        detailSelinux = addRow(detailBody, R.string.detail_selinux, "-");
        detailSeccomp = addRow(detailBody, R.string.detail_seccomp, "-");
        detailRootState = addRow(detailBody, R.string.detail_root, "-");
        detailMgr = addRow(detailBody, R.string.detail_manager, "-");
        detailMgr.setText(describeManager());
        if (detailVivo != null) {
            detailVivo.setText(describeVivo());
        }
        ((View) detailMgr.getParent()).setOnClickListener(v -> showManagerPicker());

        detailVivo = addRow(detailBody, R.string.detail_vivo, "-");
        detailVivo.setText(describeVivo());
        ((View) detailVivo.getParent()).setOnClickListener(v -> showVivoPicker());

        detailLink = addRow(detailBody, R.string.detail_link, "-");
        detailLink.setText(adbMode() ? "ADB 无线调试（点一下换）" : "Shizuku（点一下换）");
        ((View) detailLink.getParent()).setOnClickListener(v -> showLinkPicker());

        card.addView(detailBody);

        // 默认折叠
        detailBody.setVisibility(View.GONE);
        return card;
    }

    private void toggleDetails() {
        boolean visible = detailBody.getVisibility() == View.VISIBLE;
        detailBody.setVisibility(visible ? View.GONE : View.VISIBLE);
        detailChevron.setRotation(visible ? 0f : 180f);
    }

    private LinearLayout buildToolsCard() {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(16), dp(16), dp(16), dp(16));
        card.setBackgroundResource(R.drawable.bg_glass_card);

        // 配置类
        card.addView(toolGroupTitle(R.string.tool_config));
        LinearLayout cfg = new LinearLayout(this);
        cfg.setOrientation(LinearLayout.HORIZONTAL);
        cfg.addView(toolPill(R.string.tool_import, v -> pickConf()), rowParams());
        cfg.addView(spacerX(8));
        cfg.addView(toolPill(R.string.tool_derive, v -> pickImage()), rowParams());
        card.addView(cfg);
        LinearLayout cfg2 = new LinearLayout(this);
        cfg2.setOrientation(LinearLayout.HORIZONTAL);
        cfg2.addView(toolPill(R.string.tool_derive_ota, v -> promptOtaUrl()), rowParams());
        card.addView(spacer(8));
        card.addView(cfg2);
        card.addView(spacer(12));

        // 诊断类：只留真正会改变状态的「重新准备」
        card.addView(toolGroupTitle(R.string.tool_diagnose));
        LinearLayout diag = new LinearLayout(this);
        diag.setOrientation(LinearLayout.HORIZONTAL);
        diag.addView(toolPill(R.string.tool_prepare, v -> prepare()), rowParams());
        diag.addView(spacerX(8));
        diag.addView(toolPill(R.string.tool_clean, v -> cleanupTemp()), rowParams());
        card.addView(diag);
        card.addView(spacer(12));

        // 日志类：上次日志才有用（当前日志在「日志」页）
        card.addView(toolGroupTitle(R.string.tool_log));
        LinearLayout lg = new LinearLayout(this);
        lg.setOrientation(LinearLayout.HORIZONTAL);
        lg.addView(toolPill(R.string.tool_lastlog, v -> showLastRun()), rowParams());
        lg.addView(spacerX(8));
        lg.addView(toolPill(R.string.tool_rootcmd, v -> rootdPrompt()), rowParams());
        card.addView(lg);

        return card;
    }

    private TextView toolGroupTitle(int textRes) {
        TextView view = new TextView(this);
        view.setText(textRes);
        view.setTextColor(colorTextWeak);
        view.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        view.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        view.setLineSpacing(0f, 1.3f);
        view.setPadding(0, 0, 0, dp(8));
        return view;
    }

    private TextView toolPill(int textRes, View.OnClickListener click) {
        TextView view = new TextView(this);
        view.setText(textRes);
        view.setTextColor(colorTextSecondary);
        view.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        view.setGravity(Gravity.CENTER);
        view.setPadding(dp(8), dp(12), dp(8), dp(12));
        view.setMinimumHeight(dp(48));
        view.setBackgroundResource(R.drawable.bg_glass_pill_selector);
        view.setOnClickListener(click);
        return view;
    }

    private View spacerX(int heightDp) {
        View v = new View(this);
        v.setLayoutParams(new LinearLayout.LayoutParams(dp(heightDp), 1));
        return v;
    }

    private LinearLayout buildLog() {
        LinearLayout page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);
        page.setBackgroundColor(android.graphics.Color.TRANSPARENT);
        page.setPadding(dp(20), dp(12), dp(20), dp(12));

        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        TextView title = new TextView(this);
        title.setText(R.string.title_log);
        title.setTextColor(colorTextPrimary);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 28);
        title.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        title.setLineSpacing(0f, 1.3f);
        header.addView(title, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        header.addView(toolPill(R.string.log_export, v -> exportLog()));
        header.addView(spacerX(8));
        header.addView(toolPill(R.string.log_copy, v -> copyLog()));
        header.addView(spacerX(8));
        header.addView(toolPill(R.string.log_clear, v -> confirmClearLog()));
        page.addView(header);
        page.addView(spacer(12));

        logContainer = new FrameLayout(this);

        logText = new TextView(this);
        logText.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        logText.setTypeface(Typeface.MONOSPACE);
        logText.setTextColor(colorTextSecondary);
        logText.setTextIsSelectable(true);
        logText.setLineSpacing(0f, 1.4f);

        logScroll = new ScrollView(this);
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(14), dp(14), dp(14), dp(14));
        card.setBackgroundResource(R.drawable.bg_glass_log);
        card.addView(logText);
        logScroll.addView(card);

        logScroll.setOnScrollChangeListener((v, sx, sy, osx, osy) -> {
            int diff = (logText.getHeight() - logScroll.getHeight() - sy);
            autoScroll = diff <= dp(40);
            backToBottomBtn.setVisibility(autoScroll ? View.GONE : View.VISIBLE);
        });

        logContainer.addView(logScroll, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        // 「回到底部」浮钮
        backToBottomBtn = new TextView(this);
        backToBottomBtn.setText(R.string.log_back_bottom);
        backToBottomBtn.setTextColor(colorBg);
        backToBottomBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        backToBottomBtn.setGravity(Gravity.CENTER);
        backToBottomBtn.setPadding(dp(14), dp(8), dp(14), dp(8));
        GradientDrawable fbBg = new GradientDrawable();
        fbBg.setColor(0xCC2FD06B);
        fbBg.setCornerRadius(dp(999));
        backToBottomBtn.setBackground(fbBg);
        backToBottomBtn.setOnClickListener(v -> scrollToBottom());
        FrameLayout.LayoutParams fbLp = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT,
                Gravity.BOTTOM | Gravity.CENTER_HORIZONTAL);
        fbLp.bottomMargin = dp(12);
        backToBottomBtn.setVisibility(View.GONE);
        logContainer.addView(backToBottomBtn, fbLp);

        page.addView(logContainer, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
        return page;
    }

    private void scrollToBottom() {
        logScroll.post(() -> logScroll.fullScroll(View.FOCUS_DOWN));
        autoScroll = true;
        backToBottomBtn.setVisibility(View.GONE);
    }

    private void confirmClearLog() {
        new AlertDialog.Builder(this)
                .setTitle(R.string.log_clear_title)
                .setMessage(R.string.log_clear_msg)
                .setPositiveButton(R.string.log_clear, (d, w) -> {
                    logText.setText("");
                    addLog(getString(R.string.log_clear_done));
                })
                .setNegativeButton(android.R.string.cancel, null)
                .show();
    }

    private LinearLayout buildBottomBar() {
        LinearLayout bar = new LinearLayout(this);
        bar.setOrientation(LinearLayout.HORIZONTAL);
        bar.setBackgroundColor(0xD9FFFFFF);   // 亮色磨砂底，深色 Tab 文字可读
        bar.setGravity(Gravity.CENTER_VERTICAL);
        tabHome = tab(R.string.tab_home, v -> showTab(0));
        tabLog = tab(R.string.tab_log, v -> showTab(1));
        bar.addView(tabHome, rowParams());
        bar.addView(tabLog, rowParams());
        return bar;
    }

    private void showTab(int index) {
        homePage.setVisibility(index == 0 ? View.VISIBLE : View.GONE);
        logPage.setVisibility(index == 1 ? View.VISIBLE : View.GONE);
        tabHome.setTextColor(index == 0 ? colorGreen : colorTextWeak);
        tabLog.setTextColor(index == 1 ? colorGreen : colorTextWeak);
    }

    // ------------------------------------------------------------ widgets

    private int dp(int value) {
        return (int) (value * getResources().getDisplayMetrics().density);
    }

    private View spacer(int height) {
        View view = new View(this);
        view.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(height)));
        return view;
    }

    private LinearLayout.LayoutParams rowParams() {
        return new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
    }

    private TextView tab(int textRes, View.OnClickListener click) {
        TextView view = new TextView(this);
        view.setText(textRes);
        view.setTextColor(colorTextWeak);
        view.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        view.setGravity(Gravity.CENTER);
        view.setMinHeight(dp(48));
        view.setOnClickListener(click);
        return view;
    }

    private TextView addRow(LinearLayout parent, int labelRes, String value) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(0, dp(8), 0, dp(8));

        TextView name = new TextView(this);
        name.setText(labelRes);
        name.setTextColor(colorTextWeak);
        name.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        name.setLineSpacing(0f, 1.5f);
        row.addView(name, new LinearLayout.LayoutParams(dp(88),
                ViewGroup.LayoutParams.WRAP_CONTENT));

        TextView val = new TextView(this);
        val.setText(value);
        val.setTextColor(colorTextSecondary);
        val.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        val.setLineSpacing(0f, 1.5f);
        row.addView(val, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        parent.addView(row);
        return val;
    }

    // ------------------------------------------------------------- state

    private void refreshDetails() {
        detailModel.setText(Build.MODEL + " / " + Build.PRODUCT);
        detailKernel.setText(System.getProperty("os.version", "?"));
        detailKernelVer.setText(Build.VERSION.RELEASE);
        if (!adbMode() && service != null) {
            new Thread(() -> {
                try {
                    parseInfo(service.info());
                    ui.post(this::applyDetails);
                } catch (Throwable t) {
                    Log.i(TAG, "info failed: " + t);
                }
            }).start();
        }
        applyDetails();
        // root 是内核里的真实状态，跟 ADB 连没连没关系：
        // 每次进界面都在后台探一次 su，探到就把状态恢复回来。
        probeRootState();
    }

    /**
     * 后台探一次 root 状态。
     *
     * root 不会因为 App 重启、ADB 断开而消失 —— KSU 的 su 是内核在 execve
     * 时顶上去的，只要这次开机跑过漏洞就一直在。之前的 `clearAdbRuntimeState()`
     * 在 ADB 一断就把 rootOpen 置 false，于是界面显示“还没连”“先完成 ADB 配对”，
     * 明明 root 还在。
     *
     * 这里用 App 进程直接 su -c id 来判定，不依赖任何连接通道。
     */
    private void probeRootState() {
        if (rootProbing) {
            return;
        }
        rootProbing = true;
        new Thread(() -> {
            String out = runSuDirect("id");
            boolean rooted = out.contains("uid=0");
            boolean ksuDomain = out.contains("u:r:ksu:s0");
            final boolean r = rooted;
            final boolean k = ksuDomain;
            ui.post(() -> {
                rootProbing = false;
                if (r && !rootOpen) {
                    rootOpen = true;
                    if (k) {
                        ksu = "active";
                    }
                    addLog("[root] 探到 su 仍在（uid=0），恢复 root 状态");
                    applyDetails();
                    refreshSelinuxButton();
                } else if (r) {
                    /* 状态本来就是 root，只补上 ksu 域信息 */
                    if (k && !"active".equals(ksu)) {
                        ksu = "active";
                        applyDetails();
                    }
                }
            });
        }, "TimerRoot-RootProbe").start();
    }

    private String serviceBuild = "";

    private void parseInfo(String raw) {
        for (String line : raw.split("\n")) {
            int eq = line.indexOf('=');
            if (eq < 0) {
                continue;
            }
            String key = line.substring(0, eq);
            String value = line.substring(eq + 1).trim();
            if (key.equals("selinux")) {
                selinux = value;
            } else if (key.equals("seccomp")) {
                seccomp = value;
            } else if (key.equals("ksud")) {
                ksud = value;
            } else if (key.equals("ksu")) {
                ksu = value;
            } else if (key.equals("mgr")) {
                mgr = value;
            } else if (key.equals("root") && "1".equals(value)) {
                rootOpen = true;
            } else if (key.equals("build") && !value.equals(serviceBuild)) {
                serviceBuild = value;
                addLog("用户服务版本：" + value);
            }
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        PairingReceiver.UI_LOG = this::addLog;
        PairingReceiver.UI_STATE_CHANGED = this::onAdbPairingFinished;
        refreshDetails();
        refreshAdbStatus();
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        if (intent != null && ACTION_ADB_CONNECTED.equals(intent.getAction())) {
            adbPairingPending = false;
            adbReturnedToApp = true;
            PairingNotification.cancel(this);
            /* PairingReceiver 已经用 shellReady() 确认成功，先把主卡片
             * 立即切成已连接；后台状态刷新随后补齐内核字段。 */
            adbReadyCache = true;
            showTab(0);
            addLog("[adb] 无线调试授权成功，已返回主界面");
            applyDetails();
            refreshAdbStatus();
        } else if (intent != null && ACTION_ADB_PAIRED.equals(intent.getAction())) {
            adbPairingPending = false;
            adbReadyCache = false;
            adbReturnedToApp = true;
            adbImmediateConnectRequested.set(true);
            showTab(0);
            addLog("[adb] 首次配对码验证成功，已返回主界面并继续连接");
            refreshAdbStatus();
        }
    }

    @Override
    public void onRequestPermissionsResult(int request, String[] permissions, int[] results) {
        super.onRequestPermissionsResult(request, permissions, results);
        boolean granted = results.length > 0
                && results[0] == android.content.pm.PackageManager.PERMISSION_GRANTED;
        getSharedPreferences("timer", MODE_PRIVATE).edit()
                .putBoolean(PREF_NOTIF_GRANTED, granted).apply();
        if (request == REQ_NOTIF_LAUNCH) {
            notifRequestInFlight = false;
            if (granted) {
                addLog("[notif] 通知权限已授予：配对码可直接在通知栏输入");
            } else {
                notifDeniedThisRun = true;
                addLog("[notif] 通知权限被拒绝：ADB 配对将退回手动填端口 + 配对码");
            }
            return;
        }
        if (request == REQ_NOTIF) {
            if (granted) {
                startAdbPairing();
            } else {
                notifDeniedThisRun = true;
                toast("没通知权限，那就手填吧");
                showAdbPairDialog();
                openDeveloperOptions();
            }
        }
    }

    @Override
    protected void onPause() {
        PairingReceiver.UI_LOG = null;
        PairingReceiver.UI_STATE_CHANGED = null;
        super.onPause();
    }

    private void applyDetails() {
        boolean shizuku = safePing();
        boolean authorized = shizuku && safePermission() == 0;

        detailKsud.setText("not loaded".equals(ksud) ? "未加载"
                : ("missing".equals(ksud) ? "缺失" : ksud));
        detailKsu.setText("active".equals(ksu) ? "越狱模式（u:r:ksu:s0）" : "未启用");
        detailMgr.setText(describeManager());
        if (detailVivo != null) {
            detailVivo.setText(describeVivo());
        }
        detailSelinux.setText(selinux);
        detailSeccomp.setText(seccomp);
        boolean adb = adbMode();
        /*
         * root 状态：不再只看内存里的 rootOpen，而是三份证据合起来判。
         *   - ksu == active  ：su 真的返回过 u:r:ksu:s0
         *   - rootOpen       ：拿到过 uid=0 的 shell
         *   - rootClosed     ：用户点过"停掉 root"，这个进程里不该再显示已获取
         * 之前只认 rootOpen，停了 root 面板仍显示"uid=0"，看着像没生效。
         */
        if ("active".equals(ksu)) {
            detailRootState.setText("uid=0 · u:r:ksu:s0 · 本次开机有效");
            detailRootState.setTextColor(colorGreen);
        } else if (rootOpen && !rootClosed) {
            detailRootState.setText("uid=0 · 本次开机有效");
            detailRootState.setTextColor(colorGreen);
        } else if (rootClosed) {
            detailRootState.setText("已停掉（内核里的改动要重启才散）");
            detailRootState.setTextColor(colorTextWeak);
        } else if (adb) {
            detailRootState.setText("未获取");
            detailRootState.setTextColor(colorTextSecondary);
        } else {
            detailRootState.setText("未连接");
            detailRootState.setTextColor(colorTextWeak);
        }

        // ---- A 状态总览 ----
        String summary = "内核 " + System.getProperty("os.version", "?")
                + " · " + Build.MODEL;
        if (detailLink != null) {
            detailLink.setText(adb ? "ADB 无线调试（点一下换）" : "Shizuku（点一下换）");
        }
        if ("active".equals(ksu)) {
            statusTitle.setText(R.string.status_rooted);
            statusTitle.setTextColor(colorGreen);
            statusSubtitle.setText("KernelSU加载成功");
            summary += " · root 已获取 · 本次开机有效";
            /* 提权进行中不提前加载成功页，交给 finishRootOperation 收尾时一次性加载。 */
            if (!rootOperationRunning) {
                showTempRootSuccessOnce();
            }
        } else if (rootOpen) {
            statusTitle.setText(R.string.status_rooted);
            statusTitle.setTextColor(colorGreen);
            statusSubtitle.setText("拿到 uid=0 的 shell");
            summary += " · root 已获取 · 本次开机有效";
        } else if (adb) {
            statusTitle.setText(adbReadyCache ? "无线调试已连接"
                    : (adbPairingPending ? "配对中" : "还没连"));
            statusTitle.setTextColor(adbReadyCache ? colorGreen
                    : (adbPairingPending ? colorAmber : colorTextSecondary));
            statusSubtitle.setText(adbReadyCache
                    ? "能跑命令了，还没提权"
                    : (adbPairingPending ? "等配对结果"
                    : "去开发者选项开无线调试"));
        } else if (shizuku && bound) {
            statusTitle.setText(R.string.status_ready);
            statusTitle.setTextColor(colorGreen);
            statusSubtitle.setText("Shizuku已连接，暂未提权");
        } else if (shizuku) {
            statusTitle.setText(R.string.status_connected);
            statusTitle.setTextColor(colorAmber);
            statusSubtitle.setText(authorized
                    ? "Shizuku is running · connecting..."
                    : "Shizuku is running · grant permission");
        } else {
            statusTitle.setText(R.string.status_disconnected);
            statusTitle.setTextColor(colorTextSecondary);
            statusSubtitle.setText("Start Shizuku first");
        }
        statusSummary.setText(summary);

        // ---- B 引导 4 步进度 ----
        updateSteps(authorized, bound, rootOpen);

        // ---- C 主操作区 ----
        updateActions(authorized, bound, rootOpen);
        updateAdbActionStates();
    }

    /** 3 步进度：连接方式 → 准备 → root + KernelSU。 */
    private void updateSteps(boolean authorized, boolean bound, boolean rooted) {
        boolean adb = adbMode();
        boolean connected = adb ? adbReadyCache : authorized && bound;
        boolean prepared = adb ? adbPrepared : bound && shizukuPrepared;
        boolean rootedState = rooted || "active".equals(ksu);
        boolean[] done = {connected, prepared, rootedState};
        // 当前高亮：第一个未完成的步骤
        int current = -1;
        for (int i = 0; i < done.length; i++) {
            if (!done[i]) {
                current = i;
                break;
            }
        }
        for (int i = 0; i < stepDots.length; i++) {
            if (done[i]) {
                stepDots[i].setText("✓");
                stepDots[i].setTextColor(colorGreen);
                stepLabels[i].setTextColor(colorTextSecondary);
            } else if (i == current) {
                stepDots[i].setText("•");
                stepDots[i].setTextColor(colorAmber);
                stepLabels[i].setTextColor(colorTextPrimary);
            } else {
                stepDots[i].setText("•");
                stepDots[i].setTextColor(colorTextWeak);
                stepLabels[i].setTextColor(colorTextWeak);
            }
        }

        if (adb) {
            stepLabels[0].setText("ADB 无线调试已配对并连接");
            stepLabels[1].setText("准备内核执行漏洞");
            stepLabels[2].setText("一键 root + KernelSU");
        } else {
            stepLabels[0].setText(R.string.step_shizuku);
            stepLabels[1].setText(R.string.step_prepare);
            stepLabels[2].setText(R.string.step_root);
        }

        if (adb ? !connected : !authorized) {
            guideBanner.setVisibility(View.VISIBLE);
            if (adb) {
                bannerText.setText(adbPairingPending
                        ? "等待无线调试配对完成"
                        : "先在开发者选项中打开无线调试，再完成配对和连接");
                guideActionBtn.setText("开始 ADB 配对");
            } else {
                bannerText.setText(safePing()
                        ? "Shizuku 正在运行，但尚未授权本应用"
                        : "Shizuku 未运行，请先启动并授权");
                guideActionBtn.setText(R.string.grant_shizuku);
            }
        } else {
            guideBanner.setVisibility(View.GONE);
        }
    }

    private void updateActions(boolean authorized, boolean bound, boolean rooted) {
        boolean adb = adbMode();
        boolean connected = adb ? adbReadyCache : authorized && bound;
        boolean busy = preparing || rootOperationRunning;
        /*
         * 已 root 时不需要连接也能点：跑通之后 su 就在内核里，
         * 再点一次是复验 su / 改 SELinux，不该被「先完成 ADB 配对」挡住。
         */
        boolean canRun = (connected || rootOpen) && !busy;
        boolean hasRoot = rooted || "active".equals(ksu);

        actionOneTapBtn.setEnabled(canRun);
        actionOneTapBtn.setAlpha(canRun ? 1f : 0.45f);
        actionOneTapHint.setText(busy ? (rootOperationRunning ? "正在提权…" : "正在准备…")
                : ("active".equals(ksu)
                ? "已加载（u:r:ksu:s0）· 再点一次只复验 su，不重跑漏洞"
                : (canRun ? "一次跑完：提权 + ksud late-load，约 15 秒"
                : missingStep(authorized, bound))));

        actionShellOnlyBtn.setEnabled(canRun);
        actionShellOnlyBtn.setAlpha(canRun ? 1f : 0.45f);
        actionShellOnlyHint.setText(busy ? (rootOperationRunning ? "正在提权…" : "正在准备…")
                : (hasRoot
                ? "已获取 root Shell（本次开机有效）"
                : (canRun ? "只提权，不加载 KernelSU（排障用）"
                : missingStep(authorized, bound))));
        /*
         * 停止提权只在「提权/准备正在跑」时可点。
         * 未开始、已成功、已失败时一律禁用，避免误触把状态改乱。
         */
        boolean canStop = rootOperationRunning || preparing;
        actionStopBtn.setEnabled(canStop);
        actionStopBtn.setAlpha(canStop ? 1f : 0.45f);
        refreshSelinuxButton();
    }

    private String missingStep(boolean authorized, boolean bound) {
        /*
         * 已经 root 了就没什么缺的：root 是内核里的真实状态，跟 ADB 在不在无关。
         * 这里如果还报「需先完成 ADB 配对并连接」，就会出现「su 明明能用、
         * 按钮却灰着让人去配对」的矛盾提示。
         */
        if (rootOpen) {
            return "";
        }
        if (adbMode()) {
            return adbReadyCache ? "" : "需先完成 ADB 配对并连接";
        }
        if (!authorized) {
            return "需先授权 Shizuku";
        }
        if (!bound) {
            return "需先连接用户服务";
        }
        return "";
    }

    private boolean safePing() {
        try {
            return Shizuku.pingBinder();
        } catch (Throwable t) {
            return false;
        }
    }

    private void showShizuku() {
        /*
         * 没在跑的时候，请求权限是空转（binder 都不在）。这一步真正有用的动作
         * 是把管理器拉起来，让人在"无线调试"里点 Start —— 少一步自己去桌面找。
         */
        if (!safePing()) {
            android.content.Intent i = getPackageManager()
                    .getLaunchIntentForPackage("moe.shizuku.privileged.api");
            if (i != null) {
                addLog("Shizuku 未运行，已打开管理器：无线调试 → Start");
                try {
                    startActivity(i);
                    return;
                } catch (Throwable t) {
                    addLog("打开 Shizuku 失败：" + t);
                }
            }
        }
        StringBuilder sb = new StringBuilder();
        try {
            sb.append("running: ").append(Shizuku.pingBinder()).append('\n');
            sb.append("permission: ").append(Shizuku.checkSelfPermission()).append('\n');
            sb.append("pre-v11: ").append(Shizuku.isPreV11()).append('\n');
            sb.append("bound: ").append(bound);
        } catch (Throwable t) {
            sb.append("Shizuku not available: ").append(t);
        }
        addLog(sb.toString());
        if (safePing() && safePermission() != 0) {
            try {
                Shizuku.requestPermission(REQUEST_CODE);
                addLog("已请求权限");
            } catch (Throwable t) {
                addLog("请求权限失败：" + t);
            }
        } else if (safePing() && !bound) {
            bindService();
        }
    }

    private int safePermission() {
        try {
            return Shizuku.checkSelfPermission();
        } catch (Throwable t) {
            return -1;
        }
    }

    /**
     * 在已打开的 root shell 里跑一组只读检查：caps、SELinux 域、/data 访问、
     * su / ksud 是否存在。用来判断这份 uid=0 到底能干什么，以及 KSU 链路的前置条件。
     */
    private static final int REQ_CONF = 0x0C0F;

    /**
     * 选一份 conf 导入。conf 由 PC 侧的 cve98260_auto.py 从 boot.img 生成，
     * 或者手工写；导入后下次「准备」按 release 匹配自动取用，不用重新打包 APK。
     */
    private static final int REQ_IMG = 0x0C10;

    /**
     * 选一份 boot.img，在设备上直接推导 conf（不用 PC）。
     *
     * 解析跑在 [com.kpgc.timerroot.ota.Deriver] 里（Kotlin，反射调用）：
     * carve → kallsyms → 反汇编 call site → BTF。推导结果和 PC 版
     * cve98260_auto.py 的 20 个字段逐项一致（多台 6.1 真机都对拍过）。
     */
    private void pickImage() {
        if (!adbMode() && service == null) {
            toast("先连上 Shizuku 再说");
            return;
        }
        try {
            Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
            i.addCategory(Intent.CATEGORY_OPENABLE);
            i.setType("*/*");
            startActivityForResult(i, REQ_IMG);
        } catch (Throwable t) {
            addLog("打不开文件选择器：" + t);
        }
    }

    /** 本地镜像：先拷到缓存目录，再走统一的推导入口。 */
    private void deriveFromImage(Uri uri, String fileName) {
        new Thread(() -> {
            File tmp = new File(getCacheDir(), "boot.img");
            try {
                addLog("正在读取 " + fileName + " …");
                long total = 0;
                try (InputStream in = getContentResolver().openInputStream(uri);
                     FileOutputStream out = new FileOutputStream(tmp)) {
                    if (in == null) {
                        addLog("推导失败：读不到文件");
                        return;
                    }
                    byte[] buf = new byte[1 << 20];
                    int n;
                    while ((n = in.read(buf)) > 0) {
                        out.write(buf, 0, n);
                        total += n;
                        if (total > 512L * 1024 * 1024) {
                            addLog("推导失败：文件超过 512 MB，不像是 boot.img");
                            return;
                        }
                    }
                }
                addLog("镜像已就位（" + total + " 字节），开始解析，可能要几十秒…");
                deriveFromFile(tmp, fileName);
            } catch (Throwable t) {
                addLog("推导失败：" + t);
            } finally {
                //noinspection ResultOfMethodCallIgnored
                tmp.delete();
            }
        }).start();
    }

    /** 输入 OTA 链接：只把 payload 里的 boot 分区按 Range 拉下来。 */
    private void promptOtaUrl() {
        final EditText input = new EditText(this);
        input.setSingleLine(true);
        input.setHint("https://…/payload.bin 或 OTA zip 直链");
        /*
         * 每次都从空开始。上一次的链接还留着（成功推过一次才存），但不自动填 ——
         * 过期链接带签名参数，直接塞进输入框很容易让人以为"这次用的是新的"。
         * 需要复用就点「上次」，不点就是干净的空框。
         */
        input.setText("");
        final String last = getSharedPreferences("timerroot", MODE_PRIVATE)
                .getString("ota_url", "");
        AlertDialog.Builder builder = new AlertDialog.Builder(this)
                .setTitle("从 OTA链接推导")
                .setMessage("只下载 boot 分区（通常几十 MB），不会整包下载几个 GB。\n"
                        + "支持直链 payload.bin，也支持 payload.bin 以 Stored 方式存放的 OTA zip。")
                .setView(input)
                .setPositiveButton("开始", (d, w) -> {
                    String url = input.getText().toString().trim();
                    if (!url.startsWith("http://") && !url.startsWith("https://")) {
                        toast("请输入 http/https 链接");
                        return;
                    }
                    showTab(1);
                    deriveFromOta(url);
                })
                .setNegativeButton("取消", null);
        if (!last.isEmpty()) {
            // 有记录才给这个按钮；点了只把文本填进去，不关对话框
            builder.setNeutralButton("上次", null);
        }
        AlertDialog dialog = builder.show();
        if (!last.isEmpty()) {
            dialog.getButton(AlertDialog.BUTTON_NEUTRAL).setOnClickListener(v -> {
                input.setText(last);
                input.setSelection(input.getText().length());
            });
        }
    }

    private void deriveFromOta(String url) {
        new Thread(() -> {
            File tmp = new File(getCacheDir(), "boot_ota.img");
            try {
                addLog("开始从 OTA 拉取 boot：" + url);
                Class<?> c = Class.forName("com.kpgc.timerroot.ota.OtaBoot");
                java.util.function.Consumer<String> sink = line -> addLog(line);
                Object r = c.getMethod("fetchBoot", String.class, File.class,
                                java.util.function.Consumer.class)
                        .invoke(null, url, tmp, sink);
                String err = String.valueOf(r);
                if (!err.isEmpty()) {
                    addLog("OTA 拉取失败：" + err.replace("ERR:", "").trim());
                    ui.post(() -> toast("OTA 拉取失败，看日志"));
                    return;
                }
                getSharedPreferences("timerroot", MODE_PRIVATE).edit()
                        .putString("ota_url", url).apply();
                addLog("boot 分区已下载，开始解析…");
                deriveFromFile(tmp, "OTA 链接");
            } catch (ClassNotFoundException e) {
                addLog("此构建没有内置 OTA 解析（编译时未找到 kotlinc）");
            } catch (Throwable t) {
                addLog("OTA 推导失败：" + t);
            } finally {
                //noinspection ResultOfMethodCallIgnored
                tmp.delete();
            }
        }).start();
    }

    /** 拿到 boot.img 之后的共同部分：解析 → 导入 → 自动重跑准备。 */
    private void deriveFromFile(File img, String label) {
        if (!adbMode() && service == null) {
            addLog("请先连接 Shizuku（需要它把 conf 写进 /data/local/tmp/conf.d）");
            ui.post(() -> toast("先连上 Shizuku"));
            return;
        }
        try {
            Class<?> c = Class.forName("com.kpgc.timerroot.ota.Deriver");
            Object r = c.getMethod("derive", String.class).invoke(null, img.getAbsolutePath());
            String text = String.valueOf(r);
            if (text.startsWith("ERR:")) {
                addLog("推导失败：" + text.substring(4).trim());
                return;
            }
            Matcher m = Pattern.compile("(?m)^\\s*release\\s*=\\s*\"([^\"]+)\"")
                    .matcher(text);
            String rel = m.find() ? m.group(1) : "derived";
            String res = adbMode()
                    ? AdbFlow.importConf(this, rel + ".conf", text)
                    : service.importConf(rel + ".conf", text);
            addLog("推导完成（release=" + rel + "，来源 " + label + "）\n" + res);
            ui.post(() -> {
                toast("已生成并导入：" + rel);
                if (!res.startsWith("导入失败")) {
                    // 新 conf 已落地，自动重跑一次准备，换掉 /data/local/tmp/timer.conf
                    autoPrepared = false;
                    shizukuPrepared = false;
                    adbPrepared = false;
                    adbAutoPrepared = false;
                    maybeAutoPrepare();
                    maybeAutoPrepareAdb();
                }
            });
        } catch (ClassNotFoundException e) {
            addLog("此构建没有内置推导（编译时未找到 kotlinc）；"
                    + "请用 PC 的 cve98260_auto.py 生成后再点「导入配置」");
        } catch (Throwable t) {
            addLog("推导失败：" + t);
        }
    }

    private void pickConf() {
        if (!adbMode() && service == null) {
            toast("先连上 Shizuku 再说");
            return;
        }
        try {
            Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
            i.addCategory(Intent.CATEGORY_OPENABLE);
            i.setType("*/*");
            startActivityForResult(i, REQ_CONF);
        } catch (Throwable t) {
            addLog("打不开文件选择器：" + t);
        }
    }

    @Override
    protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request == REQ_GUIDE) {
            // 用户从系统设置回来了：系统页内没有可高亮的控件，改为应用内分步引导。
            long away = SystemClock.elapsedRealtime() - guideJumpAt;
            boolean wasPending = guideBackPending;
            guideBackPending = false;
            addLog("[adb] guide returned from settings: request=" + request
                    + " result=" + result + " away_s="
                    + String.format(Locale.US, "%.2f", away / 1000.0)
                    + " pending=" + wasPending);
            if (wasPending && away > 800) {
                showInAppGuidePanel(adbGuideLevel.isEmpty() ? "developer" : adbGuideLevel);
            }
            refreshAdbStatus();
            return;
        }
        if (request == REQUEST_CODE) {
            // 有的 Shizuku 版本授权后仍回 RESULT_CANCELED，以实际权限位为准
            if (result == RESULT_OK
                    || safePermission() == android.content.pm.PackageManager.PERMISSION_GRANTED) {
                addLog("Shizuku 授权成功，接着自动准备");
                bindService();
            } else {
                addLog("Shizuku 授权被拒绝 —— 没有权限就建不了工作目录");
                toast("得先给 Shizuku 授权");
                refreshDetails();
            }
            return;
        }
        if ((request != REQ_CONF && request != REQ_IMG) || result != RESULT_OK
                || data == null || data.getData() == null) {
            return;
        }
        final Uri uri = data.getData();
        String name = "imported.conf";
        try (Cursor c = getContentResolver().query(uri, null, null, null, null)) {
            if (c != null && c.moveToFirst()) {
                int idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                if (idx >= 0) {
                    String s = c.getString(idx);
                    if (s != null && !s.isEmpty()) {
                        name = s;
                    }
                }
            }
        } catch (Throwable ignored) {
            // 名字拿不到就退回默认名，conf 里的 release 才是关键
        }
        final String fileName = name;
        if (request == REQ_IMG) {
            deriveFromImage(uri, fileName);
            return;
        }
        new Thread(() -> {
            try (java.io.InputStream in = getContentResolver().openInputStream(uri)) {
                if (in == null) {
                    addLog("导入失败：读不到文件");
                    return;
                }
                java.io.ByteArrayOutputStream bos = new java.io.ByteArrayOutputStream();
                byte[] buf = new byte[8192];
                int n;
                while ((n = in.read(buf)) > 0) {
                    bos.write(buf, 0, n);
                    if (bos.size() > 256 * 1024) {
                        addLog("导入失败：文件超过 256 KB，不像 conf");
                        return;
                    }
                }
                String text = new String(bos.toByteArray(), "UTF-8");
                String r = adbMode()
                        ? AdbFlow.importConf(this, fileName, text)
                        : service.importConf(fileName, text);
                addLog(r);
                ui.post(() -> {
                    toast(r.split("\n")[0]);
                    if (!r.startsWith("导入失败")) {
                        autoPrepared = false;
                        shizukuPrepared = false;
                        adbPrepared = false;
                        adbAutoPrepared = false;
                        maybeAutoPrepare();
                        maybeAutoPrepareAdb();
                    }
                });
            } catch (Throwable t) {
                addLog("导入失败：" + t);
            }
        }).start();
    }

    /**
     * 读上一次运行的原生日志。走 App 私有外部目录，不需要 Shizuku、不需要权限，
     * 所以重启后第一件事就能看上一轮到底死在哪一行。
     */
    private void showLastRun() {
        File f = new File(getExternalFilesDir(null), "last-run.log");
        if (!f.isFile() || f.length() == 0) {
            addLog("没有上一次的日志（" + f.getAbsolutePath() + "）");
            return;
        }
        try (java.io.FileInputStream in = new java.io.FileInputStream(f)) {
            int len = (int) Math.min(f.length(), 256 * 1024);
            byte[] b = new byte[len];
            int n = 0;
            while (n < len) {
                int r = in.read(b, n, len - n);
                if (r <= 0) {
                    break;
                }
                n += r;
            }
            addLog("===== 上次运行（" + f.length() + " 字节）=====");
            addLog(new String(b, 0, n, "UTF-8").trim());
        } catch (Throwable t) {
            addLog("读取上次日志失败：" + t);
        }
    }

    /** rootd 命令输入框：只对 fake 路线成功后的开机有效。 */
    private void rootdPrompt() {
        if (adbMode() ? !adbReadyCache : service == null) {
            toast(adbMode() ? "请先完成 ADB 配对并连接" : "请先绑定服务");
            return;
        }
        final EditText input = new EditText(this);
        input.setText("id");
        input.setTextSize(14);
        new AlertDialog.Builder(this)
                .setTitle("通过 rootd 执行")
                .setMessage("只在「加载 KernelSU」成功那次开机内有效；重启后失效。")
                .setView(input)
                .setPositiveButton("执行", (d, w) -> runRootd(input.getText().toString()))
                .setNegativeButton("取消", null)
                .show();
    }

    private void runRootd(String cmd) {
        if (cmd == null || cmd.trim().isEmpty()) {
            return;
        }
        new Thread(() -> {
            try {
                String out = adbMode()
                        ? AdbFlow.rootdExec(this, cmd.trim())
                        : service.rootdExec(cmd.trim());
                addLog("$ " + cmd.trim() + "\n" + (out == null ? "" : out.trim()));
            } catch (Throwable t) {
                addLog("rootd 失败：" + t);
            }
        }).start();
    }

    private void selfCheck() {
        if (!adbMode() && service == null) {
            toast("先连上 Shizuku 再说");
            return;
        }
        new Thread(() -> {
            try {
                String command = "id;"
                        + " grep -E '^(Uid|Gid|Cap)' /proc/self/status;"
                        + " cat /proc/self/attr/current;"
                        + " echo '-- /data --'; ls -ld /data/data /data/adb 2>&1;"
                        + " echo '-- su --'; ls -l /system/bin/su /data/adb/ksu/bin/ksud 2>&1";
                String out = adbMode() ? AdbFlow.exec(this, command) : service.execRoot(command);
                addLog("自检结果：\n" + out.trim());
                ui.post(() -> toast("自检完了，日志里有"));
            } catch (Throwable t) {
                addLog("自检失败：" + t);
            }
        }).start();
    }

    /* ------------------------------------------------------------ vivo 适配
     *
     * 为什么要开关：vivo 的 sys_exit 回调表清零 + riskdetect 只对 OriginOS 有意义。
     * 其它机型跑同一份二进制时，App 会显式下发 TIMER_VIVO=0，二进制那边再要求
     * conf 里有 vivo_disarm=1 才动手 —— 两层都关着，等同于旧行为。
     *
     * 识别只认 Build.MANUFACTURER/BRAND，不读隐藏属性，避免被 Android 的
     * hidden-API 限制绊住。iQOO 的 manufacturer 同样是 vivo。
     */
    private static final String PREF_VIVO = "vivo_mode";   // auto | on | off

    private boolean detectedVivo() {
        String m = Build.MANUFACTURER == null ? "" : Build.MANUFACTURER.toLowerCase(Locale.US);
        String b = Build.BRAND == null ? "" : Build.BRAND.toLowerCase(Locale.US);
        return m.contains("vivo") || b.contains("vivo") || b.contains("iqoo");
    }

    private String vivoModePref() {
        return getSharedPreferences("timer", MODE_PRIVATE)
                .getString(PREF_VIVO, "auto");
    }

    /** 回给服务的值："1" 强制走、"0" 强制跳过。自动模式按机型判定。 */
    private String effectiveVivoMode() {
        String mode = vivoModePref();
        if ("on".equals(mode)) {
            return "1";
        }
        if ("off".equals(mode)) {
            return "0";
        }
        return detectedVivo() ? "1" : "0";
    }

    private String describeVivo() {
        String mode = vivoModePref();
        String who = detectedVivo() ? "检测到 vivo" : "非 vivo 机型";
        String eff = "1".equals(effectiveVivoMode()) ? "启用" : "跳过";
        if ("auto".equals(mode)) {
            return who + " · 自动（" + eff + "）· 点此更改";
        }
        return who + " · 强制" + ("on".equals(mode) ? "开启" : "关闭")
                + "（当前" + eff + "）· 点此更改";
    }

    private void pushVivoMode() {
        if (service == null) {
            return;
        }
        new Thread(() -> {
            try {
                String r = service.setVivoMode(effectiveVivoMode());
                Log.i(TAG, "setVivoMode: " + r);
            } catch (Throwable t) {
                Log.i(TAG, "setVivoMode failed: " + t);
            }
        }).start();
    }

    private void showVivoPicker() {
        final String[] labels = {
                "自动（检测到 vivo 才启用）",
                "强制开启（vivo 收尾：清 sys_exit 回调 + 停 riskdetect）",
                "强制关闭（其它机型用这个）"
        };
        final String[] vals = {"auto", "on", "off"};
        String cur = vivoModePref();
        int checked = 0;
        for (int i = 0; i < vals.length; i++) {
            if (vals[i].equals(cur)) {
                checked = i;
            }
        }
        new AlertDialog.Builder(this)
                .setTitle("vivo 适配")
                .setSingleChoiceItems(labels, checked, (d, w) -> {
                    getSharedPreferences("timer", MODE_PRIVATE).edit()
                            .putString(PREF_VIVO, vals[w]).apply();
                    d.dismiss();
                    pushVivoMode();
                    applyDetails();
                    toast("vivo 适配：" + labels[w]);
                })
                .setNegativeButton("取消", null)
                .show();
    }

    /* ---------------------------------------------------------- 连接方式 */

    private static final String PREF_LINK = "link_mode";

    private boolean adbMode() {
        /* 默认连接方式就是软件自带的 ADB 直连（不装 Shizuku）。 */
        return "adb".equals(getSharedPreferences("timer", MODE_PRIVATE)
                .getString(PREF_LINK, "adb"));
    }

    private void setLinkMode(String mode) {
        getSharedPreferences("timer", MODE_PRIVATE).edit()
                .putString(PREF_LINK, mode).apply();
        applyLinkMode();
        applyDetails();
    }

    /** 连接卡切换；引导和主操作区在两种连接方式下共用。 */
    private void applyLinkMode() {
        boolean adb = adbMode();
        if (guideCard != null) {
            guideCard.setVisibility(View.VISIBLE);
        }
        if (actionsCard != null) {
            actionsCard.setVisibility(View.VISIBLE);
        }
        if (adbCard != null) {
            adbCard.setVisibility(adb ? View.VISIBLE : View.GONE);
        }
        if (detailLink != null) {
            detailLink.setText(adb ? "ADB 无线调试（点一下换）" : "Shizuku（点一下换）");
        }
        refreshAdbStatus();
    }

    private void showLinkPicker() {
        final String[] labels = {
                "Shizuku（装 Shizuku 并授权）",
                "ADB 直连（不装 Shizuku，用无线调试）"
        };
        final String[] vals = {"shizuku", "adb"};
        new AlertDialog.Builder(this)
                .setTitle("连接方式")
                .setSingleChoiceItems(labels, adbMode() ? 1 : 0, (d, w) -> {
                    d.dismiss();
                    setLinkMode(vals[w]);
                })
                .setNegativeButton("取消", null)
                .show();
    }

    private static final int REQ_NOTIF = 0x0A11;

    /**
     * 配对入口：直接发一条带输入框的通知。
     *
     * 顺序很重要 —— 配对服务只在「使用配对码配对设备」弹窗打开时才广播，
     * 所以不能让用户先回 App 点按钮再回设置。正确姿势和 Shizuku 一样：
     *   先点这里发通知 → 去开发者选项打开配对弹窗 → 下拉通知栏输码。
     */
    private void startAdbPairing() {
        if (Build.VERSION.SDK_INT >= 33 && !notifPermissionGranted()) {
            // 通知被关掉时，直接走手动填端口 + 配对码，不让用户卡在权限弹窗上。
            if (notifDeniedThisRun) {
                toast("没通知权限，那就手填吧");
                addLog("[adb] 通知权限被拒，跳过通知配对，改手动输入");
                showAdbPairDialog();
                openDeveloperOptions();
                return;
            }
            notifRequestInFlight = true;
            requestPermissions(new String[]{android.Manifest.permission.POST_NOTIFICATIONS},
                    REQ_NOTIF);
            toast("给个通知权限，码要输在通知栏");
            return;
        }
        addLog("[adb] 开始配对流程：准备通知 + 跳无线调试");
        if (!PairingNotification.canShow(this)) {
            toast("通知关了，手动填端口和码");
            showAdbPairDialog();
            openDeveloperOptions();
            return;
        }
        // 提前盯着 mDNS：用户一打开配对弹窗就能抓到端口，不用等他输完码再等 25 秒
        adbPairingPending = true;
        try {
            AdbLink.startPairWatcher(this);
            PairingNotification.show(this);
            addLog("[adb] 已发通知：打开无线调试的「使用配对码配对设备」，"
                    + "然后下拉通知栏输入 6 位码");
            refreshAdbStatus();
            openDeveloperOptions();
        } catch (Throwable t) {
            adbPairingPending = false;
            AdbLink.stopPairWatcher();
            addLog("[adb] 通知配对不可用，改为手动输入：" + t);
            showAdbPairDialog();
            openDeveloperOptions();
        }
    }

    /**
     * 打开开发者选项，让系统设置自己滚动到「无线调试」并高亮。
     *
     * 照搬 Shizuku 的做法（manager/src/main/java/moe/shizuku/manager/adb/
     * AdbPairingTutorialActivity.kt）：
     *   Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS
     *   + NEW_TASK | CLEAR_TASK
     *   + ":settings:fragment_args_key" = "toggle_adb_wireless"
     *
     * 高亮不是 App 画的，也不需要无障碍：AOSP SettingsActivity 收到这个 extra 后
     * 会把 DeveloperOptionsFragment 滚到对应 preference 并高亮。
     * 之前用 SubSettings + DevelopmentSettingsDashboardFragment 是错的——ColorOS 换掉了
     * fragment 类名，会直接落回设置首页，看起来就是"没高亮"。
     */
    private String openDeveloperOptions() {
        highlightWirelessDebuggingGuide();
        addLog("[adb] guide before jump: " + detectWirelessDebuggingShotOpen());
        prepareWirelessAdbFastPath();
        adbSkipSettingsJump = false;
        armWirelessToggleReturn();
        if (adbSkipSettingsJump) {
            /* 无线调试本来就开着、且已经授权过：已自动连接并回主界面，
             * 这时再跳设置页等于把用户又拽回去，直接取消这一跳。 */
            adbSkipSettingsJump = false;
            addLog("[adb] 无线调试已开启且已授权：取消跳转设置页，留在主界面");
            return adbGuide("developer", "无线调试已开着，已自动连接并留在主界面");
        }
        Intent dev = new Intent(android.provider.Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS);
        dev.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TASK);
        dev.putExtra(":settings:fragment_args_key", "toggle_adb_wireless");
        try {
            guideBackPending = true;
            guideJumpAt = SystemClock.elapsedRealtime();
            startActivity(dev);
            addLog("[adb] guide opened: android.settings.APPLICATION_DEVELOPMENT_SETTINGS"
                    + " fragment_args_key=toggle_adb_wireless（应由系统设置自己滚到无线调试）");
            return adbGuide("developer",
                    "已打开开发者选项 · 系统会滚到「无线调试」并高亮：打开开关 → 进入详情页 → 点「使用配对码配对设备」");
        } catch (Throwable t) {
            addLog("[adb] guide devoptions failed: " + t);
            // 极少数 ROM 连开发者选项 action 都没有，退回设置首页，让用户自己走路径。
            try {
                Intent settings = new Intent(android.provider.Settings.ACTION_SETTINGS);
                settings.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                startActivity(settings);
                return adbGuide("settings",
                        "已打开系统设置 · 走「系统与更新 › 开发者选项 › 调试 › 无线调试」");
            } catch (Throwable t2) {
                addLog("[adb] guide settings fallback failed: " + t2);
                adbGuideLevel = "none";
                adbGuideText = "请手动打开：设置 › 系统与更新 › 开发者选项 › 调试 › 无线调试";
                addLog("[adb] guide level=none · " + adbGuideText);
                ui.post(this::startWirelessDebuggingGuideHighlight);
                return "none";
            }
        }
    }

    /** Resolve the TLS port and load/generate the ADB key while Settings is on screen. */
    private void prepareWirelessAdbFastPath() {
        AdbLink.startConnectWatcher(getApplicationContext());
        final android.content.Context app = getApplicationContext();
        Thread warmup = new Thread(() -> {
            long startedAt = SystemClock.elapsedRealtime();
            try {
                AdbLink.get(app);
                android.util.Log.i("TimerRootAdb", "client warmup elapsed_s="
                        + String.format(Locale.US, "%.2f",
                        (SystemClock.elapsedRealtime() - startedAt) / 1000.0));
            } catch (Throwable t) {
                android.util.Log.w("TimerRootAdb", "client warmup failed", t);
            }
        }, "adb-fast-connect-warmup");
        warmup.setDaemon(true);
        warmup.start();
    }

    /** 监听系统无线调试开关；设置页返回由开关事件触发，不必等 ADB TLS 探测完成。 */
    private void armWirelessToggleReturn() {
        disarmWirelessToggleReturn();
        adbToggleSettingBeforeGuide = readWirelessDebuggingEnabled();
        adbToggleReturnArmed = true;
        adbToggleReturnDeadline = SystemClock.elapsedRealtime() + 45_000L;
        if (adbToggleSettingBeforeGuide != 0) {
            /*
             * 进设置之前无线调试就开着：不再像以前那样直接跳过 watcher。
             * 立刻走一次「检测到已开启」的处理：已授权就马上连、马上回主界面；
             * 没授权就留在设置里等用户输配对码。
             */
            addLog("[adb] 进入设置前无线调试已开启（baseline=on）：立即尝试自动连接");
            onWirelessEnabledDetected("pre-enabled");
            return;
        }
        try {
            Uri settingUri = Settings.Global.getUriFor(ADB_WIFI_ENABLED_SETTING);
            adbToggleObserver = new ContentObserver(ui) {
                @Override
                public void onChange(boolean selfChange, Uri uri) {
                    checkWirelessToggleAndReturn("observer");
                }
            };
            getContentResolver().registerContentObserver(settingUri, false, adbToggleObserver);
            addLog("[adb] wireless toggle observer armed baseline=off");
        } catch (Throwable t) {
            addLog("[adb] wireless toggle observer unavailable: " + t.getClass().getSimpleName());
        }
        ui.removeCallbacks(adbTogglePoll);
        ui.post(adbTogglePoll);
    }

    private int readWirelessDebuggingEnabled() {
        try {
            return Settings.Global.getInt(getContentResolver(), ADB_WIFI_ENABLED_SETTING, 0);
        } catch (Throwable ignored) {
            return 0;
        }
    }

    private void checkWirelessToggleAndReturn(String source) {
        if (!adbToggleReturnArmed || readWirelessDebuggingEnabled() == 0) {
            return;
        }
        adbToggleReturnArmed = false;
        disarmWirelessToggleReturn();
        onWirelessEnabledDetected(source);
    }

    /**
     * 检测到无线调试「开着」后的唯一动作入口。
     *
     * 已授权过：立刻置自动连接标记并马上回到主界面（不等 shell ready，
     * 连接在后台跑；连上后 status_probe 会再补一次日志）。
     * 没授权过：留在系统设置页，等用户在通知栏/弹窗里输入 6 位配对码，
     * 配对完成后由 onAdbPairingFinished 负责主动连接并快速回主界面。
     */
    private void onWirelessEnabledDetected(String source) {
        boolean paired = PairingReceiver.hasPairedOnce(this);
        addLog("[adb] 检测到无线调试已开启 via " + source + " · 已配对过=" + paired);
        if (!paired) {
            addLog("[adb] 尚未授权：保持在设置页，先让用户输入 6 位配对码"
                    + "（输完会自动连接并快速回主界面）");
            return;
        }
        adbReturnedToApp = false;
        adbImmediateConnectRequested.set(true);
        adbSkipSettingsJump = true;
        addLog("[adb] 已授权过：立即自动连接无线调试，并不等结果先切回主界面");
        returnToAppHome();
        refreshAdbStatus();
    }

    private void disarmWirelessToggleReturn() {
        adbToggleReturnArmed = false;
        ui.removeCallbacks(adbTogglePoll);
        ContentObserver observer = adbToggleObserver;
        adbToggleObserver = null;
        if (observer != null) {
            try {
                getContentResolver().unregisterContentObserver(observer);
            } catch (Throwable ignored) {
            }
        }
    }

    /** 落点探测：只读最近一条任务栈的 topActivity；读不到就写 inner=unknown，不当成失败。 */
    private String detectWirelessDebuggingShotOpen() {
        try {
            android.app.ActivityManager am = (android.app.ActivityManager)
                    getSystemService(Context.ACTIVITY_SERVICE);
            if (am == null) {
                return "inner=unknown";
            }
            java.util.List<android.app.ActivityManager.RunningTaskInfo> tasks =
                    am.getRunningTasks(1);
            if (tasks == null || tasks.isEmpty() || tasks.get(0) == null
                    || tasks.get(0).topActivity == null) {
                return "inner=unknown";
            }
            ComponentName top = tasks.get(0).topActivity;
            return "inner=" + top.flattenToShortString();
        } catch (Throwable t) {
            return "inner=unknown(" + t.getClass().getSimpleName() + ")";
        }
    }

    /** 把"下一步点哪里"钉到 ADB 卡里并开始呼吸闪烁（Shizuku 式引导）。 */
    private String adbGuide(String level, String text) {
        adbGuideLevel = level;
        adbGuideText = text;
        addLog("[adb] guide level=" + level + " · " + text);
        boolean adb = adbMode();
        ui.post(() -> {
            if (adbStatus != null) {
                adbStatus.setText("已跳转系统设置 · " + text);
                adbStatus.setTextColor(colorAmber);
                adbStatus.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
                adbStatus.setPadding(dp(10), dp(8), dp(10), dp(8));
                GradientDrawable highlight = new GradientDrawable();
                highlight.setColor(0x26FFB020);
                highlight.setCornerRadius(dp(10));
                highlight.setStroke(dp(1), 0x99FFB020);
                adbStatus.setBackground(highlight);
                adbStatus.setContentDescription("高亮提示：" + text);
            }
            if (guideHLayout != null) {
                guideHText.setText("当前落点：" + level + "\n" + text);
                guideHLayout.setVisibility(View.VISIBLE);
                ui.removeCallbacks(adbGuidePulse);
                adbGuidePulseOn = false;
                ui.post(adbGuidePulse);
            }
            if (adb && adbCard != null && adbCard.getVisibility() == View.VISIBLE) {
                showTab(0);
            }
        });
        return level;
    }

    /** 550ms 一次呼吸：边框和圆点一起明暗，专门把"去开无线调试"这条钉住。 */
    private final Runnable adbGuidePulse = new Runnable() {
        @Override
        public void run() {
            if (!adbWirelessHintActive) {
                return;
            }
            adbGuidePulseOn = !adbGuidePulseOn;
            float alpha = adbGuidePulseOn ? 1f : 0.45f;
            if (guideHLayout != null) {
                guideHLayout.setAlpha(alpha);
            }
            if (guideHBullet != null) {
                guideHBullet.setAlpha(alpha);
            }
            if (adbStatus != null) {
                adbStatus.setAlpha(alpha);
            }
            ui.postDelayed(this, 550);
        }
    };

    private void startWirelessDebuggingGuideHighlight() {
        if (guideHLayout == null || adbWirelessHintActive) {
            return;
        }
        adbWirelessHintActive = true;
        if (adbGuideText.isEmpty()) {
            adbGuideText = "点「开始 ADB 配对」→ 在系统设置里打开无线调试 → 下拉通知栏输入 6 位配对码";
        }
        guideHText.setText((adbGuideLevel.isEmpty() ? "引导" : "当前落点：" + adbGuideLevel)
                + "\n" + adbGuideText);
        guideHLayout.setVisibility(adbMode() ? View.VISIBLE : View.GONE);
        ui.removeCallbacks(adbGuidePulse);
        ui.post(adbGuidePulse);
        addLog("[adb] guide highlight on (level="
                + (adbGuideLevel.isEmpty() ? "none" : adbGuideLevel) + ")");
    }

    private void stopWirelessDebuggingGuideHighlight() {
        ui.removeCallbacks(adbGuidePulse);
        adbGuidePulseOn = false;
        if (guideHLayout != null) {
            guideHLayout.setAlpha(1f);
            guideHLayout.setVisibility(View.GONE);
        }
        if (guideHBullet != null) {
            guideHBullet.setAlpha(1f);
        }
        if (adbStatus != null) {
            adbStatus.setAlpha(1f);
        }
        adbGuideLevel = "";
        adbGuideText = "";
    }

    private void highlightWirelessDebuggingGuide() {
        if (adbStatus == null || adbWirelessHintActive) {
            return;
        }
        adbWirelessHintActive = true;
        adbStatus.setTextColor(colorAmber);
        adbStatus.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        adbStatus.setPadding(dp(10), dp(8), dp(10), dp(8));
        GradientDrawable highlight = new GradientDrawable();
        highlight.setColor(0x26FFB020);
        highlight.setCornerRadius(dp(10));
        highlight.setStroke(dp(1), 0x99FFB020);
        adbStatus.setBackground(highlight);
        startWirelessDebuggingGuideHighlight();
    }

    private void clearWirelessDebuggingGuideHighlight() {
        if (adbStatus == null) {
            return;
        }
        stopWirelessDebuggingGuideHighlight();
        adbStatus.setBackground(null);
        adbStatus.setTextColor(colorTextSecondary);
        adbStatus.setTypeface(Typeface.DEFAULT, Typeface.NORMAL);
        adbStatus.setPadding(0, 0, 0, 0);
        adbStatus.setContentDescription(null);
    }

    // ---- 通知权限：启动时自动请求一次 ----

    private boolean notifPermissionGranted() {
        if (Build.VERSION.SDK_INT < 33) {
            return true;
        }
        return checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS)
                == android.content.pm.PackageManager.PERMISSION_GRANTED;
    }

    /**
     * 打开应用就请求通知权限。
     *
     * 配对码要在通知栏里输入，没有通知就只能退回手动填端口 + 码。
     * 只自动弹一次：拒绝或弹过就不再打扰，点配对按钮时再按需请求。
     */
    private void requestNotifPermissionOnLaunch() {
        if (Build.VERSION.SDK_INT < 33) {
            addLog("[notif] 无需通知权限（sdk=" + Build.VERSION.SDK_INT + "）");
            return;
        }
        if (notifPermissionGranted()) {
            getSharedPreferences("timer", MODE_PRIVATE).edit()
                    .putBoolean(PREF_NOTIF_GRANTED, true).apply();
            addLog("[notif] 通知权限已授予：配对码可直接在通知栏输入");
            return;
        }
        if (notifRequestInFlight) {
            addLog("[notif] 通知权限请求已在途中，跳过重复弹窗");
            return;
        }
        /*
         * 每次打开应用都主动要一次，不再用持久化标记压住。
         * 配对码必须落在通知栏才顺手；用户上次拒绝过也要再给一次机会。
         */
        notifRequestInFlight = true;
        addLog("[notif] 打开应用自动请求 POST_NOTIFICATIONS（配对码在通知栏输入）");
        requestPermissions(new String[]{android.Manifest.permission.POST_NOTIFICATIONS},
                REQ_NOTIF_LAUNCH);
    }

    private static final String PREF_NOTIF_ASKED = "notif_asked";
    /** 上次提权总耗时（ms），供“临时 Root 成功”页在重启后也显示用时。 */
    private static final String PREF_LAST_ROOT_MS = "last_root_ms";
    private static final String PREF_NOTIF_GRANTED = "notif_granted";
    private static final int REQ_NOTIF_LAUNCH = 0x0A12;
    /** 打开系统设置时的 requestCode；回来时靠它判断"刚从设置页回来"。 */
    private static final int REQ_GUIDE = 0x0A13;
    private boolean guideBackPending;
    private String guideBackLevel = "";
    private long guideJumpAt;

    /**
     * 跳系统设置后本应用无法高亮系统页里的任何控件（跨应用、无无障碍权限），
     * 能做的 Shizuku 式引导只有两块：①跳转前在本应用内高亮"下一步点哪里"；
     * ②用户回到本应用时弹一次分步引导。这里做第 ② 块。
     */
    private void showInAppGuidePanel(String level) {
        String steps;
        if ("wireless".equals(level)) {
            steps = "1. 打开页面顶部的「无线调试」开关\n"
                    + "2. 点「使用配对码配对设备」\n"
                    + "3. 下拉通知栏，在「TimerRoot 配对」通知里输入 6 位码";
        } else if ("devfragment".equals(level) || "developer".equals(level)) {
            steps = "1. 在开发者选项里向下滑到「调试」分组\n"
                    + "2. 点「无线调试」这一行 → 打开开关\n"
                    + "3. 进入无线调试详情页 → 点「使用配对码配对设备」\n"
                    + "4. 下拉通知栏输入 6 位码";
        } else if ("settings".equals(level)) {
            steps = "1. 系统与更新 › 开发者选项（旧版在「其他设置」）\n"
                    + "2. 下滑到「调试」→ 点「无线调试」→ 打开开关\n"
                    + "3. 进详情页 → 「使用配对码配对设备」\n"
                    + "4. 下拉通知栏输入 6 位码";
        } else {
            steps = "1. 设置 › 系统与更新 › 开发者选项\n"
                    + "2. 下滑到「调试」→「无线调试」→ 打开\n"
                    + "3. 「使用配对码配对设备」→ 下拉通知栏输入 6 位码";
        }
        addLog("[adb] guide panel shown for level=" + level + "（系统页内无法高亮，改为应用内引导）");
        ui.post(() -> {
            if (isFinishing()) {
                return;
            }
            new AlertDialog.Builder(this)
                    .setTitle("无线调试在哪")
                    .setMessage(steps + "\n\n找不到「无线调试」请连接 Wi-Fi；"
                            + "开发者选项没打开的话，去「关于本机 › 版本信息」连点版本号 7 次。")
                    .setPositiveButton("再跳一次", (d, w) -> {
                        String lvl = openDeveloperOptions();
                        addLog("[adb] guide retry -> " + lvl);
                    })
                    .setNegativeButton("开好了", (d, w) -> refreshAdbStatus())
                    .show();
        });
    }

    private void showAdbPairDialog() {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(20), dp(8), dp(20), 0);

        final EditText pairPort = new EditText(this);
        pairPort.setHint("配对端口（配对弹窗里的）");
        pairPort.setInputType(android.text.InputType.TYPE_CLASS_NUMBER);
        pairPort.setSingleLine(true);
        pairPort.setFilters(new InputFilter[]{new InputFilter.LengthFilter(5)});
        pairPort.setText(getSharedPreferences("timer", MODE_PRIVATE)
                .getString("adb_pair_port", ""));
        box.addView(pairPort);

        final EditText code = new EditText(this);
        code.setHint("6 位配对码");
        code.setInputType(android.text.InputType.TYPE_CLASS_NUMBER);
        code.setSingleLine(true);
        code.setFilters(new InputFilter[]{new InputFilter.LengthFilter(6)});
        box.addView(code);

        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle("ADB 无线调试配对")
                .setMessage("只填配对弹窗里的端口；无线调试连接端口会自动发现。")
                .setView(box)
                .setPositiveButton("配对并连接", null)
                .setNegativeButton("取消", null)
                .create();
        dialog.setOnShowListener(d -> dialog.getButton(AlertDialog.BUTTON_POSITIVE)
                .setOnClickListener(v -> {
                    String pp = pairPort.getText().toString().trim();
                    String cc = code.getText().toString().trim();
                    if (!validPairPort(pp)) {
                        pairPort.setError("输入 1 到 65535 之间的端口");
                        pairPort.requestFocus();
                        return;
                    }
                    if (!cc.matches("[0-9]{6}")) {
                        code.setError("配对码必须是 6 位数字");
                        code.requestFocus();
                        return;
                    }
                    getSharedPreferences("timer", MODE_PRIVATE).edit()
                            .putString("adb_pair_port", pp).apply();
                    dialog.dismiss();
                    doAdbPair(pp, cc);
                }));
        dialog.show();
    }

    private boolean validPairPort(String value) {
        try {
            int port = Integer.parseInt(value);
            return port >= 1 && port <= 65535;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private void doAdbPair(String pairPort, String code) {
        final int pp;
        try {
            pp = Integer.parseInt(pairPort);
        } catch (Throwable t) {
            toast("端口填数字");
            return;
        }
        if (pp < 1 || pp > 65535) {
            toast("端口得在 1-65535 之间");
            return;
        }
        if (code == null || !code.matches("[0-9]{6}")) {
            toast("配对码 6 位数字");
            return;
        }
        adbPairingPending = true;
        refreshAdbStatus();
        addLog("[adb] 开始配对：端口 " + pp);
        new Thread(() -> {
            try {
                AdbLink link = AdbLink.get(this);
                String pair = link.doPair(pp, code);
                addLog("[adb] " + pair);
                if (pair.startsWith("配对成功")) {
                    // Pair completion already has a live TLS endpoint watcher; dial it now.
                    String connection = link.fastConnect(4000);
                    addLog("[adb] " + connection);
                    if (link.shellReady()) {
                        ui.post(() -> {
                            showTab(0);
                            refreshAdbStatus();
                        });
                    }
                }
            } catch (Throwable t) {
                addLog("[adb] 配对异常：" + t);
            } finally {
                adbPairingPending = false;
                refreshAdbStatus();
            }
        }).start();
    }

    private void refreshAdbStatus() {
        if (adbStatus == null) {
            return;
        }
        if (!adbMode()) {
            final int generation = adbStatusGeneration.incrementAndGet();
            adbReadyCache = false;
            adbLastSuccessfulProbeAt = 0;
            clearAdbRuntimeState();
            ui.post(() -> {
                if (generation != adbStatusGeneration.get() || adbStatus == null) {
                    return;
                }
                if (adbWirelessHintActive) {
                    adbWirelessHintActive = false;
                    clearWirelessDebuggingGuideHighlight();
                }
                adbStatus.setText("\u5f53\u524d\u662f Shizuku \u6a21\u5f0f");
                updateAdbActionStates();
                applyDetails();
            });
            return;
        }
        long lastOk = adbLastSuccessfulProbeAt;
        long cacheAgeMs = SystemClock.elapsedRealtime() - lastOk;
        if (adbReadyCache && lastOk > 0 && cacheAgeMs >= 0 && cacheAgeMs < 750) {
            addLog("[adb][timing] status_probe cached=1 age_s="
                    + String.format(Locale.US, "%.2f", cacheAgeMs / 1000.0));
            return;
        }
        if (!adbStatusProbeInFlight.compareAndSet(false, true)) {
            // 多个生命周期/返回设置页回调合并成一次后续探测，不并行争用同一 TLS 链路。
            adbStatusProbeRerunRequested.set(true);
            addLog("[adb][timing] status_probe coalesced=in_flight");
            return;
        }
        final int generation = adbStatusGeneration.incrementAndGet();
        adbReadyCache = false;
        ui.post(() -> {
            if (generation == adbStatusGeneration.get() && adbMode() && adbStatus != null) {
                if (!adbWirelessHintActive) {
                    adbStatus.setText(adbPairingPending
                            ? "\u7b49\u5f85\u914d\u5bf9\u7801\u5e76\u8fde\u63a5..."
                            : "\u68c0\u67e5\u65e0\u7ebf\u8c03\u8bd5\u8fde\u63a5...");
                }
                updateAdbActionStates();
                applyDetails();
            }
        });
        new Thread(() -> {
            boolean ok;
            long probeT0 = SystemClock.elapsedRealtime();
            try {
                AdbLink link = AdbLink.get(this);
                // 无线调试开关刚变为开启时直接启动 mDNS/TLS，即使尚无成功端点缓存；
                // 常规轮询仍只为已配对设备重连，避免启动时无意义地等 mDNS。
                boolean connectRequested = adbImmediateConnectRequested.getAndSet(false);
                boolean pairedOnce = PairingReceiver.hasPairedOnce(this);
                boolean wirelessEnabled = readWirelessDebuggingEnabled() != 0;
                if (!link.ready() && pairedOnce
                        && (connectRequested || (wirelessEnabled
                        && AdbLink.hasCachedEndpoint(this)))) {
                    String conn = link.fastConnect(4000);
                    addLog("[adb] status probe: " + conn);
                }
                ok = link.shellReady();
            } catch (Throwable t) {
                ok = false;
                addLog("[adb] shellReady probe failed: " + t);
            }
            addLog("[adb][timing] status_probe elapsed_s="
                    + String.format(Locale.US, "%.2f",
                    (SystemClock.elapsedRealtime() - probeT0) / 1000.0) + " ok=" + ok);
            final boolean f = ok;
            ui.post(() -> {
                try {
                    if (generation != adbStatusGeneration.get() || !adbMode() || adbStatus == null) {
                        return;
                    }
                    adbReadyCache = f;
                    adbLastSuccessfulProbeAt = f ? SystemClock.elapsedRealtime() : 0;
                    if (!f) {
                        clearAdbRuntimeState();
                    }
                    if (f) {
                        adbPairingPending = false;
                        PairingNotification.cancel(this);
                    }
                    if (f && adbWirelessHintActive) {
                        adbWirelessHintActive = false;
                        clearWirelessDebuggingGuideHighlight();
                    }
                    if (!adbWirelessHintActive) {
                        adbStatus.setText(f ? "\u5df2\u8fde\u63a5 \u00b7 \u65e0\u7ebf\u8c03\u8bd5 \u53ef\u7528"
                                : (adbPairingPending
                                ? "\u7b49\u5f85\u914d\u5bf9\u7801\u5e76\u8fde\u63a5..."
                                : "\u672a\u8fde\u63a5\uff08\u5148\u914d\u5bf9\u5e76\u8fde\u63a5\uff09"));
                    }
                    updateAdbActionStates();
                    applyDetails();
                    if (f) {
                        refreshAdbRootState();
                        // startPrewarmIfPossible 自身带 prewarmStarted / adbPrepared 去重，
                        // 已经预准备过的不会再跑一次 prepare。
                        startPrewarmIfPossible();
                        /*
                         * 连接一成立就回主界面。
                         *
                         * 用户被引导跳到系统设置里开无线调试 / 点配对，开完人还停在
                         * 设置页；只要探测到 shell 可用，立刻把 App 拉回前台并切到
                         * 首页（showTab(0)），不给用户自己按返回的机会。
                         *
                         * 只在「第一次连上」时做一次：用 adbReturnedToApp 去重，
                         * 否则 refreshAdbStatus 每次轮询成功都会把用户从别的页面拽回来。
                         */
                        if (!adbReturnedToApp && PairingReceiver.hasPairedOnce(this)) {
                            adbReturnedToApp = true;
                            returnToAppHome();
                        }
                    }
                } finally {
                    adbStatusProbeInFlight.set(false);
                    if (adbStatusProbeRerunRequested.getAndSet(false)) {
                        refreshAdbStatus();
                    }
                }
            });
        }, "TimerRoot-AdbStatus").start();
    }

    /**
     * 把 App 拉回前台并切到首页。
     *
     * 用户在系统设置页时，本 Activity 通常还在栈里（onStop 而非 onDestroy），
     * 用 REORDER_TO_FRONT 直接提上来，不会重建也不会丢状态。
     * 如果 Activity 已被回收，这个 Intent 会正常新建一个。
     */
    private void returnToAppHome() {
        try {
            showTab(0);
            Intent intent = new Intent(this, MainActivity.class);
            intent.addFlags(Intent.FLAG_ACTIVITY_REORDER_TO_FRONT | Intent.FLAG_ACTIVITY_SINGLE_TOP);
            startActivity(intent);
            addLog("[adb] 无线调试已连上，已切回主界面");
        } catch (Throwable t) {
            addLog("[adb] 切回主界面失败：" + t);
        }
    }

    // ---- 临时 root 成功界面 ----

    private void showTempRootSuccessOnce() {
        if (rootSuccessShown) {
            return;
        }
        rootSuccessShown = true;
        showTempRootSuccess();
    }

    /**
     * root 已拿到且 KernelSU 已授权时，把进度卡切到「临时 root 成功」并常驻。
     * 这个状态只在本次开机内有效，重启后内核里的改动会散掉。
     */
    private void showTempRootSuccess() {
        Runnable show = () -> {
            if (rootProgressCard == null) {
                return;
            }
            long opMs = lastRootOperationElapsedMs > 0
                    ? lastRootOperationElapsedMs
                    : getSharedPreferences("timer", MODE_PRIVATE)
                    .getLong(PREF_LAST_ROOT_MS, 0);
            /* 收尾前就触发时还没有总耗时：用当前已跑时间，避免显示 "-"。 */
            if (opMs <= 0 && rootOperationRunning && rootProgressStartedAt > 0) {
                opMs = Math.max(0, SystemClock.elapsedRealtime() - rootProgressStartedAt);
            }
            rootProgressCard.setVisibility(View.VISIBLE);
            rootProgressStage.setText("临时 Root 成功");
            rootProgressPercentText.setText("100%");
            rootProgressBar.setIndeterminate(false);
            rootProgressBar.setProgress(100);
            rootProgressBar.setProgressTintList(
                    android.content.res.ColorStateList.valueOf(colorGreen));
            rootProgressElapsed.setText(opMs > 0
                    ? "耗时：" + String.format(Locale.US, "%.2f s", opMs / 1000.0)
                    + " · 本次开机有效"
                    : "本次开机有效 · 重启后失效");
            ui.removeCallbacks(rootProgressDismiss);
            addLog("[root] 临时 Root 成功界面已加载 · 耗时：" + (opMs > 0
                    ? String.format(Locale.US, "%.2f s", opMs / 1000.0) : "-")
                    + " · 仅本次开机有效");
        };
        if (Looper.myLooper() == Looper.getMainLooper()) {
            show.run();
        } else {
            ui.post(show);
        }
    }

    // ---- ADB shell 通道预热 ----

    /**
     * 无线调试刚连上时，第一条 shell 命令要付 stream 建立/授权的一次性成本。
     * 本次日志里 launch_exec 花了 4.01 s（正好等于 4 s 流超时），根因就在这。
     * 连接成功后在后台先打一条无害命令把通道焐热，用户点一键 root 时就不用等。
     */
    private void warmAdbChannel(String where) {
        if (!adbMode()) {
            return;
        }
        new Thread(() -> {
            long t0 = SystemClock.elapsedRealtime();
            try {
                AdbLink link = AdbLink.get(getApplicationContext());
                String rr = link.exec("echo __TR_WARM__", 2);
                addLog("[adb][timing] shell_warmup(" + where + ") elapsed_s="
                        + String.format(Locale.US, "%.2f",
                        (SystemClock.elapsedRealtime() - t0) / 1000.0)
                        + " ok=" + rr.contains("__TR_WARM__"));
            } catch (Throwable t) {
                addLog("[adb][timing] shell_warmup(" + where + ") failed: " + t);
            }
        }, "TimerRoot-AdbWarmup").start();
    }

    /**
     * ADB 断开时清运行态。
     *
     * 注意：**root 状态不在这里清**。root 是内核里真实存在的东西
     * （KSU 的 su + 这次开机注入的 cred），跟无线调试连没连毫无关系。
     * 以前这里把 rootOpen 置 false，导致用户关掉 ADB 再打开 App 就显示
     * “还没连 / 先完成 ADB 配对”，明明 su 还能用。
     *
     * 真正的 root 状态由 probeRootState() 在后台用 su -c id 探出来。
     * 这里只清「跟这次 ADB 会话绑定」的东西。
     */
    private void clearAdbRuntimeState() {
        adbPrepared = false;
        adbLastSuccessfulProbeAt = 0;
        adbAutoPrepared = false;
        ksud = "-";
        mgr = "auto";
        seccomp = "-";
        /* 断开后允许下一次连上时再自动切回主界面 */
        adbReturnedToApp = false;
        /* ADB 断了就探一次 su，root 还在的话把状态恢复回来 */
        probeRootState();
    }

    private void onAdbPairingFinished() {
        adbPairingPending = false;
        adbWirelessHintActive = false;
        clearWirelessDebuggingGuideHighlight();
        showTab(0);
        /*
         * 配对码刚验完：主动、立刻去连，并且先回主界面再让连接在后台跑。
         * 以前这里只 refreshAdbStatus 等轮询，用户还要在设置页里多停几秒。
         */
        adbReturnedToApp = true;
        adbImmediateConnectRequested.set(true);
        addLog("[adb] 配对完成：立即主动连接无线调试，并快速切回主界面");
        PairingNotification.cancel(this);
        returnToAppHome();
        // 配对刚完成，正好是预准备最值钱的时机：timer 先落地，点一键 root 就不用等部署。
        startPrewarmIfPossible();
        refreshAdbStatus();
    }

    private void updateAdbActionStates() {
        boolean enabled = adbMode() && adbReadyCache;
        setAdbActionEnabled(adbDropBtn, enabled);
    }

    private void refreshAdbRootState() {
        if (adbInfoLoading) {
            return;
        }
        adbInfoLoading = true;
        new Thread(() -> {
            String out;
            try {
                out = AdbFlow.info(this);
            } catch (Throwable t) {
                out = "ADB info failed: " + t;
            }
            final String result = out;
            ui.post(() -> {
                adbInfoLoading = false;
                if (!adbMode()) {
                    return;
                }
                parseInfo(result);
                applyDetails();
            });
        }).start();
    }

    private void maybeAutoPrepareAdb() {
        if (!adbMode() || !adbReadyCache || adbAutoPrepared || preparing || rootOperationRunning) {
            return;
        }
        prepareAdbInternal(true);
    }

    private static void setAdbActionEnabled(TextView view, boolean enabled) {
        if (view != null) {
            view.setEnabled(enabled);
            view.setAlpha(enabled ? 1f : 0.45f);
        }
    }

    private String describeManager() {
        if (mgr == null || mgr.isEmpty() || "auto".equals(mgr)) {
            return "自动（点一下可以手选）";
        }
        if (mgr.startsWith("manual:")) {
            return mgr.substring(7) + "（点一下换）";
        }
        if (mgr.startsWith("auto:")) {
            return mgr.substring(5) + "（点一下换）";
        }
        return mgr + "（点一下换）";
    }

    /** 列出设备上所有可用管理器，选一个写进覆盖文件。 */
    private void showManagerPicker() {
        if (adbMode() ? !adbReadyCache : service == null) {
            if (adbMode()) {
                toast("先把无线调试配对连上");
                return;
            }
            toast("连 Shizuku…");
            bindService();
            return;
        }
        new Thread(() -> {
            String raw;
            try {
                raw = adbMode() ? AdbFlow.ksuManagers(this) : service.ksuManagers();
            } catch (Throwable t) {
                raw = "";
                addLog("列管理器失败：" + t);
            }
            final String list = raw;
            ui.post(() -> {
                ArrayList<String> labels = new ArrayList<>();
                ArrayList<String> pkgs = new ArrayList<>();
                labels.add("自动识别（推荐）");
                pkgs.add("auto");
                for (String line : list.split("\n")) {
                    String s1 = line.trim();
                    if (s1.isEmpty()) {
                        continue;
                    }
                    String[] f = s1.split("\t");
                    if (f.length < 3) {
                        continue;
                    }
                    labels.add(f[0] + "   [" + f[2] + "]");
                    pkgs.add(f[0]);
                }
                if (labels.size() == 1) {
                    toast("没有发现带 libksud.so 的管理器");
                }
                new AlertDialog.Builder(this)
                        .setTitle("KernelSU 管理器")
                        .setItems(labels.toArray(new String[0]),
                                (d, which) -> applyManager(pkgs.get(which)))
                        .setNegativeButton("取消", null)
                        .show();
            });
        }).start();
    }

    private void applyManager(String pkg) {
        if (!adbMode() && service == null) {
            return;
        }
        toast("auto".equals(pkg) ? "恢复自动识别…" : "指定 " + pkg + "…");
        new Thread(() -> {
            try {
                final String r = adbMode()
                        ? AdbFlow.setKsuManager(this, pkg)
                        : service.setKsuManager(pkg);
                addLog(r);
                boolean success = "auto".equals(pkg)
                        ? r.startsWith("已恢复自动识别")
                        : r.startsWith("已指定 " + pkg + "\n");
                ui.post(() -> {
                    if (success) {
                        toast("auto".equals(pkg) ? "已恢复自动识别" : "已指定 " + pkg);
                    } else {
                        toast(r.split("\\n", 2)[0]);
                    }
                    refreshDetails();
                });
            } catch (Throwable t) {
                addLog("指定失败：" + t);
                ui.post(() -> toast("指定失败：" + t));
            }
        }).start();
    }

    private void prepare() {
        prepareInternal(false);
    }

    // ---- 启动预准备（打开应用就在后台部署 timer 与 conf） ----

    /**
     * 一进应用就尝试预准备。
     *
     * 前提：ADB 模式。连接走 mDNS 自动发现，ADB 密钥在 11.0+ 是持久化的，
     * 之前配对过就能直接连上，不需要再一轮配对。真正为了省掉的是「部署
     * timer + conf + 匹配 release」那段（准备阶段），root 和 ksud late-load
     * 仍然留给用户点按钮触发 —— 那一段会清后台、改内核状态，不能替他按下。
     */
    private void startPrewarmIfPossible() {
        if (prewarmStarted || prewarming || preparing || rootOperationRunning || !adbMode()
                || adbPrepared) {
            return;
        }
        if (readWirelessDebuggingEnabled() == 0) {
            setPrewarm("wait", "无线调试关闭：打开后自动预准备");
            return;
        }
        if (!PairingReceiver.hasPairedOnce(this)) {
            setPrewarm("wait", "首次配对完成后自动预准备");
            return;
        }
        // 没配对过就别去 mDNS 里干等（12:xx 日志 #12→#13 白等 7.7 s）。
        if (!AdbLink.hasCachedEndpoint(this)) {
            setPrewarm("wait", "尚未配对过无线调试：完成配对后会自动预准备");
            return;
        }
        prewarmStarted = true;
        prewarming = true;
        setPrewarm("running", "启动预准备：后台连接无线调试并部署 timer + conf");
        addLog("[prewarm] 启动预准备开始（ADB 模式，先探测连接）");
        final long t0 = SystemClock.elapsedRealtime();
        new Thread(() -> {
            try {
                AdbLink link = AdbLink.get(this);
                boolean ok = link.ready();
                long probeMs;
                if (!ok) {
                    /*
                     * 还连着就走 fastConnect 的缓存端点直连（~100 ms）；
                     * 立刻失败就说明端口变了，退到短 mDNS（2 s）而不是 6 s：
                     * 用户在配对流程里操作设置页时，长时间占着 WiFi 发现没意义，
                     * 下一次 refreshAdbStatus 的成功回调还会再触发一次预准备。
                     */
                    String conn = link.fastConnect(2000);
                    addLog("[prewarm] fast connect: " + conn);
                    ok = link.shellReady();
                } else {
                    ok = link.shellReady();
                }
                probeMs = SystemClock.elapsedRealtime() - t0;
                addLog("[prewarm][timing] connect_probe elapsed_s="
                        + String.format(Locale.US, "%.2f", probeMs / 1000.0) + " ok=" + ok);
                if (!ok) {
                    ui.post(() -> {
                        prewarming = false;
                        prewarmStarted = false;   // 允许连接成功后再试一次
                        setPrewarm("noauth", "启动预准备跳过：无线调试暂未连上（"
                                + String.format(Locale.US, "%.2f 秒", probeMs / 1000.0)
                                + "），连上后会自动预准备");
                    });
                    return;
                }
                ui.post(() -> {
                    adbReadyCache = true;
                    applyDetails();
                });
                if (preparing || rootOperationRunning) {
                    ui.post(() -> {
                        prewarming = false;
                        setPrewarm("skip", "启动预准备让位：正在执行准备或提权");
                    });
                    return;
                }
                preparing = true;
                adbAutoPrepared = true;
                final long prepT0 = SystemClock.elapsedRealtime();
                String result = AdbFlow.prepare(this, this::addLog);
                long prepMs = SystemClock.elapsedRealtime() - prepT0;
                boolean success = result.startsWith("准备完成：");
                addLog("[prewarm][timing] prepare elapsed_s="
                        + String.format(Locale.US, "%.2f", prepMs / 1000.0) + " ok=" + success);
                final boolean okResult = success;
                final String first = result.split("\\n")[0];
                ui.post(() -> {
                    prewarming = false;
                    preparing = false;
                    adbPrepared = okResult;
                    setPrewarm(okResult ? "done" : "failed",
                            okResult
                                    ? "启动预准备完成 · 用时 "
                                    + String.format(Locale.US, "%.2f 秒", prepMs / 1000.0)
                                    + " · 点一键 root 直接复用"
                                    : "启动预准备失败（"
                                    + String.format(Locale.US, "%.2f 秒", prepMs / 1000.0)
                                    + "）：" + first);
                    applyDetails();
                });
            } catch (Throwable t) {
                addLog("[prewarm] 异常：" + t);
                ui.post(() -> {
                    prewarming = false;
                    preparing = false;
                    setPrewarm("failed", "启动预准备异常：" + t.getClass().getSimpleName());
                    applyDetails();
                });
            }
        }, "TimerRoot-Prewarm").start();
    }

    private static boolean prewarmKey(String state) {
        return "skip".equals(state) || "pending".equals(state);
    }

    private void setPrewarm(String state, String detail) {
        prewarmState = state;
        prewarmDetail = detail;
        if (statusPrewarm == null) {
            return;
        }
        statusPrewarm.setVisibility(prewarmKey(state) ? View.GONE : View.VISIBLE);
        String icon = "running".equals(state) ? "⏳ " : "done".equals(state) ? "✅ " : "⚠ ";
        statusPrewarm.setText(icon + detail);
        statusPrewarm.setTextColor("done".equals(state) ? colorGreen
                : "running".equals(state) ? colorAmber : colorTextWeak);
        addLog("[prewarm] state=" + state + " · " + detail);
    }

    /** 自动或手动执行准备阶段；auto=true 时不弹 toast 打断。 */
    private void prepareInternal(boolean auto) {
        if (adbMode()) {
            prepareAdbInternal(auto);
            return;
        }
        if (preparing || rootOperationRunning) {
            addLog("准备正在进行，忽略这次触发");
            return;
        }
        if (!safePing()) {
            if (!auto) {
                new AlertDialog.Builder(this)
                        .setTitle("Shizuku 未启动")
                        .setMessage("去 Shizuku 里启动一下（无线调试或者 USB 都行），"
                                + "回来授权，这边会自动把 timer 和配置放好。")
                        .setPositiveButton("好", null)
                        .show();
            }
            return;
        }
        if (service == null) {
            bindService();
            if (!auto) {
                toast("连 Shizuku…");
            }
            return;
        }
        preparing = true;
        addLog(auto ? "已获得 Shizuku 授权，自动执行准备" : "手动准备…");
        applyDetails();
        if (!auto) {
            toast("在放了…");
        }
        new Thread(() -> {
            try {
                final String result = service.install(getPackageCodePath());
                addLog(result);
                ui.post(() -> {
                    preparing = false;
                    autoPrepared = true;
                    shizukuPrepared = !result.startsWith("安装失败")
                            && !result.contains("conf=none");
                    if (!auto) {
                        toast(result);
                    } else if (result.startsWith("安装失败") || result.contains("conf=none")) {
                        toast("没放成功，日志里有原因");
                    }
                    refreshDetails();
                });
            } catch (Throwable t) {
                addLog("准备失败：" + t);
                ui.post(() -> {
                    preparing = false;
                    autoPrepared = true;
                    shizukuPrepared = false;
                    toast("放不上去：" + t);
                });
            }
        }).start();
    }

    private void prepareAdbInternal(boolean auto) {
        if (prewarming) {
            addLog("启动预准备正在进行，忽略这次触发（会复用它的结果）");
            return;
        }
        if (preparing || rootOperationRunning) {
            addLog("ADB 准备正在进行，忽略这次触发");
            return;
        }
        if (!adbReadyCache) {
            if (!auto) {
                toast("先把无线调试配对连上");
            }
            return;
        }
        preparing = true;
        adbAutoPrepared = true;
        addLog(auto ? "无线调试连上了，自动放文件" : "手动放文件…");
        applyDetails();
        if (!auto) {
            toast("在放了…");
        }
        new Thread(() -> {
            String result = AdbFlow.prepare(this, this::addLog);
            addLog(result);
            boolean success = result.startsWith("准备完成：");
            ui.post(() -> {
                preparing = false;
                adbPrepared = success;
                if (!auto) {
                    toast(result.split("\\n")[0]);
                } else if (!success) {
                    toast("没放成功，日志里有原因");
                }
                applyDetails();
            });
        }).start();
    }

    /**
     * Shizuku 授权 + 用户服务连上之后自动跑一次准备。
     *
     * 只在本次进程里跑一次：失败也置位。install() 里含 am kill-all，每次都跑
     * 会把用户后台反复清掉，所以宁可让用户手动补一次，也不做无条件重试。
     */
    private void maybeAutoPrepare() {
        if (adbMode() || autoPrepared || preparing) {
            return;
        }
        if (!safePing()
                || safePermission() != android.content.pm.PackageManager.PERMISSION_GRANTED
                || service == null) {
            return;
        }
        prepareInternal(true);
    }

    /**
     * 手动清理 /data/local/tmp 下的临时残留。
     *
     * install() 入口已自动清一次，但那只在"准备"时生效；如果某个 timer.new
     * 属主是 root 或 SELinux 上下文不对，App 删不掉，需要用户主动触发并看到
     * 究竟是哪个文件名被挡住了。
     */
    private void cleanupTemp() {
        if (service == null) {
            toast("服务未连接，先点「开始提权」或「重新准备」");
            return;
        }
        new AlertDialog.Builder(this)
                .setTitle("清理临时文件？")
                .setMessage("/data/local/tmp 下的 timer.new、timer.new.<pid>、"
                        + "timer.<pid>.conf 会被删除。\n\n"
                        + "不会动 timer、timer.conf、运行日志和导入的 conf。")
                .setPositiveButton("清理", (d, w) -> {
                    try {
                        String r = service.cleanupTemp();
                        addLog("清理：" + r);
                        toast(r);
                    } catch (Throwable t) {
                        toast("清理失败：" + t);
                    }
                })
                .setNegativeButton("取消", null)
                .show();
    }

    private void toast(String text) {
        Toast.makeText(this, text, Toast.LENGTH_SHORT).show();
    }

    private void confirmShellOnly() {
        new AlertDialog.Builder(this)
                .setTitle("只拿一个 root shell？")
                .setMessage("跑一次 CVE-2026-98260，留一个 uid=0 的 shell 给你用。"
                        + "不装 KernelSU。\n\n"
                        + "挂起的话只能重启。跑的时候别动手机。")
                .setPositiveButton("跑", (d, w) -> runShellOnly())
                .setNegativeButton("算了", null)
                .show();
    }

    private void beginRootOperation(String stage) {
        rootOperationRunning = true;
        rootSuccessShown = false;
        rootProgressStartedAt = SystemClock.elapsedRealtime();
        rootProgressStageStartedAt = rootProgressStartedAt;
        rootProgressStageName = stage;
        rootProgressPercent = 2;
        rootProgressIndeterminate = false;
        rootProgressLines.clear();
        rootProgressStage.setText(stage);
        rootProgressBar.setIndeterminate(false);
        rootProgressBar.setProgress(rootProgressPercent);
        rootProgressPercentText.setText("2%");
        rootProgressElapsed.setText("\u8dd1\u7740\u5462…");
        rootProgressLog.setText("");
        rootProgressCard.setVisibility(View.VISIBLE);
        ui.removeCallbacks(rootProgressTicker);
        refreshRootProgressElapsed();
        ui.postDelayed(rootProgressTicker, 1000);
        addLog("[root] operation started: " + stage);
        addLog("[root][diag] sdk=" + Build.VERSION.SDK_INT
                + " release=" + Build.VERSION.RELEASE
                + " fingerprint=" + Build.FINGERPRINT
                + " abi=" + Build.SUPPORTED_ABIS[0]
                + " link=" + (adbMode() ? "adb" : "shizuku")
                + " adbPrepared=" + adbPrepared
                + " shizukuPrepared=" + shizukuPrepared
                + " adbConnected=" + adbReadyCache);
        applyDetails();
    }

    private void setRootProgress(String stage, int percent, boolean indeterminate) {
        Runnable update = () -> {
            if (rootProgressCard == null || rootProgressCard.getVisibility() != View.VISIBLE) {
                return;
            }
            rootProgressPercent = Math.max(rootProgressPercent, Math.min(100, percent));
            rootProgressIndeterminate = indeterminate;
            if (stage != null && !stage.equals(rootProgressStageName)) {
                long now = SystemClock.elapsedRealtime();
                long stageMs = Math.max(0, now - rootProgressStageStartedAt);
                addLog("[root][timing] stage=\"" + rootProgressStageName
                        + "\" elapsed_s=" + String.format(Locale.US, "%.2f", stageMs / 1000.0)
                        + " next=\"" + stage + "\"");
                rootProgressStageName = stage;
                rootProgressStageStartedAt = now;
            }
            if (stage != null) {
                rootProgressStage.setText(stage);
            }
            rootProgressBar.setIndeterminate(indeterminate);
            if (!indeterminate) {
                rootProgressBar.setProgress(rootProgressPercent);
            }
            if (rootProgressPercentText != null) {
                rootProgressPercentText.setText(rootProgressPercent + "%");
            }
            refreshRootProgressElapsed();
        };
        if (Looper.myLooper() == Looper.getMainLooper()) {
            update.run();
        } else {
            ui.post(update);
        }
    }

    private void rootProgressLog(String text) {
        if (text == null || text.trim().isEmpty()) {
            return;
        }
        addLog(text);
        Runnable update = () -> {
            if (rootProgressCard == null || rootProgressCard.getVisibility() != View.VISIBLE) {
                return;
            }
            long elapsed = Math.max(0, SystemClock.elapsedRealtime() - rootProgressStartedAt);
            String marker = String.format(Locale.US, "+%02d:%05.2fs ", elapsed / 60000,
                    (elapsed % 60000) / 1000.0);
            for (String raw : text.split("\n")) {
                String line = raw.trim();
                if (line.isEmpty()) {
                    continue;
                }
                if (line.length() > 220) {
                    line = line.substring(0, 217) + "...";
                }
                rootProgressLines.add(marker + line);
                while (rootProgressLines.size() > 60) {
                    rootProgressLines.remove(0);
                }
            }
            rootProgressLog.setText(String.join("\n", rootProgressLines));
            updateRootProgressFromLog(text);
        };
        if (Looper.myLooper() == Looper.getMainLooper()) {
            update.run();
        } else {
            ui.post(update);
        }
    }

    /**
     * 从日志推阶段和百分比。
     *
     * 权重按实测耗时：放文件几乎瞬间，真正吃时间的是漏洞本身（约 18 s），
     * 所以前几步只给到 30%，漏洞阶段占 30–90%，后面收尾很快。
     */
    private void updateRootProgressFromLog(String text) {
        String lower = text.toLowerCase(Locale.ROOT);
        if (lower.contains("准备内核执行漏洞") || lower.contains("部署 timer")) {
            setRootProgress("放 timer 和配置", 8, false);
        } else if (lower.contains("已就位") || lower.contains("reuse=1")) {
            setRootProgress("配置就位", 15, false);
        } else if (lower.contains("准备 kernelsu 管理器")) {
            setRootProgress("认一下 KernelSU 管理器", 20, false);
        } else if (lower.contains("清理后台") || lower.contains("后台清理已派发")) {
            setRootProgress("清一下后台", 25, false);
        } else if (lower.contains("已启动")) {
            setRootProgress("漏洞在跑", 30, false);
        } else if (lower.contains("plant1 target=")) {
            // 每命中一次 plant 推进一档，四步 plant 大约对应 35→85
            setRootProgress("拿内核页，第 " + Math.min(4, rootProgressPercent / 12) + " 轮", 35, false);
        } else if (lower.contains("free_seen")) {
            setRootProgress("等页释放", 45, false);
        } else if (lower.contains("fake cred armed") || lower.contains("cred writes landed")) {
            setRootProgress("伪造 cred 写好了", 65, false);
        } else if (lower.contains("woke uid=")) {
            setRootProgress("唤醒 root 子进程", 75, false);
        } else if (lower.contains("late-load") || lower.contains("ksud")) {
            setRootProgress("装 KernelSU 模块", 82, false);
        } else if (lower.contains("ksu_loaded")) {
            setRootProgress("模块已加载", 90, false);
        } else if (lower.contains("su") && (lower.contains("验证") || lower.contains("path_su"))) {
            setRootProgress("验证 su", 96, false);
        }
    }

    private static String formatDurationSeconds(long elapsedMs) {
        long minutes = elapsedMs / 60_000L;
        double seconds = (elapsedMs % 60_000L) / 1000.0;
        return String.format(Locale.US, "%02d:%05.2fs", minutes, seconds);
    }

    private void refreshRootProgressElapsed() {
        if (rootProgressElapsed == null) {
            return;
        }
        long elapsedMs = Math.max(0, SystemClock.elapsedRealtime() - rootProgressStartedAt);
        String elapsed = formatDurationSeconds(elapsedMs);
        String state = rootOperationRunning ? (rootProgressIndeterminate
                ? "\u5728\u8dd1 \u00b7 " + rootProgressPercent + "%" : "+\u4e00\u70b9 \u00b7 " + rootProgressPercent + "%")
                : "\u603b\u7528\u65f6";
        rootProgressElapsed.setText(state + " \u00b7 " + elapsed);
    }

    /**
     * 结账：打印耗时，然后过一会儿把进度卡收起来。
     *
     * 成功和失败都收，区别只在停留时间（成功 1.5 s，失败 4 s 留给人看原因），
     * 不再像以前那样一直占着页面。
     */
    private void finishRootOperation(boolean success) {
        Runnable finish = () -> {
            long elapsedMs = Math.max(0, SystemClock.elapsedRealtime() - rootProgressStartedAt);
            long stageMs = Math.max(0, SystemClock.elapsedRealtime() - rootProgressStageStartedAt);
            lastRootOperationElapsedMs = elapsedMs;
            getSharedPreferences("timer", MODE_PRIVATE).edit()
                    .putLong(PREF_LAST_ROOT_MS, elapsedMs).apply();
            rootOperationRunning = false;
            ui.removeCallbacks(rootProgressTicker);
            ui.removeCallbacks(rootProgressDismiss);
            rootProgressIndeterminate = false;
            if (rootProgressBar != null) {
                rootProgressBar.setIndeterminate(false);
            }
            if (rootProgressStage != null) {
                rootProgressStage.setText(success ? "\u7ed3\u675f" : "\u6ca1\u6210");
            }
            if (rootProgressPercentText != null) {
                rootProgressPercentText.setText(success ? "100%" : rootProgressPercent + "%");
            }
            if (rootProgressBar != null) {
                int end = success ? 100 : rootProgressPercent;
                rootProgressBar.setProgress(end);
                rootProgressBar.setProgressTintList(android.content.res.ColorStateList.valueOf(
                        success ? colorGreen : colorRed));
            }
            if (rootProgressElapsed != null) {
                rootProgressElapsed.setText("\u603b\u7528\u65f6 " + formatDurationSeconds(elapsedMs));
            }
            addLog("[root][timing] stage=\"" + rootProgressStageName
                    + "\" elapsed_s=" + String.format(Locale.US, "%.2f", stageMs / 1000.0)
                    + " result=finished");
            addLog("[root] operation finished elapsed_s="
                    + String.format(Locale.US, "%.2f", elapsedMs / 1000.0)
                    + " success=" + success
                    + " total=" + formatDurationSeconds(elapsedMs));
            applyDetails();
            if (success) {
                /* 成功不再 1.5 s 后收卡：直接切到「临时 root 成功」界面并留在页面上。 */
                rootSuccessShown = true;
                showTempRootSuccess();
            } else {
                ui.postDelayed(rootProgressDismiss, 4000);
            }
        };
        if (Looper.myLooper() == Looper.getMainLooper()) {
            finish.run();
        } else {
            ui.post(finish);
        }
    }

    /** 收尾用：默认按失败走（停留久一点）。 */
    private void finishRootOperation() {
        finishRootOperation(false);
    }

    /** 把进度卡折叠掉，并把进度条颜色还原成绿色，留给下次使用。 */
    private final Runnable rootProgressDismiss = () -> {
        if (rootProgressCard != null) {
            rootProgressCard.setVisibility(View.GONE);
        }
        rootProgressLines.clear();
        if (rootProgressLog != null) {
            rootProgressLog.setText("");
        }
        if (rootProgressBar != null) {
            rootProgressBar.setProgress(0);
            rootProgressBar.setProgressTintList(
                    android.content.res.ColorStateList.valueOf(colorGreen));
        }
        rootProgressPercent = 0;
        addLog("[root] progress card dismissed");
    };

    private void runShellOnly() {
        if (preparing || rootOperationRunning) {
            addLog("准备正在进行，暂不启动 root Shell");
            return;
        }
        if (adbMode()) {
            if (!adbReadyCache) {
                toast("先把无线调试配对连上");
                return;
            }
        beginRootOperation("准备内核执行漏洞");
            new Thread(() -> {
                String out = AdbFlow.openRoot(this, this::rootProgressLog, effectiveVivoMode(), adbPrepared);
                boolean ok = out.startsWith("已获得 root");
                if (ok) {
                    rootOpen = true;
                    adbPrepared = true;
                } else if (out.startsWith("未获得 root") || out.startsWith("打开 root Shell 失败")) {
                    rootOpen = false;
                }
                rootProgressLog(out);
                finishRootOperation(ok);
            }).start();
            return;
        }
        if (service == null) {
            addLog("请先绑定服务");
            return;
        }
        beginRootOperation("部署 timer、配置并启动 root Shell");
        setRootProgress("Shizuku 用户服务准备提权环境", 10, true);
        new Thread(() -> {
            try {
                if (shizukuPrepared) {
                    rootProgressLog("复用已准备的内核执行漏洞环境，跳过重复安装");
                } else {
                    String inst = service.install(getPackageCodePath());
                    rootProgressLog(inst);
                    if (inst.startsWith("安装失败") || inst.contains("conf=none")) {
                        rootProgressLog("准备未完成，不启动提权");
                        ui.post(() -> {
                            finishRootOperation();
                            toast(inst);
                            refreshDetails();
                        });
                        return;
                    }
                    shizukuPrepared = true;
                }
                setRootProgress("运行 timer 并等待 uid=0", 35, false);
                String out = service.openRoot();
                rootOpen = out.startsWith("已获得 root");
                rootProgressLog(out);
                finishRootOperation(rootOpen);
                if (rootOpen && !"active".equals(ksu)) {
                    // 备选路径：只提权。要走 KernelSU 直接点上面那个一键按钮，
                    // 它会自己再跑一次（fake cred），不需要这里的 shell。
                    rootProgressLog("已获得 root Shell —— 要 KernelSU 请点「一键 root + KernelSU」");
                }
            } catch (Throwable t) {
                rootProgressLog("提权失败：" + t);
                finishRootOperation();
            }
        }).start();
    }

    /**
     * 一键 root 入口：不再弹确认框，点了就跑。
     *
     * 之前每次都要先过一道「一键 root？」对话框，配对完本来就是要跑的，
     * 多这一下纯粹是浪费一次点击。现在直接进 runOneTap()。
     *
     * 保留的两道保护仍在 runOneTap 内部：
     *   - ksu 已 active 时再点 → verifySu()（复验 su，不重跑漏洞）
     *   - 两分钟内重复点击 → 忽略（防止重复 park）
     */
    private void confirmOneTap() {
        /*
         * 已经加载过就不要再跑一遍漏洞：fake cred 那次会把父进程 park 住，
         * 再跑只会多留一个僵尸，还得重启。这里改成"复验 su" —— 开机内随时能点。
         */
        if ("active".equals(ksu)) {
            verifySu();
            return;
        }
        runOneTap();
    }

    private long oneTapStartedAt;

    /** 单独复验 su，不碰内核 —— 已加载后想再确认一次时用。 */
    /**
     * 最近一次 su 验证的结果缓存（10 秒内复用）。
     *
     * 09:xx 的日志里 `#126 —— 快速验证 su ——` 和 `#130 —— 验证 su ——` 前后脚各跑一次，
     * 多一次 ADB 往返还多一段重复日志。刚验证过就直接用，不再打一遍。
     */
    private volatile long lastSuCheckedAt;
    private volatile boolean lastSuOk;

    private void verifySu() {
        long age = SystemClock.elapsedRealtime() - lastSuCheckedAt;
        if (lastSuCheckedAt > 0 && age < 10_000L) {
            addLog("—— 验证 su —— 复用 "
                    + String.format(Locale.US, "%.2f 秒", age / 1000.0)
                    + "前的结果（不重复跑 su）");
            ui.post(() -> {
                ksu = lastSuOk ? "active" : "unknown";
                applyDetails();
                toast(lastSuOk ? "su 可用（u:r:ksu:s0）" : "su 未通过验证，看日志");
            });
            return;
        }
        new Thread(() -> {
            String out = "";
            String via = "";
            /*
             * 先走 App 进程直接 su —— 这条路不依赖 ADB，也不依赖 Shizuku，
             * root 在就一定能跑到。以前无条件走 AdbFlow.suCheck，无线调试一断
             * 就报 “ADB 未连接”，明明 su 好好的。
             */
            try {
                String direct = runSuDirect("id");
                if (direct.contains("uid=0")) {
                    out = direct;
                    via = "[app>su] ";
                }
            } catch (Throwable ignored) {
            }
            /* App 直接 su 没拿到才回退到 ADB / Shizuku 通道 */
            if (out.isEmpty()) {
                try {
                    if (adbMode() && adbReadyCache) {
                        out = AdbFlow.suCheck(this);
                        via = "[adb] ";
                    } else if (service != null) {
                        out = service.suCheck();
                        via = "[shizuku] ";
                    } else {
                        out = "ADB 未连接，且 App 进程直接 su 也没拿到 uid=0";
                        via = "[none] ";
                    }
                } catch (Throwable t) {
                    out = "验证 su 失败：" + t;
                    via = "[err] ";
                }
            }
            addLog("—— 验证 su ——\n" + via + out.trim());
            final boolean ok = out.contains("u:r:ksu:s0");
            final boolean rooted = out.contains("uid=0");
            lastSuCheckedAt = SystemClock.elapsedRealtime();
            lastSuOk = ok;
            ui.post(() -> {
                ksu = ok ? "active" : "unknown";
                rootOpen = rooted;
                applyDetails();
                refreshSelinuxButton();
                toast(ok ? "su 可用（u:r:ksu:s0）"
                        : (rooted ? "su 可用（uid=0，但不在 ksu 域）" : "su 未通过验证，看日志"));
            });
        }).start();
    }

    private void runOneTap() {
        if (preparing || rootOperationRunning) {
            addLog("准备正在进行，暂不启动 KernelSU 流程");
            return;
        }
        if (!adbMode() && service == null) {
            addLog("请先绑定服务");
            return;
        }
        /*
         * 22:32 那次日志里出现了两条一模一样的流程（:27 和 :28）——
         * 重复点击会让两个 glk 进程各自 park，白白浪费一次开机。
         * 两分钟内直接忽略；但如果 ksu 已经 active，再点只是复验 su，不受这个限制。
         */
        if (!"active".equals(ksu) && System.currentTimeMillis() - oneTapStartedAt < 120_000L) {
            addLog("KernelSU 流程刚跑过，忽略这次点击（失败请先重启）");
            return;
        }
        oneTapStartedAt = System.currentTimeMillis();
        beginRootOperation("准备提权环境");
        setRootProgress("准备内核执行漏洞：部署 timer 与匹配配置", 8, false);
        if (adbMode()) {
            runAdbOneTap();
            return;
        }
        new Thread(() -> {
            try {
                // The fake stage re-execs the binary from /data/local/tmp; if
                // Prepare already completed, reuse its deployed files.
                if (shizukuPrepared) {
                    rootProgressLog("复用已准备的内核执行漏洞环境和 ksud，跳过重复安装");
                } else {
                    String inst = service.install(getPackageCodePath());
                    rootProgressLog(inst);
                    if (inst.startsWith("安装失败") || inst.contains("conf=none")) {
                        rootProgressLog("准备未完成，不加载 KernelSU");
                        finishRootOperation();
                        return;
                    }
                    shizukuPrepared = true;
                }
                setRootProgress("启动 fake cred 内核提权", 32, true);
                String first = service.runDetached("fake");
                rootProgressLog(first);
                // runDetached 只带回启动后的日志尾部；后续轮询也只取尾部，
                // 避免 Binder 每次传输整份原生日志。
                String seen = first;
                final long start = System.currentTimeMillis();
                boolean loaded = false;
                String failure = null;
                while (System.currentTimeMillis() - start < 90000) {
                    Thread.sleep(500);
                    String tail = service.readLogTail();
                    if (!tail.isEmpty() && !tail.equals(seen)) {
                        rootProgressLog(logDelta(seen, tail).trim());
                        seen = tail;
                    }
                    if (tail.contains("KSU_LOADED")) {
                        loaded = true;
                        break;
                    }
                    if (tail.contains("selinux write failed")) {
                        failure = "the selinux stage missed its race";
                        break;
                    }
                    if (tail.contains("parking without reap")) {
                        failure = "the exploit parked before loading ksud";
                        break;
                    }
                }
                if (!loaded && failure == null) {
                    failure = "timed out after 90s";
                }
                if (!loaded) {
                    // park 之后进程会一直挂着，先把 UI 日志 + 原生日志一起导出
                    rootProgressLog(service.exportLog(uiLogText()));
                }
                if (loaded) {
                    rootProgressLog("内核结果已确认，执行快速 su 验证");
                }
                /*
                 * 只追加 seen 之后的部分。原来这里直接 addLog(readLog())，
                 * 会把整个文件再贴一遍 —— 23:21 / 23:22 的日志里整段重复
                 * 就是这个（同一个 pid 出现两次全流程）。
                 */
                String rest = service.readLogTail();
                if (!rest.isEmpty() && !rest.equals(seen)) {
                    rootProgressLog(logDelta(seen, rest).trim());
                    seen = rest;
                }
                setRootProgress("验证 root 与 KernelSU 状态", 92, false);
                final String suOut = loaded ? service.suQuickCheck() : "";
                if (loaded) {
                    rootProgressLog("—— 验证 su ——\n" + suOut.trim());
                }
                final boolean ok = loaded;
                final boolean suOk = suOut.contains("u:r:ksu:s0");
                final String reason = failure;
                ui.post(() -> {
                    if (ok) {
                        // fake 那条跑通就说明 rootd 已经在监听，root 是确实拿到的
                        rootOpen = true;
                        applyDetails();
                        refreshDetails();
                        if (suOk) {
                            finishRootOperation(true);
                            showKsuReady();
                        } else {
                            finishRootOperation(false);
                            toast("模块装上了，但 su 还没通过验证，看日志");
                        }
                    } else {
                        finishRootOperation(false);
                        statusTitle.setText(R.string.status_failed);
                        statusTitle.setTextColor(colorRed);
                        statusSubtitle.setText(reason + "\u8bf7\u91cd\u542f\u4e00\u4e0b\u518d\u8bd5");
                        toast("\u6ca1\u6210\uff1a" + reason);
                        rootProgressLog("\u5931\u8d25\uff1a" + reason
                                + "\uff0c\u8fdb\u7a0b\u8fd8\u6302\u7740\uff0c\u91cd\u542f\u624d\u80fd\u6e05");
                    }
                });
            } catch (Throwable t) {
                rootProgressLog("\u51fa\u9519\u4e86\uff1a" + t);
                finishRootOperation(false);
            }
        }).start();
    }

    private void runAdbOneTap() {
        new Thread(() -> {
            String log = AdbFlow.oneTap(this, this::rootProgressLog, effectiveVivoMode(), adbPrepared);
            boolean prepOk = log.startsWith("PREPARED_OK\n");
            if (prepOk) {
                adbPrepared = true;
                adbAutoPrepared = true;
            }
            boolean loaded = log.contains("KSU_LOADED");
            setRootProgress("验证 root 与 KernelSU 状态", 92, false);
            /*
             * 看到 KSU_LOADED 就直接判 root 成功，不再同步等 su 验证。
             * su 验证挪到后台，只用于刷新详情，不阻塞收尾。
             */
            if (loaded) {
                rootOpen = true;
                ksu = "active";
                addLog("[root] KSU_LOADED 出现：直接判 root 成功，su 验证转后台");
                new Thread(() -> {
                    try {
                        String out = AdbFlow.suQuickCheck(getApplicationContext());
                        boolean ok = out.contains("u:r:ksu:s0");
                        lastSuCheckedAt = SystemClock.elapsedRealtime();
                        lastSuOk = ok;
                        addLog("[root] 后台 su 验证：" + (ok ? "通过" : "未通过")
                                + "\n" + out.trim());
                    } catch (Throwable t) {
                        addLog("[root] 后台 su 验证失败：" + t);
                    }
                }, "TimerRoot-SuVerify").start();
            }
            /*
             * parking without reap 是 fake 路线成功后的收尾（timer.c:3732），
             * 不能当失败判据：只有 KSU_LOADED 没出现时它才说明中途挂了。
             */
            final String failure = (!loaded && log.contains("EUID_FAIL"))
                    ? "fake cred 未生效（子进程没到 uid 0）"
                    : log.contains("KSU_MISSING")
                    ? "ksud/module missing"
                    : (!loaded && log.contains("parking without reap"))
                    ? "exploit parked before loading ksud"
                    : "ADB KernelSU flow did not complete";
            ui.post(() -> {
                if (!loaded) {
                    rootProgressLog(failure);
                }
                applyDetails();
                if (loaded) {
                    finishRootOperation(true);
                    showKsuReady();
                } else {
                    finishRootOperation(false);
                    statusTitle.setText(R.string.status_failed);
                    statusTitle.setTextColor(colorRed);
                    statusSubtitle.setText(failure + "\u8bf7\u91cd\u542f\u4e00\u4e0b\u518d\u8bd5");
                    toast("\u6ca1\u6210\uff1a" + failure);
                }
            });
        }).start();
    }

    /** 成功之后问一句：去管理器还是就放着。 */
    private void showKsuReady() {
        new AlertDialog.Builder(this)
                .setTitle("root 成功")
                .setMessage("su 现在是 u:r:ksu:s0，用时 "
                        + String.format(Locale.US, "%d.%01d 秒",
                        lastRootOperationElapsedMs / 1000,
                        (lastRootOperationElapsedMs % 1000) / 100)
                        + "。\n\n打开管理器给应用授权，模块和超级用户都在那里。"
                        + "这次开机有效，重启就没了。")
                .setPositiveButton("打开管理器", (d, w) -> openManager())
                .setNegativeButton("知道了", null)
                .show();
    }

    private void openManager() {
        String pkg = mgr == null ? "" : mgr.replaceFirst("^(auto|manual):", "");
        for (String cand : new String[]{pkg, "me.weishu.kernelsu", "me.weishu.kernelsu.next"}) {
            if (cand == null || cand.isEmpty()) {
                continue;
            }
            android.content.Intent i = getPackageManager().getLaunchIntentForPackage(cand);
            if (i != null) {
                startActivity(i);
                return;
            }
        }
        toast("没找到 KSU 管理器，先装一个");
    }

    /**
     * 停掉 root。
     *
     * 关的是 App 侧那条 shell 流；rootd 和 park 住的 timer 进程还在内核里挂着，
     * 这点在弹窗里说清楚，免得用户以为按一下就把系统还原了。
     */
    private void stopRoot() {
        new AlertDialog.Builder(this)
                .setTitle("停掉 root？")
                .setMessage("会关掉这条 root shell。后台挂着的进程还在，"
                        + "想彻底干净只能重启。")
                .setPositiveButton("停掉", (d, w) -> new Thread(() -> {
                    try {
                        String result = adbMode() ? AdbFlow.closeRoot() : service.closeRoot();
                        addLog(result);
                        rootClosed = true;
                        rootOpen = false;
                        if ("active".equals(ksu)) {
                            ksu = "unknown";
                        }
                        ui.post(() -> {
                            applyDetails();
                            toast("已停掉 root shell");
                        });
                    } catch (Throwable t) {
                        addLog("停掉失败：" + t);
                        ui.post(() -> toast("没停掉：" + t));
                    }
                }).start())
                .setNegativeButton("算了", null)
                .show();
    }

    /**
     * 在 App 自己的进程里直接跑一条 su 命令。
     *
     * 为什么需要这个：root 之后改 SELinux 不该再依赖无线调试。
     * KernelSU 的 su 是内核在 execve 里顶上去的，本 App 进程直接
     * fork 一个 /system/bin/su 就能拿到 uid=0，不需要 ADB shell 也不需要 Shizuku。
     *
     * 注意：UID 是 App 自己的（u0_aXXX），不是 shell(2000)，
     * 所以 KSU 会按包名授权 —— 第一次会弹授权框，之后走白名单。
     *
     * 返回 stdout+stderr 合并结果；执行失败返回空串。
     */
    private String runSuDirect(String cmd) {
        Process p = null;
        try {
            ProcessBuilder pb = new ProcessBuilder("/system/bin/su", "-c", cmd);
            pb.redirectErrorStream(true);
            p = pb.start();
            java.io.InputStream in = p.getInputStream();
            java.io.ByteArrayOutputStream bos = new java.io.ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            long deadline = System.currentTimeMillis() + 8000L;
            while (System.currentTimeMillis() < deadline) {
                int avail = in.available();
                if (avail > 0) {
                    int r = in.read(buf, 0, Math.min(avail, buf.length));
                    if (r > 0) {
                        bos.write(buf, 0, r);
                    }
                } else if (!p.isAlive()) {
                    break;
                } else {
                    Thread.sleep(20);
                }
            }
            return new String(bos.toByteArray(), "UTF-8").trim();
        } catch (Throwable t) {
            return "";
        } finally {
            if (p != null) {
                try {
                    p.destroy();
                } catch (Throwable ignored) {
                }
            }
        }
    }

    /**
     * 读当前 SELinux 状态并刷新那个开关按钮的文案。
     *
     * 判据只看 root：root 之后走的是 /system/bin/su 或 rootd.sock，
     * 两者都不依赖无线调试那条 ADB 连接。之前要求 adbReadyCache 是错的 ——
     * 用户拿完 root 常常断开 ADB，此时改 SELinux 完全不需要重连。
     */
    private void refreshSelinuxButton() {
        if (selinuxBtn == null) {
            return;
        }
        boolean canUse = rootOpen;
        selinuxBtn.setAlpha(canUse ? 1f : 0.45f);
        selinuxBtn.setText(selinuxPermissive
                ? R.string.action_selinux_on : R.string.action_selinux);
        if (selinuxHint != null) {
            selinuxHint.setText(canUse
                    ? R.string.action_selinux_hint
                    : R.string.action_selinux_needroot);
        }
    }

    /**
     * 点一下切换 SELinux 宽容 / 强制。
     *
     * 通道顺序：App 进程直接 su（不需要 ADB） → AdbFlow（ADB/rootd 兜底）。
     * 前一条命中就不用碰 ADB，断网、断无线调试都能改。
     */
    private void toggleSelinux() {
        if (!rootOpen) {
            toast("先跑一次一键 root");
            return;
        }
        final boolean target = !selinuxPermissive;
        final String arg = target ? "0" : "1";
        final String want = target ? "Permissive" : "Enforcing";
        selinuxBtn.setEnabled(false);
        selinuxBtn.setAlpha(0.6f);
        new Thread(() -> {
            StringBuilder sb = new StringBuilder();
            boolean ok = false;

            /* ① 直接 su 写 sysfs —— 不依赖 ADB */
            String w1 = runSuDirect("echo " + arg + " > /sys/fs/selinux/enforce 2>&1; "
                    + "cat /sys/fs/selinux/enforce");
            sb.append("[app>su>sysfs] ").append(w1).append('\n');
            if (w1.contains(want.equals("Permissive") ? "0" : "1")) {
                ok = true;
            }

            /* ② 直接 su setenforce */
            if (!ok) {
                String w2 = runSuDirect("setenforce " + arg + " 2>&1; "
                        + "cat /sys/fs/selinux/enforce");
                sb.append("[app>su>setenforce] ").append(w2).append('\n');
                if (w2.contains(want.equals("Permissive") ? "0" : "1")) {
                    ok = true;
                }
            }

            /* ③ 回退到 AdbFlow（ADB shell / rootd） */
            if (!ok) {
                String r3 = AdbFlow.setSelinuxPermissive(this, target);
                sb.append(r3).append('\n');
                if (r3.contains("结果：" + want)) {
                    ok = true;
                }
            }

            /*
             * 最后确认真实状态。
             * 部分 ROM 上 App 进程的 su 无输出（KSU 只授权了 shell 域），
             * 只读 /sys/fs/selinux/enforce 会拿到空串并误报“读不到”。
             * 这里 getenforce / sysfs / status 三条都试，仍读不到才按已下发计。
             */
            String finalState = readSelinuxState();
            if ("Permissive".equals(finalState)) {
                if (want.equals("Permissive")) {
                    ok = true;
                }
            } else if ("Enforcing".equals(finalState)) {
                if (want.equals("Enforcing")) {
                    ok = true;
                }
            }
            if (finalState == null || finalState.isEmpty()) {
                finalState = target ? "Permissive" : "Enforcing";
                sb.append("结果：").append(finalState).append("（状态读不到，按已下发计）");
            } else {
                sb.append("结果：").append(finalState);
            }

            final boolean success = ok;
            addLog("[selinux] set " + arg + "\n" + sb);
            if (success) {
                selinuxPermissive = target;
            }
            ui.post(() -> {
                selinuxBtn.setEnabled(true);
                if (success) {
                    toast(target ? "SELinux：宽容" : "SELinux：强制");
                } else {
                    toast("SELinux 未生效 · 看日志");
                }
                refreshSelinuxButton();
                applyDetails();
            });
        }).start();
    }

    /** 读 SELinux 状态：getenforce → sysfs → status，返回 Permissive / Enforcing / 空串。 */
    private String readSelinuxState() {
        String[] cmds = {
                "getenforce",
                "cat /sys/fs/selinux/enforce",
                "cat /sys/fs/selinux/status"
        };
        for (String c : cmds) {
            String o = runSuDirect(c);
            if (o == null || o.isEmpty()) {
                continue;
            }
            String l = o.toLowerCase(Locale.ROOT);
            if (l.contains("permissive")) {
                return "Permissive";
            }
            if (l.contains("enforcing")) {
                return "Enforcing";
            }
            for (String tok : l.split("\\s+")) {
                if ("0".equals(tok)) {
                    return "Permissive";
                }
                if ("1".equals(tok)) {
                    return "Enforcing";
                }
            }
        }
        return "";
    }

    private void reboot() {        new AlertDialog.Builder(this)
                .setTitle("重启设备？")
                .setMessage("这是清理挂起（park）进程的唯一办法。")
                .setPositiveButton("重启", (d, w) -> {
                    if (!adbMode() && service == null) {
                        toast("先连上 Shizuku 再说");
                        return;
                    }
                    new Thread(() -> {
                        try {
                            final String result = adbMode()
                                    ? AdbFlow.exec(this, "/system/bin/svc power reboot")
                                    : service.rebootDevice();
                            ui.post(() -> toast(result));
                        } catch (Throwable t) {
                            ui.post(() -> toast("reboot failed: " + t));
                        }
                    }).start();
                })
                .setNegativeButton("取消", null)
                .show();
    }

    private void run(String label, String args) {
        if (!adbMode() && service == null) {
            addLog("请先绑定服务");
            return;
        }
        new Thread(() -> {
            try {
                String out = adbMode() ? AdbFlow.run(this, args) : service.run(args);
                addLog("[" + label + "]\n" + out);
            } catch (Throwable t) {
                addLog("[" + label + "] failed: " + t);
            }
        }).start();
    }

    // ------------------------------------------------------------ plumbing

    private void bindService() {
        try {
            // bindUserService() throws SecurityException while the permission
            // is still denied; ask for it instead of logging a failure.
            if (safePermission() != android.content.pm.PackageManager.PERMISSION_GRANTED) {
                Shizuku.requestPermission(REQUEST_CODE);
                addLog("已请求权限，授权后会自动连接");
                return;
            }
            Shizuku.bindUserService(serviceArgs(), connection);
            addLog("正在连接用户服务…");
        } catch (Throwable t) {
            addLog("绑定失败：" + t);
        }
    }

    private Shizuku.UserServiceArgs serviceArgs() {
        return new Shizuku.UserServiceArgs(
                new ComponentName(getPackageName(), UserService.class.getName()))
                .daemon(false)
                .processNameSuffix("timer")
                .debuggable(false)
                /*
                 * 每次改 IUserService 都要 +1：Shizuku 只按这个数字判断能不能复用
                 * 已经跑着的用户服务进程，数字不变就会拿到旧进程的 binder，
                 * 新加的 AIDL 方法在旧进程里不存在（表现为 unknown transaction）。
                 * 7 -> 8：importConf
                 * 8 -> 9：ksuManagers / setKsuManager
                 * 9 -> 10：内建 su 的验证方式（不再看 /system/bin/su 是否存在）
                 * 10 -> 11：setVivoMode（vivo 收尾开关）
                 * 11 -> 12：writeConf 先删再写（修 timer.conf EACCES）
                 * 12 -> 13：内置 6.1.157（X7U ColorOS 17）conf
                 * 13 -> 14：快速 su 验证 + 日志尾部轮询
                 */
                .version(14);
    }

    /** 当前 UI 上的全部日志（导出和复制都用它）。 */
    private String uiLogText() {
        String text = logText == null ? "" : logText.getText().toString();
        // Binder 事务上限 1 MB，留一半余量
        return text.length() > 512 * 1024 ? text.substring(text.length() - 512 * 1024) : text;
    }

    /** 从两次日志尾部读取结果中只取新增部分，避免重复刷屏和 Binder 传输。 */
    private static String logDelta(String previous, String current) {
        if (current == null || current.isEmpty()) {
            return "";
        }
        if (previous == null || previous.isEmpty()) {
            return current;
        }
        if (current.startsWith(previous)) {
            return current.substring(previous.length());
        }
        int probeLength = Math.min(previous.length(), 4 * 1024);
        String suffix = previous.substring(previous.length() - probeLength);
        int offset = current.indexOf(suffix);
        if (offset >= 0) {
            return current.substring(offset + probeLength);
        }
        return current;
    }

    private void exportLog() {
        if (!adbMode() && service == null) {
            toast("先连上 Shizuku 再说");
            return;
        }
        final String text = uiLogText();
        new Thread(() -> {
            try {
                String r = adbMode() ? AdbFlow.exportLog(this) : service.exportLog(text);
                addLog(r);
                ui.post(() -> toast(r));
            } catch (Throwable t) {
                addLog("导出失败：" + t);
            }
        }).start();
    }

    private void copyLog() {
        try {
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm != null) {
                cm.setPrimaryClip(ClipData.newPlainText("TimerRoot", uiLogText()));
                addLog("log copied");
            }
        } catch (Throwable t) {
            addLog("copy failed: " + t);
        }
    }

    private void addLog(String text) {
        if (text == null) {
            text = "<null>";
        }
        final long eventUptime = SystemClock.elapsedRealtime();
        final String stamp = clock.format(new Date());
        final String thread = Thread.currentThread().getName();
        final String[] lines = text.split("\n", -1);
        StringBuilder sb = new StringBuilder(Math.max(64, text.length() + lines.length * 48));
        for (int i = 0; i < lines.length; i++) {
            if (i == lines.length - 1 && lines[i].isEmpty()) {
                continue;
            }
            long seq = logSequence.incrementAndGet();
            String line = String.format(Locale.US, "%s +%.2fs #%d [%s] %s\n",
                    stamp, eventUptime / 1000.0, seq, thread, lines[i]);
            sb.append(line);
        }
        final String formatted = sb.toString();
        if (formatted.isEmpty()) {
            return;
        }
        // 高频日志转到单线程队列，调用线程不再同步等待 logcat；队列保持事件顺序。
        logcatWriter.execute(() -> {
            for (String line : formatted.split("\\n")) {
                if (!line.isEmpty()) {
                    Log.i(TAG, line);
                }
            }
        });
        boolean scheduleFlush = false;
        synchronized (uiLogLock) {
            pendingUiLog.append(formatted);
            if (!uiLogFlushQueued) {
                uiLogFlushQueued = true;
                scheduleFlush = true;
            }
        }
        if (scheduleFlush) {
            ui.postDelayed(this::flushLogUi, 50);
        }
    }

    private void flushLogUi() {
        final String batch;
        synchronized (uiLogLock) {
            batch = pendingUiLog.toString();
            pendingUiLog.setLength(0);
            uiLogFlushQueued = false;
        }
        if (logText == null || batch.isEmpty()) {
            return;
        }
        logText.append(batch);
        int overflow = logText.length() - MAX_VISIBLE_LOG_CHARS;
        if (overflow > 0) {
            CharSequence current = logText.getText();
            int cut = Math.min(overflow, current.length());
            int newline = TextUtils.indexOf(current, '\n', cut);
            logText.setText("[较早日志可在 Android logcat 查看；此处保留最近日志]\n"
                    + current.subSequence(newline >= 0 ? newline + 1 : cut, current.length()));
        }
        if (autoScroll && logScroll != null) {
            logScroll.post(() -> logScroll.fullScroll(View.FOCUS_DOWN));
        }
    }
}
