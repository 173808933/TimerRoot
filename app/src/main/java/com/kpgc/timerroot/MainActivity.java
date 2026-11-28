package com.kpgc.timerroot;

import android.animation.ObjectAnimator;
import android.animation.ValueAnimator;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.content.res.Configuration;
import android.database.Cursor;
import android.graphics.Typeface;
import android.graphics.drawable.ColorDrawable;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.provider.OpenableColumns;
import android.util.Log;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.kpgc.timerroot.adb.AdbFlow;
import com.kpgc.timerroot.adb.AdbLink;
import com.kpgc.timerroot.adb.PairingNotification;
import com.kpgc.timerroot.adb.PairingReceiver;

import rikka.shizuku.Shizuku;

/**
 * Front end for CVE-2026-98260 (posix CPU timer UAF).
 *
 * The exploit cannot run in this process (an app is untrusted_app and cannot
 * read /sys/kernel/tracing), so it runs through a Shizuku user service that
 * Shizuku starts as the shell user (uid 2000, u:r:shell:s0).
 *
 * 界面：设备与配置卡 + 6 个可视化检查点 + 折叠原始日志 + 底部固定操作区。
 * 检查点完全由日志行推导，不改变任何提权流程。
 */
public class MainActivity extends Activity {

    private static final String TAG = "TimerRoot";
    private static final int REQUEST_CODE = 1001;
    private static final int REQ_CONF = 0x0C0F;
    private static final int REQ_IMG = 0x0C10;
    private static final int REQ_NOTIF = 0x0A11;

    private static final String PREF_VIVO = "vivo_mode";   // auto | on | off
    private static final String PREF_LINK = "link_mode";   // shizuku | adb

    // ---- 检查点状态 ----
    private static final int STAGE_COUNT = 6;
    private static final int ST_PENDING = 0;
    private static final int ST_ACTIVE = 1;
    private static final int ST_SUCCESS = 2;
    private static final int ST_RETRY = 3;
    private static final int ST_FAILED = 4;

    // ---- 日志关键字（timer 原生输出） ----
    private static final Pattern P_CONF_INSTALL =
            Pattern.compile("release=([^,\\s]+),\\s*conf=([^\\s(]+)");
    private static final Pattern P_CONF_IMPORT =
            Pattern.compile("^release\\s*=\\s*(\\S+)\\s*$");
    private static final Pattern P_PID = Pattern.compile("\\[\\+\\] pid=(\\d+)");
    private static final Pattern P_COUNT = Pattern.compile("count=(\\d+)");
    private static final Pattern P_SLIDE = Pattern.compile("slide=(0x[0-9a-fA-F]+)");
    private static final Pattern P_UID = Pattern.compile("child report uid=(\\d+)");
    private static final Pattern P_ATTEMPT = Pattern.compile("attempt[= ](\\d+)");
    private static final Pattern P_RC = Pattern.compile("\\[ksu\\] rc=(-?\\d+)");

    private final Handler ui = new Handler(Looper.getMainLooper());
    private final SimpleDateFormat clock = new SimpleDateFormat("HH:mm:ss", Locale.US);

    private IUserService service;
    private boolean bound;
    /** 准备阶段正在跑，防止自动+手动同时触发两次 install。 */
    private boolean preparing;
    /** 本次进程是否已经自动准备过（失败也置位，避免反复清后台）。 */
    private boolean autoPrepared;
    private boolean rootOpen;
    /** 提权进行中：主按钮变中止，次要操作禁用。 */
    private boolean running;
    private volatile boolean abortRequested;

    // ---- 检查点数据 ----
    private final int[] stageState = new int[STAGE_COUNT];
    private final int[] stageAttempts = new int[STAGE_COUNT];
    private final String[] stageDetail = new String[STAGE_COUNT];
    private final String[] stageHint = new String[STAGE_COUNT];
    private final StageRow[] stageRows = new StageRow[STAGE_COUNT];
    private int plantNoZombie;
    private int pulseIndex = -1;
    private ObjectAnimator pulseAnim;
    /** 最近一次导入的 conf release，用于把「不匹配」提示说具体。 */
    private String lastConfRelease;

    // ---- 顶部：状态 + 设备卡 ----
    private TextView statusChip;
    private TextView statusTitle;
    private TextView statusSubtitle;
    private TextView devModel;
    private TextView devKernel;
    private TextView devConf;

    // ---- 检查点卡 ----
    private LinearLayout stageContainer;
    private TextView stageCounter;

    // ---- 折叠日志 ----
    private FrameLayout logBody;
    private ScrollView logScroll;
    private TextView logText;
    private TextView logToggle;
    private TextView logChevron;
    private TextView backToBottomBtn;
    private boolean autoScroll = true;

    // ---- 底部操作区 ----
    private TextView primaryBtn;
    private TextView primaryHint;
    private TextView secImport;
    private TextView secPick;
    private TextView secSettings;
    private TextView secExport;

    // ---- ADB 卡 ----
    private LinearLayout adbCard;
    private TextView adbStatus;
    private volatile boolean adbReadyCache;

    // ---- 设备详情卡 ----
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

    private String ksud = "-";
    private String ksu = "unknown";
    private String mgr = "auto";
    private String selinux = "-";
    private String seccomp = "-";

    // ---- 颜色（按 DayNight 从资源取） ----
    private int cBg;
    private int cSurfaceMuted;
    private int cBorder;
    private int cTextPrimary;
    private int cTextSecondary;
    private int cTextTertiary;
    private int cAccent;
    private int cAccentSoft;
    private int cOnAccent;
    private int cSuccess;
    private int cSuccessBg;
    private int cDanger;
    private int cDangerBg;
    private int cWarn;
    private int cWarnBg;
    private int cLogText;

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
            addLog("用户服务已断开");
            refreshDetails();
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        Log.i(TAG, "onCreate");

        loadColors();
        applySystemBars();

        final FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(cBg);
        root.setOnApplyWindowInsetsListener((v, insets) -> {
            v.setPadding(0, insets.getSystemWindowInsetTop(), 0,
                    insets.getSystemWindowInsetBottom());
            return insets;
        });

        LinearLayout column = new LinearLayout(this);
        column.setOrientation(LinearLayout.VERTICAL);
        root.addView(column, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        column.addView(buildHeader());

        ScrollView scroll = new ScrollView(this);
        scroll.setVerticalScrollBarEnabled(false);
        scroll.setClipToPadding(false);
        LinearLayout body = new LinearLayout(this);
        body.setOrientation(LinearLayout.VERTICAL);
        body.setPadding(dp(20), dp(4), dp(20), dp(24));
        scroll.addView(body);
        column.addView(scroll, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));

        body.addView(buildDeviceCard());
        body.addView(spacer(12));
        body.addView(buildStageCard());
        body.addView(spacer(12));

        adbCard = buildAdbCard();
        adbCard.setVisibility(View.GONE);
        body.addView(adbCard);

        body.addView(buildDetailsCard());
        body.addView(spacer(12));
        body.addView(buildLogCard());

        column.addView(buildBottomBar());

        setContentView(root);
        refreshDetails();
        applyLinkMode();
        renderStages();
        addLog("TimerRoot 已就绪");
        if (safePing() && safePermission() == 0) {
            bindService();
        }
    }

    private void loadColors() {
        cBg = color(R.color.bg);
        cSurfaceMuted = color(R.color.surface_muted);
        cBorder = color(R.color.border);
        cTextPrimary = color(R.color.text_primary);
        cTextSecondary = color(R.color.text_secondary);
        cTextTertiary = color(R.color.text_tertiary);
        cAccent = color(R.color.accent);
        cAccentSoft = color(R.color.accent_soft);
        cOnAccent = color(R.color.on_accent);
        cSuccess = color(R.color.success);
        cSuccessBg = color(R.color.success_bg);
        cDanger = color(R.color.danger);
        cDangerBg = color(R.color.danger_bg);
        cWarn = color(R.color.warn);
        cWarnBg = color(R.color.warn_bg);
        cLogText = color(R.color.log_text);
    }

    private int color(int res) {
        return getResources().getColor(res, getTheme());
    }

    /** 背景/状态栏跟随 DayNight，避免深色模式下顶部留一条白边。 */
    private void applySystemBars() {
        getWindow().setBackgroundDrawable(new ColorDrawable(cBg));
        getWindow().setStatusBarColor(cBg);
        getWindow().setNavigationBarColor(cBg);
        boolean night = (getResources().getConfiguration().uiMode
                & Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES;
        int flags = night ? 0
                : (View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR | View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR);
        getWindow().getDecorView().setSystemUiVisibility(flags);
    }

    // ------------------------------------------------------------------ UI

    private View buildHeader() {
        LinearLayout bar = new LinearLayout(this);
        bar.setOrientation(LinearLayout.HORIZONTAL);
        bar.setGravity(Gravity.CENTER_VERTICAL);
        bar.setPadding(dp(20), dp(14), dp(20), dp(6));

        TextView title = new TextView(this);
        title.setText(R.string.title_home);
        title.setTextColor(cTextPrimary);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 24);
        title.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        bar.addView(title, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        statusChip = new TextView(this);
        statusChip.setText(R.string.chip_pending);
        statusChip.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        statusChip.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        statusChip.setPadding(dp(10), dp(4), dp(10), dp(4));
        bar.addView(statusChip);
        return bar;
    }

    private LinearLayout buildDeviceCard() {
        LinearLayout card = card();

        statusTitle = new TextView(this);
        statusTitle.setText(R.string.status_disconnected);
        statusTitle.setTextColor(cTextPrimary);
        statusTitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 18);
        statusTitle.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        card.addView(statusTitle);

        statusSubtitle = new TextView(this);
        statusSubtitle.setText(R.string.status_disconnected);
        statusSubtitle.setTextColor(cTextSecondary);
        statusSubtitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        statusSubtitle.setLineSpacing(0f, 1.4f);
        statusSubtitle.setPadding(0, dp(2), 0, 0);
        card.addView(statusSubtitle);

        card.addView(hLine(12, 4));

        devModel = infoRow(card, R.string.label_model);
        devKernel = infoRow(card, R.string.label_kernel);
        devConf = infoRow(card, R.string.label_conf);
        return card;
    }

    private TextView infoRow(LinearLayout parent, int labelRes) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(0, dp(5), 0, dp(5));

        TextView name = new TextView(this);
        name.setText(labelRes);
        name.setTextColor(cTextTertiary);
        name.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        row.addView(name, new LinearLayout.LayoutParams(dp(56),
                ViewGroup.LayoutParams.WRAP_CONTENT));

        TextView value = new TextView(this);
        value.setTextColor(cTextPrimary);
        value.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        value.setLineSpacing(0f, 1.35f);
        row.addView(value, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        parent.addView(row);
        return value;
    }

    private LinearLayout buildStageCard() {
        LinearLayout card = card();

        LinearLayout head = new LinearLayout(this);
        head.setOrientation(LinearLayout.HORIZONTAL);
        head.setGravity(Gravity.CENTER_VERTICAL);
        TextView title = new TextView(this);
        title.setText(R.string.stage_title);
        title.setTextColor(cTextPrimary);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        title.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        head.addView(title, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        stageCounter = new TextView(this);
        stageCounter.setText("0/6");
        stageCounter.setTextColor(cTextTertiary);
        stageCounter.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        head.addView(stageCounter);
        card.addView(head);
        card.addView(spacer(12));

        stageContainer = new LinearLayout(this);
        stageContainer.setOrientation(LinearLayout.VERTICAL);
        String[] names = {
                getString(R.string.stage_conf),
                getString(R.string.stage_env),
                getString(R.string.stage_base),
                getString(R.string.stage_slide),
                getString(R.string.stage_cred),
                getString(R.string.stage_ksu)
        };
        for (int i = 0; i < STAGE_COUNT; i++) {
            addStageRow(i, names[i]);
        }
        card.addView(stageContainer);

        TextView risk = new TextView(this);
        risk.setText(R.string.risk_hint);
        risk.setTextColor(cTextTertiary);
        risk.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        risk.setLineSpacing(0f, 1.4f);
        risk.setPadding(0, dp(8), 0, 0);
        card.addView(risk);
        return card;
    }

    private void addStageRow(int index, String name) {
        StageRow sr = new StageRow();

        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);

        LinearLayout rail = new LinearLayout(this);
        rail.setOrientation(LinearLayout.VERTICAL);
        rail.setGravity(Gravity.CENTER_HORIZONTAL);

        sr.dot = new TextView(this);
        sr.dot.setGravity(Gravity.CENTER);
        sr.dot.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        sr.dot.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        sr.dot.setText(String.valueOf(index + 1));
        rail.addView(sr.dot, new LinearLayout.LayoutParams(
                dp(26), dp(26)));

        sr.line = new View(this);
        LinearLayout.LayoutParams lineLp = new LinearLayout.LayoutParams(
                dp(2), 0, 1f);
        lineLp.topMargin = dp(4);
        rail.addView(sr.line, lineLp);

        row.addView(rail, new LinearLayout.LayoutParams(
                dp(28), ViewGroup.LayoutParams.MATCH_PARENT));

        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(dp(12), 0, 0, index == STAGE_COUNT - 1 ? dp(2) : dp(18));

        sr.name = new TextView(this);
        sr.name.setText(name);
        sr.name.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        sr.name.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        content.addView(sr.name);

        sr.status = new TextView(this);
        sr.status.setText(R.string.st_pending);
        sr.status.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        sr.status.setPadding(0, dp(2), 0, 0);
        content.addView(sr.status);

        sr.detail = new TextView(this);
        sr.detail.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        sr.detail.setLineSpacing(0f, 1.35f);
        sr.detail.setPadding(0, dp(2), 0, 0);
        sr.detail.setVisibility(View.GONE);
        content.addView(sr.detail);

        row.addView(content, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        stageContainer.addView(row);
        stageRows[index] = sr;
    }

    private LinearLayout buildLogCard() {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackgroundResource(R.drawable.ui_card);

        LinearLayout head = new LinearLayout(this);
        head.setOrientation(LinearLayout.HORIZONTAL);
        head.setGravity(Gravity.CENTER_VERTICAL);
        head.setPadding(dp(14), dp(10), dp(14), dp(10));
        head.setMinimumHeight(dp(48));

        TextView title = new TextView(this);
        title.setText(R.string.log_title);
        title.setTextColor(cTextPrimary);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        title.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        head.addView(title, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        head.addView(logAction(R.string.log_export, v -> exportLog()));
        head.addView(logAction(R.string.log_copy, v -> copyLog()));
        head.addView(logAction(R.string.log_clear, v -> confirmClearLog()));

        logToggle = new TextView(this);
        logToggle.setText(R.string.log_expand);
        logToggle.setTextColor(cTextSecondary);
        logToggle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        logToggle.setPadding(dp(6), dp(6), dp(6), dp(6));
        head.addView(logToggle);

        logChevron = new TextView(this);
        logChevron.setCompoundDrawablesWithIntrinsicBounds(0, 0,
                R.drawable.ic_chevron_down, 0);
        logChevron.setRotation(90f);
        head.addView(logChevron);

        head.setOnClickListener(v -> toggleLog());
        card.addView(head);

        logBody = new FrameLayout(this);
        logBody.setPadding(dp(14), 0, dp(14), dp(14));
        logBody.setVisibility(View.GONE);

        FrameLayout panel = new FrameLayout(this);
        panel.setBackgroundResource(R.drawable.ui_log_panel);

        logText = new TextView(this);
        logText.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        logText.setTypeface(Typeface.MONOSPACE);
        logText.setTextColor(cLogText);
        logText.setTextIsSelectable(true);
        logText.setLineSpacing(0f, 1.4f);
        logText.setPadding(dp(12), dp(10), dp(12), dp(10));

        logScroll = new ScrollView(this);
        logScroll.setVerticalScrollBarEnabled(true);
        logScroll.addView(logText);
        // 日志区嵌在页面 ScrollView 里：手势交给内层，否则外层会把滚动抢走
        logScroll.setOnTouchListener((v, e) -> {
            v.getParent().requestDisallowInterceptTouchEvent(true);
            return false;
        });
        panel.addView(logScroll, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        logScroll.setOnScrollChangeListener((v, sx, sy, osx, osy) -> {
            if (backToBottomBtn == null) {
                return;
            }
            int diff = (logText.getHeight() - logScroll.getHeight() - sy);
            autoScroll = diff <= dp(40);
            backToBottomBtn.setVisibility(autoScroll ? View.GONE : View.VISIBLE);
        });

        backToBottomBtn = new TextView(this);
        backToBottomBtn.setText(R.string.log_back_bottom);
        backToBottomBtn.setTextColor(cOnAccent);
        backToBottomBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        backToBottomBtn.setGravity(Gravity.CENTER);
        backToBottomBtn.setPadding(dp(12), dp(6), dp(12), dp(6));
        GradientDrawable fb = new GradientDrawable();
        fb.setColor(cAccent);
        fb.setCornerRadius(dp(999));
        backToBottomBtn.setBackground(fb);
        backToBottomBtn.setOnClickListener(v -> scrollToBottom());
        backToBottomBtn.setVisibility(View.GONE);
        FrameLayout.LayoutParams fbLp = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT,
                Gravity.BOTTOM | Gravity.CENTER_HORIZONTAL);
        fbLp.bottomMargin = dp(10);
        panel.addView(backToBottomBtn, fbLp);

        logBody.addView(panel, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(236)));
        card.addView(logBody);
        return card;
    }

    private TextView logAction(int textRes, View.OnClickListener click) {
        TextView view = new TextView(this);
        view.setText(textRes);
        view.setTextColor(cTextSecondary);
        view.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        view.setGravity(Gravity.CENTER);
        view.setPadding(dp(8), dp(6), dp(8), dp(6));
        view.setBackgroundResource(R.drawable.ui_btn_quiet);
        view.setOnClickListener(click);
        return view;
    }

    private void toggleLog() {
        boolean show = logBody.getVisibility() != View.VISIBLE;
        logBody.setVisibility(show ? View.VISIBLE : View.GONE);
        logToggle.setText(show ? R.string.log_collapse : R.string.log_expand);
        logChevron.setRotation(show ? 270f : 90f);
        if (show && autoScroll) {
            scrollToBottom();
        }
    }

    private void scrollToBottom() {
        logScroll.post(() -> logScroll.fullScroll(View.FOCUS_DOWN));
        autoScroll = true;
        backToBottomBtn.setVisibility(View.GONE);
    }

    private View buildBottomBar() {
        LinearLayout bar = new LinearLayout(this);
        bar.setOrientation(LinearLayout.VERTICAL);
        bar.setBackgroundColor(color(R.color.surface));
        bar.addView(hLine(0, 0));

        LinearLayout secondary = new LinearLayout(this);
        secondary.setOrientation(LinearLayout.HORIZONTAL);
        secondary.setPadding(dp(12), dp(2), dp(12), 0);

        secImport = secondaryAction(R.string.sec_import, v -> {
            if (!running) {
                pickConf();
            }
        });
        secPick = secondaryAction(R.string.sec_pick, v -> {
            if (!running) {
                pickImage();
            }
        });
        secSettings = secondaryAction(R.string.sec_settings, v -> {
            if (!running) {
                showSettings();
            }
        });
        secExport = secondaryAction(R.string.sec_export, v -> exportLog());

        secondary.addView(secImport, new LinearLayout.LayoutParams(0, dp(40), 1f));
        secondary.addView(secPick, new LinearLayout.LayoutParams(0, dp(40), 1f));
        secondary.addView(secSettings, new LinearLayout.LayoutParams(0, dp(40), 1f));
        secondary.addView(secExport, new LinearLayout.LayoutParams(0, dp(40), 1f));
        bar.addView(secondary);

        primaryHint = new TextView(this);
        primaryHint.setTextColor(cTextTertiary);
        primaryHint.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        primaryHint.setGravity(Gravity.CENTER);
        primaryHint.setPadding(0, dp(2), 0, dp(2));
        primaryHint.setVisibility(View.GONE);
        primaryHint.setOnClickListener(v -> {
            if (running) {
                return;
            }
            if (adbMode()) {
                showSettings();
            } else {
                showShizuku();
            }
        });
        bar.addView(primaryHint);

        primaryBtn = new TextView(this);
        primaryBtn.setText(R.string.action_start);
        primaryBtn.setTextColor(cOnAccent);
        primaryBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16);
        primaryBtn.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        primaryBtn.setGravity(Gravity.CENTER);
        primaryBtn.setBackgroundResource(R.drawable.ui_btn_primary);
        primaryBtn.setOnClickListener(v -> {
            if (running) {
                abortRun();
            } else if (adbMode()) {
                confirmAdbRun();
            } else {
                confirmOneTap();
            }
        });
        LinearLayout.LayoutParams pLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(52));
        pLp.leftMargin = dp(16);
        pLp.rightMargin = dp(16);
        pLp.topMargin = dp(2);
        pLp.bottomMargin = dp(12);
        bar.addView(primaryBtn, pLp);
        return bar;
    }

    private TextView secondaryAction(int textRes, View.OnClickListener click) {
        TextView view = new TextView(this);
        view.setText(textRes);
        view.setTextColor(cTextSecondary);
        view.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        view.setGravity(Gravity.CENTER);
        view.setBackgroundResource(R.drawable.ui_btn_quiet);
        view.setOnClickListener(click);
        return view;
    }

    private LinearLayout buildAdbCard() {
        LinearLayout card = card();

        TextView title = new TextView(this);
        title.setText(R.string.adb_title);
        title.setTextColor(cTextPrimary);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        title.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        card.addView(title);

        TextView hint = new TextView(this);
        hint.setText(R.string.adb_hint);
        hint.setTextColor(cTextTertiary);
        hint.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        hint.setLineSpacing(0f, 1.4f);
        hint.setPadding(0, dp(4), 0, 0);
        card.addView(hint);

        adbStatus = new TextView(this);
        adbStatus.setTextColor(cTextSecondary);
        adbStatus.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        adbStatus.setText("未连接");
        adbStatus.setPadding(0, dp(10), 0, dp(8));
        card.addView(adbStatus);

        TextView pair = new TextView(this);
        pair.setText(R.string.adb_pair);
        pair.setTextColor(cTextPrimary);
        pair.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        pair.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        pair.setGravity(Gravity.CENTER);
        pair.setBackgroundResource(R.drawable.ui_btn_secondary);
        pair.setOnClickListener(v -> startAdbPairing());
        card.addView(pair, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(44)));

        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setPadding(0, dp(8), 0, 0);
        row.addView(pill(R.string.adb_su, v -> new Thread(() -> {
            String r = AdbFlow.suCheck(this);
            addLog("[adb] su -c id → " + r);
        }).start()), new LinearLayout.LayoutParams(0, dp(40), 1f));
        row.addView(pill(R.string.adb_drop, v -> new Thread(() -> {
            try {
                AdbLink.get(this).drop();
                addLog("[adb] 已断开");
            } catch (Throwable t) {
                addLog("[adb] 断开失败：" + t);
            }
            refreshAdbStatus();
        }).start()), new LinearLayout.LayoutParams(0, dp(40), 1f));
        row.addView(pill(R.string.adb_manual, v -> showAdbPairDialog()),
                new LinearLayout.LayoutParams(0, dp(40), 1f));
        card.addView(row);
        return card;
    }

    private TextView pill(int textRes, View.OnClickListener click) {
        TextView view = new TextView(this);
        view.setText(textRes);
        view.setTextColor(cTextSecondary);
        view.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        view.setGravity(Gravity.CENTER);
        view.setBackgroundResource(R.drawable.ui_btn_quiet);
        view.setOnClickListener(click);
        return view;
    }

    private LinearLayout buildDetailsCard() {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackgroundResource(R.drawable.ui_card);

        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        header.setPadding(dp(16), dp(12), dp(16), dp(12));
        header.setMinimumHeight(dp(48));

        TextView title = new TextView(this);
        title.setText(R.string.detail_title);
        title.setTextColor(cTextPrimary);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        title.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        header.addView(title, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        detailChevron = new TextView(this);
        detailChevron.setCompoundDrawablesWithIntrinsicBounds(0, 0,
                R.drawable.ic_chevron_down, 0);
        detailChevron.setRotation(90f);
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
        ((View) detailMgr.getParent()).setOnClickListener(v -> showManagerPicker());

        detailVivo = addRow(detailBody, R.string.detail_vivo, "-");
        ((View) detailVivo.getParent()).setOnClickListener(v -> showVivoPicker());

        detailLink = addRow(detailBody, R.string.detail_link, "-");
        ((View) detailLink.getParent()).setOnClickListener(v -> showLinkPicker());

        card.addView(detailBody);
        detailBody.setVisibility(View.GONE);
        return card;
    }

    private void toggleDetails() {
        boolean visible = detailBody.getVisibility() == View.VISIBLE;
        detailBody.setVisibility(visible ? View.GONE : View.VISIBLE);
        detailChevron.setRotation(visible ? 90f : 270f);
    }

    private TextView addRow(LinearLayout parent, int labelRes, String value) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(0, dp(6), 0, dp(6));

        TextView name = new TextView(this);
        name.setText(labelRes);
        name.setTextColor(cTextTertiary);
        name.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        row.addView(name, new LinearLayout.LayoutParams(dp(76),
                ViewGroup.LayoutParams.WRAP_CONTENT));

        TextView val = new TextView(this);
        val.setText(value);
        val.setTextColor(cTextSecondary);
        val.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        val.setLineSpacing(0f, 1.35f);
        row.addView(val, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        parent.addView(row);
        return val;
    }

    private LinearLayout card() {
        LinearLayout c = new LinearLayout(this);
        c.setOrientation(LinearLayout.VERTICAL);
        c.setPadding(dp(16), dp(16), dp(16), dp(16));
        c.setBackgroundResource(R.drawable.ui_card);
        return c;
    }

    private int dp(int value) {
        return (int) (value * getResources().getDisplayMetrics().density);
    }

    private View spacer(int height) {
        View view = new View(this);
        view.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(height)));
        return view;
    }

    private View hLine(int topMargin, int bottomMargin) {
        View v = new View(this);
        v.setBackgroundColor(cBorder);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, Math.max(1, dp(1)));
        lp.topMargin = dp(topMargin);
        lp.bottomMargin = dp(bottomMargin);
        v.setLayoutParams(lp);
        return v;
    }

    // -------------------------------------------------------- 检查点渲染

    private static final class StageRow {
        TextView dot;
        TextView name;
        TextView status;
        TextView detail;
        View line;
    }

    private void renderStages() {
        int active = -1;
        int done = 0;
        for (int i = 0; i < STAGE_COUNT; i++) {
            StageRow r = stageRows[i];
            if (r == null) {
                continue;
            }
            int st = stageState[i];
            String dotText;
            int fill;
            int textColor;
            boolean stroke;
            switch (st) {
                case ST_ACTIVE:
                    fill = cAccent;
                    textColor = cOnAccent;
                    dotText = String.valueOf(i + 1);
                    stroke = false;
                    if (active < 0) {
                        active = i;
                    }
                    break;
                case ST_SUCCESS:
                    fill = cSuccessBg;
                    textColor = cSuccess;
                    dotText = "✓";
                    stroke = true;
                    done++;
                    break;
                case ST_RETRY:
                    fill = cWarnBg;
                    textColor = cWarn;
                    dotText = String.valueOf(i + 1);
                    stroke = true;
                    break;
                case ST_FAILED:
                    fill = cDangerBg;
                    textColor = cDanger;
                    dotText = "×";
                    stroke = true;
                    break;
                default:
                    fill = cSurfaceMuted;
                    textColor = cTextTertiary;
                    dotText = String.valueOf(i + 1);
                    stroke = true;
            }

            r.dot.setText(dotText);
            r.dot.setTextColor(textColor);
            GradientDrawable bg = new GradientDrawable();
            bg.setShape(GradientDrawable.OVAL);
            bg.setColor(fill);
            if (stroke) {
                bg.setStroke(Math.max(1, dp(1)), st == ST_PENDING ? cBorder : textColor);
            }
            r.dot.setBackground(bg);

            r.name.setTextColor(st == ST_PENDING ? cTextSecondary : cTextPrimary);
            r.status.setText(statusLine(i));
            r.status.setTextColor(stateColor(st));

            String extra = st == ST_FAILED ? stageHint[i] : stageDetail[i];
            boolean hasExtra = extra != null && !extra.isEmpty();
            r.detail.setText(hasExtra ? extra : "");
            r.detail.setTextColor(st == ST_FAILED ? cDanger : cTextTertiary);
            r.detail.setVisibility(hasExtra ? View.VISIBLE : View.GONE);

            if (i == STAGE_COUNT - 1) {
                r.line.setVisibility(View.INVISIBLE);
            } else {
                r.line.setVisibility(View.VISIBLE);
                r.line.setBackgroundColor(st == ST_SUCCESS ? cSuccess : cBorder);
            }
        }

        if (active != pulseIndex) {
            stopPulse();
            pulseIndex = active;
            if (active >= 0 && running) {
                startPulse(stageRows[active].dot);
            }
        }

        if (stageCounter != null) {
            stageCounter.setText(done + "/6");
        }
        updateChip();
        updateConfRow();
    }

    private String statusLine(int i) {
        switch (stageState[i]) {
            case ST_ACTIVE:
                return getString(R.string.st_active);
            case ST_SUCCESS:
                return getString(R.string.st_success);
            case ST_RETRY:
                return getString(R.string.st_retry) + " · "
                        + getString(R.string.st_attempt, Math.max(2, stageAttempts[i]));
            case ST_FAILED:
                return getString(R.string.st_failed);
            default:
                return getString(R.string.st_pending);
        }
    }

    private int stateColor(int st) {
        switch (st) {
            case ST_ACTIVE:
                return cAccent;
            case ST_SUCCESS:
                return cSuccess;
            case ST_RETRY:
                return cWarn;
            case ST_FAILED:
                return cDanger;
            default:
                return cTextTertiary;
        }
    }

    private void startPulse(View dot) {
        dot.setAlpha(1f);
        pulseAnim = ObjectAnimator.ofFloat(dot, "alpha", 1f, 0.35f);
        pulseAnim.setDuration(750);
        pulseAnim.setRepeatCount(ValueAnimator.INFINITE);
        pulseAnim.setRepeatMode(ValueAnimator.REVERSE);
        pulseAnim.start();
    }

    private void stopPulse() {
        if (pulseAnim != null) {
            pulseAnim.cancel();
            pulseAnim = null;
        }
        for (StageRow r : stageRows) {
            if (r != null) {
                r.dot.setAlpha(1f);
            }
        }
    }

    private void updateChip() {
        if (statusChip == null) {
            return;
        }
        boolean anyFail = false;
        boolean anyActive = false;
        boolean allDone = true;
        for (int i = 0; i < STAGE_COUNT; i++) {
            if (stageState[i] == ST_FAILED) {
                anyFail = true;
            }
            if (stageState[i] == ST_ACTIVE || stageState[i] == ST_RETRY) {
                anyActive = true;
            }
            if (stageState[i] != ST_SUCCESS) {
                allDone = false;
            }
        }
        String text;
        int fg;
        int bgColor;
        if (anyFail) {
            text = getString(R.string.chip_failed);
            fg = cDanger;
            bgColor = cDangerBg;
        } else if (!running && (allDone || stageState[4] == ST_SUCCESS)) {
            // cred 写入拿到 uid=0 即视为本轮成功；shell-only 不会有第 ⑥ 步
            text = getString(R.string.chip_success);
            fg = cSuccess;
            bgColor = cSuccessBg;
        } else if (anyActive || running) {
            text = getString(R.string.chip_running);
            fg = cAccent;
            bgColor = cAccentSoft;
        } else if (stageState[0] == ST_SUCCESS) {
            text = getString(R.string.chip_conf_ready);
            fg = cSuccess;
            bgColor = cSuccessBg;
        } else {
            text = getString(R.string.chip_pending);
            fg = cTextSecondary;
            bgColor = cSurfaceMuted;
        }
        statusChip.setText(text);
        statusChip.setTextColor(fg);
        GradientDrawable g = new GradientDrawable();
        g.setColor(bgColor);
        g.setCornerRadius(dp(999));
        statusChip.setBackground(g);
    }

    private void updateConfRow() {
        if (devConf == null) {
            return;
        }
        if (stageState[0] == ST_SUCCESS) {
            String detail = stageDetail[0];
            devConf.setText(getString(R.string.conf_ok)
                    + (detail == null || detail.isEmpty() ? "" : " · " + detail));
            devConf.setTextColor(cSuccess);
        } else if (stageState[0] == ST_FAILED) {
            devConf.setText(R.string.conf_bad);
            devConf.setTextColor(cDanger);
        } else {
            devConf.setText(R.string.conf_pending);
            devConf.setTextColor(cTextTertiary);
        }
    }

    // ---------------------------------------------------------- 日志解析

    private String kernelRelease() {
        return System.getProperty("os.version", "?");
    }

    private void trackLog(String text) {
        if (text == null || text.isEmpty()) {
            return;
        }
        for (String raw : text.split("\n")) {
            String line = raw.trim();
            if (!line.isEmpty()) {
                handleLine(line);
            }
        }
    }

    /** 只做判读，不改流程。所有关键字来自 timer 的原生输出。 */
    private void handleLine(String l) {
        // ① conf 校验：install 结果 / 导入回显 / ADB 选 conf
        if (l.contains("conf=none")) {
            fail(0, getString(R.string.hint_conf_missing));
            return;
        }
        Matcher cm = P_CONF_INSTALL.matcher(l);
        if (cm.find()) {
            String conf = cm.group(2);
            // install() 只在 release 与 uname -r 逐字相同时才会给出 conf，
            // 所以拿到 conf 就代表校验已通过；不匹配只有 conf=none 一种。
            if (!conf.toLowerCase(Locale.US).startsWith("none")) {
                succeed(0, "conf=" + describeConf(conf));
            }
            return;
        }
        if (l.startsWith("[adb] release=")) {
            stageDetail[0] = "release="
                    + l.substring("[adb] release=".length()).trim();
            return;
        }
        if (l.startsWith("[adb] conf=")) {
            String v = l.substring("[adb] conf=".length());
            int cut = v.indexOf('（');
            if (cut > 0) {
                v = v.substring(0, cut);
            }
            int slash = v.lastIndexOf('/');
            String name = slash >= 0 ? v.substring(slash + 1) : v;
            if (name.endsWith(".conf")) {
                name = name.substring(0, name.length() - 5);
            }
            // ADB 侧同样按设备 uname -r 选 conf，能选中就是匹配
            succeed(0, "conf=" + shortConf(name + ".conf"));
            return;
        }
        Matcher im = P_CONF_IMPORT.matcher(l);
        if (im.find()) {
            lastConfRelease = im.group(1);
            if (stageState[0] != ST_SUCCESS && stageState[0] != ST_FAILED) {
                stageDetail[0] = "最近导入 release=" + lastConfRelease;
            }
            return;
        }
        // importConf 自己按 uname -r 比对，结论就在这两句里
        if (l.contains("会自动用于准备")) {
            String rel = lastConfRelease == null ? "conf" : lastConfRelease;
            succeed(0, "导入 · " + shortConf(rel + ".conf"));
            return;
        }
        if (l.contains("不匹配，不会被使用")) {
            fail(0, getString(R.string.hint_conf_mismatch, kernelRelease(),
                    lastConfRelease == null ? "?" : lastConfRelease));
            return;
        }

        // ② 环境探测
        if (l.contains("[ids] page_alloc=")) {
            succeed(1, "page_alloc 已定位");
            return;
        }
        if (l.contains("[+] pid=")) {
            Matcher m = P_PID.matcher(l);
            succeed(1, m.find() ? "pid=" + m.group(1) : "进程已启动");
            return;
        }

        // ③ base 校准：count(bestc) >= 4 才算可用，否则 timer 会自己判失败
        if (l.contains("[base] made=")) {
            Long count = parseLong(P_COUNT.matcher(l));
            if (count != null && count >= 4) {
                succeed(2, "count=" + count);
            } else {
                activate(2);
                stageDetail[2] = count == null ? "正在选择最佳页"
                        : "count=" + count + "（偏低，继续）";
            }
        } else if (l.contains("[base]") && l.contains("count=")) {
            Long count = parseLong(P_COUNT.matcher(l));
            if (count != null && count >= 4) {
                succeed(2, "count=" + count);
            }
        }

        // ④ slide 校准
        if (l.contains("(slide calibration)")) {
            activate(3);
            stageDetail[3] = "probe 写入中";
        }
        if (l.contains("slide=0x")) {
            Matcher m = P_SLIDE.matcher(l);
            if (m.find()) {
                String hex = m.group(1);
                if (hex.equalsIgnoreCase("0x0")) {
                    stageDetail[3] = "slide 尚未确定";
                } else {
                    succeed(3, "slide=" + hex);
                }
            }
        }

        // ⑤ cred 写入
        if (l.contains("[+] stage fake_cred") || l.contains("[+] fake cred A=")) {
            activate(4);
        }
        if (l.contains("cred writes landed")) {
            activate(4);
            stageDetail[4] = "cred 已写入，等待子进程回报";
        }
        if (l.contains("child report uid=")) {
            Matcher m = P_UID.matcher(l);
            succeed(4, m.find() ? "uid=" + m.group(1) : "uid=0");
        }

        // ⑥ rootd + KSU
        if (l.contains("[rootd] listening")) {
            activate(5);
            stageDetail[5] = "rootd 已监听";
        }
        if (l.contains("[ksu] try: late-load")) {
            activate(5);
            stageDetail[5] = "late-load 进行中";
        }
        Matcher rc = P_RC.matcher(l);
        if (rc.find()) {
            int code = 0;
            try {
                code = Integer.parseInt(rc.group(1));
            } catch (Throwable ignored) {
            }
            if (code == 0) {
                succeed(5, "KSU 已加载 (rc=0)");
            } else {
                fail(5, "ksu rc=" + code + "，建议重启后重试");
            }
            return;
        }
        if (l.contains("KSU_LOADED")) {
            succeed(5, "KSU 已加载");
            return;
        }

        // 失败行（parking without reap / child exit status=0 是正常收尾，不在这里）
        if (l.startsWith("[-] stage")) {
            fail(stageFromLine(l), null);
            return;
        }
        if (l.contains("exhausted retries")) {
            int i = activeIndex();
            fail(i >= 0 ? i : 4, null);
            return;
        }
        if (l.contains("base calibration failed")) {
            fail(2, null);
            return;
        }
        if (l.contains("cred leak failed")) {
            fail(4, null);
            return;
        }
        if (l.contains("selinux write failed")) {
            fail(4, getString(R.string.hint_selinux));
            return;
        }
        if (l.contains("plant1 no zombie")) {
            plantNoZombie++;
            if (plantNoZombie >= 2) {
                fail(3, getString(R.string.hint_slide));
            }
            return;
        }

        // 同一阶段 attempt 递增 → 重试中
        Matcher am = P_ATTEMPT.matcher(l);
        if (am.find() && running) {
            int i = activeIndex();
            if (i >= 0 && stageState[i] != ST_SUCCESS) {
                int n = 0;
                try {
                    n = Integer.parseInt(am.group(1));
                } catch (Throwable ignored) {
                }
                stageAttempts[i] = Math.max(stageAttempts[i], n);
                if (n >= 2) {
                    stageState[i] = ST_RETRY;
                }
                stageDetail[i] = getString(R.string.st_attempt, Math.max(1, n));
            }
        }
    }

    private String shortConf(String conf) {
        if (conf == null) {
            return "";
        }
        int slash = conf.lastIndexOf('/');
        String name = slash >= 0 ? conf.substring(slash + 1) : conf;
        return name.length() > 34 ? name.substring(0, 31) + "…" : name;
    }

    private Long parseLong(Matcher m) {
        if (!m.find()) {
            return null;
        }
        try {
            return Long.parseLong(m.group(1));
        } catch (Throwable t) {
            return null;
        }
    }

    /** 内置还是导入的 conf，配上文件名，避免只看到一长串 release。 */
    private String describeConf(String conf) {
        if (conf == null) {
            return "";
        }
        String kind = conf.contains("assets/conf") ? "内置" : "导入";
        String name = shortConf(conf);
        if (name.endsWith(".conf")) {
            name = name.substring(0, name.length() - 5);
        }
        return kind + " · " + name;
    }

    /** 从 "[-] stage <name> ..." 里认出属于哪个检查点。 */
    private int stageFromLine(String l) {
        if (l.contains("slide") || l.contains("plant")) {
            return 3;
        }
        if (l.contains("base")) {
            return 2;
        }
        if (l.contains("fake") || l.contains("cred") || l.contains("probe")
                || l.contains("cap") || l.contains("selinux") || l.contains("modules")
                || l.contains("panic") || l.contains("vivo")) {
            return 4;
        }
        if (l.contains("rootd") || l.contains("ksu")) {
            return 5;
        }
        if (l.contains("pid") || l.contains("ids") || l.contains("page")) {
            return 1;
        }
        return 0;
    }

    private int activeIndex() {
        for (int i = 0; i < STAGE_COUNT; i++) {
            if (stageState[i] == ST_ACTIVE || stageState[i] == ST_RETRY) {
                return i;
            }
        }
        return -1;
    }

    private void activate(int i) {
        if (i < 0 || i >= STAGE_COUNT) {
            return;
        }
        if (stageState[i] == ST_PENDING) {
            stageState[i] = ST_ACTIVE;
        }
    }

    private void succeed(int i, String detail) {
        if (i < 0 || i >= STAGE_COUNT) {
            return;
        }
        stageState[i] = ST_SUCCESS;
        stageHint[i] = "";
        if (detail != null && !detail.isEmpty()) {
            stageDetail[i] = detail;
        }
        if (running && i + 1 < STAGE_COUNT) {
            boolean laterActive = false;
            for (int j = i + 1; j < STAGE_COUNT; j++) {
                if (stageState[j] == ST_ACTIVE || stageState[j] == ST_RETRY) {
                    laterActive = true;
                    break;
                }
            }
            if (!laterActive && stageState[i + 1] == ST_PENDING) {
                stageState[i + 1] = ST_ACTIVE;
            }
        }
    }

    private void fail(int i, String hint) {
        if (i < 0 || i >= STAGE_COUNT || stageState[i] == ST_SUCCESS) {
            return;
        }
        stageState[i] = ST_FAILED;
        stageHint[i] = (hint == null || hint.isEmpty()) ? defaultHint(i) : hint;
    }

    private String defaultHint(int i) {
        switch (i) {
            case 0:
                return getString(R.string.hint_conf_missing);
            case 1:
                return getString(R.string.hint_env);
            case 2:
                return getString(R.string.hint_base);
            case 3:
                return getString(R.string.hint_slide);
            case 4:
                return getString(R.string.hint_cred);
            default:
                return getString(R.string.hint_ksu);
        }
    }

    // ------------------------------------------------------------- state

    private void refreshDetails() {
        if (detailModel != null) {
            detailModel.setText(Build.MODEL + " / " + Build.PRODUCT);
        }
        if (detailKernel != null) {
            detailKernel.setText(System.getProperty("os.version", "?"));
        }
        if (detailKernelVer != null) {
            detailKernelVer.setText(Build.VERSION.RELEASE);
        }
        if (service != null) {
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
        refreshDetails();
    }

    @Override
    public void onRequestPermissionsResult(int request, String[] permissions, int[] results) {
        super.onRequestPermissionsResult(request, permissions, results);
        if (request == REQ_NOTIF) {
            if (results.length > 0
                    && results[0] == android.content.pm.PackageManager.PERMISSION_GRANTED) {
                startAdbPairing();
            } else {
                toast("没有通知权限，改手动填配对码");
                showAdbPairDialog();
            }
        }
    }

    @Override
    protected void onPause() {
        PairingReceiver.UI_LOG = null;
        super.onPause();
    }

    private void applyDetails() {
        boolean shizuku = safePing();
        boolean authorized = shizuku && safePermission() == 0;

        if (detailKsud != null) {
            detailKsud.setText("not loaded".equals(ksud) ? "未加载"
                    : ("missing".equals(ksud) ? "缺失" : ksud));
            detailKsu.setText("active".equals(ksu) ? "越狱模式（u:r:ksu:s0）" : "未启用");
            detailMgr.setText(describeManager());
            detailVivo.setText(describeVivo());
            detailSelinux.setText(selinux);
            detailSeccomp.setText(seccomp);
            detailRootState.setText(rootOpen ? "uid=0 · 本次开机有效" : "未获取");
        }
        if (devModel != null) {
            devModel.setText(Build.MODEL);
        }
        if (devKernel != null) {
            devKernel.setText(kernelRelease());
        }

        boolean adb = adbMode();
        if (detailLink != null) {
            detailLink.setText(adb ? "ADB 直连 · 点此更改" : "Shizuku · 点此更改");
        }
        if (statusTitle != null) {
            if (adb) {
                statusTitle.setText(adbReadyCache ? "ADB 已连接" : "ADB 未连接");
                statusTitle.setTextColor(adbReadyCache ? cSuccess : cTextSecondary);
                statusSubtitle.setText(adbReadyCache
                        ? "shell 可用 · 无需 Shizuku"
                        : "开发者选项 → 无线调试 → 配对");
            } else if ("active".equals(ksu)) {
                statusTitle.setText(R.string.status_rooted);
                statusTitle.setTextColor(cSuccess);
                statusSubtitle.setText("KernelSU 已加载 · su 为 u:r:ksu:s0 · 本次开机有效");
            } else if (rootOpen) {
                statusTitle.setText(R.string.status_rooted);
                statusTitle.setTextColor(cSuccess);
                statusSubtitle.setText("uid=0 · u:r:shell:s0 · 重启后失效");
            } else if (shizuku && bound) {
                statusTitle.setText(R.string.status_ready);
                statusTitle.setTextColor(cSuccess);
                statusSubtitle.setText("Shizuku 已连接 · 尚未提权");
            } else if (shizuku) {
                statusTitle.setText(R.string.status_connecting);
                statusTitle.setTextColor(cWarn);
                statusSubtitle.setText(authorized
                        ? "Shizuku 运行中 · 正在连接…"
                        : "Shizuku 运行中 · 需要授权");
            } else {
                statusTitle.setText(R.string.status_disconnected);
                statusTitle.setTextColor(cTextSecondary);
                statusSubtitle.setText("请先启动 Shizuku，或在设置里切换 ADB 直连");
            }
        }

        updateConfRow();
        updateActions(authorized, bound, rootOpen);
        updateChip();
    }

    private void updateActions(boolean authorized, boolean bound, boolean rooted) {
        if (primaryBtn == null) {
            return;
        }
        boolean canRun = adbMode() ? adbReadyCache : (authorized && bound);

        if (running) {
            primaryBtn.setText(R.string.action_abort);
            primaryBtn.setBackgroundResource(R.drawable.ui_btn_danger);
            primaryBtn.setTextColor(cOnAccent);
            primaryBtn.setAlpha(1f);
            primaryBtn.setEnabled(true);
            primaryHint.setText(R.string.action_running);
            primaryHint.setVisibility(View.VISIBLE);
        } else {
            primaryBtn.setText(R.string.action_start);
            primaryBtn.setBackgroundResource(R.drawable.ui_btn_primary);
            primaryBtn.setTextColor(canRun ? cOnAccent : cTextTertiary);
            primaryBtn.setAlpha(canRun ? 1f : 0.75f);
            primaryBtn.setEnabled(canRun);

            String hint;
            if (!canRun) {
                hint = missingStep(authorized, bound);
            } else if ("active".equals(ksu)) {
                hint = getString(R.string.action_ksu_done);
            } else if (rooted) {
                hint = "root Shell 已就绪 · 需要 KSU 请重跑";
            } else {
                hint = getString(R.string.action_ready);
            }
            primaryHint.setText(hint);
            primaryHint.setVisibility(hint.isEmpty() ? View.GONE : View.VISIBLE);
        }

        // 运行中禁掉会冲突的次要操作；导出日志保留
        for (TextView v : new TextView[]{secImport, secPick, secSettings}) {
            if (v != null) {
                v.setEnabled(!running);
                v.setAlpha(running ? 0.4f : 1f);
            }
        }
    }

    private String missingStep(boolean authorized, boolean bound) {
        if (adbMode()) {
            return adbReadyCache ? "" : getString(R.string.need_adb);
        }
        if (!authorized) {
            return getString(R.string.need_shizuku);
        }
        if (!bound) {
            return getString(R.string.need_service);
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
            Intent i = getPackageManager()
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
     * 选一份 conf 导入。conf 由 PC 侧的 cve98260_auto.py 从 boot.img 生成，
     * 或者手工写；导入后下次「准备」按 release 匹配自动取用，不用重新打包 APK。
     */
    private void pickImage() {
        if (service == null) {
            toast("请先绑定服务");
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
                .setTitle("从 OTA 链接推导")
                .setMessage("只下载 boot 分区（通常几十 MB），不会整包下载几个 GB。\n"
                        + "支持直链 payload.bin，也支持 payload.bin 以 Stored 方式存放的 OTA zip。")
                .setView(input)
                .setPositiveButton("开始", (d, w) -> {
                    String url = input.getText().toString().trim();
                    if (!url.startsWith("http://") && !url.startsWith("https://")) {
                        toast("请输入 http/https 链接");
                        return;
                    }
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
                java.util.function.Consumer<String> sink = this::addLog;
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
        if (service == null) {
            addLog("请先连接 Shizuku（需要它把 conf 写进 /data/local/tmp/conf.d）");
            ui.post(() -> toast("请先连接 Shizuku"));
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
            String res = service.importConf(rel + ".conf", text);
            addLog("推导完成（release=" + rel + "，来源 " + label + "）\n" + res);
            ui.post(() -> {
                toast("已生成并导入：" + rel);
                if (!res.startsWith("导入失败")) {
                    // 新 conf 已落地，自动重跑一次准备，换掉 /data/local/tmp/timer.conf
                    autoPrepared = false;
                    maybeAutoPrepare();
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
        if (service == null) {
            toast("请先绑定服务");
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
        if (request == REQUEST_CODE) {
            // 有的 Shizuku 版本授权后仍回 RESULT_CANCELED，以实际权限位为准
            if (result == RESULT_OK
                    || safePermission() == android.content.pm.PackageManager.PERMISSION_GRANTED) {
                addLog("Shizuku 授权成功，接着自动准备");
                bindService();
            } else {
                addLog("Shizuku 授权被拒绝 —— 没有权限就建不了工作目录");
                toast("需要 Shizuku 授权才能继续");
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
            try (InputStream in = getContentResolver().openInputStream(uri)) {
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
                String r = service.importConf(fileName, text);
                addLog(r);
                ui.post(() -> {
                    toast(r.split("\n")[0]);
                    if (!r.startsWith("导入失败")) {
                        autoPrepared = false;
                        maybeAutoPrepare();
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
        if (service == null) {
            toast("请先绑定服务");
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
                String out = service.rootdExec(cmd.trim());
                addLog("$ " + cmd.trim() + "\n" + (out == null ? "" : out.trim()));
            } catch (Throwable t) {
                addLog("rootd 失败：" + t);
            }
        }).start();
    }

    private void selfCheck() {
        if (service == null) {
            toast("请先绑定服务");
            return;
        }
        new Thread(() -> {
            try {
                String out = service.execRoot(
                        "id;"
                        + " grep -E '^(Uid|Gid|Cap)' /proc/self/status;"
                        + " cat /proc/self/attr/current;"
                        + " echo '-- /data --'; ls -ld /data/data /data/adb 2>&1;"
                        + " echo '-- su --'; ls -l /system/bin/su /data/adb/ksu/bin/ksud 2>&1");
                addLog("自检结果：\n" + out.trim());
                ui.post(() -> toast("自检完成，见日志"));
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

    private boolean adbMode() {
        return "adb".equals(getSharedPreferences("timer", MODE_PRIVATE)
                .getString(PREF_LINK, "shizuku"));
    }

    private void setLinkMode(String mode) {
        getSharedPreferences("timer", MODE_PRIVATE).edit()
                .putString(PREF_LINK, mode).apply();
        applyLinkMode();
        applyDetails();
    }

    /** ADB 卡只在 ADB 模式下出现。 */
    private void applyLinkMode() {
        boolean adb = adbMode();
        if (adbCard != null) {
            adbCard.setVisibility(adb ? View.VISIBLE : View.GONE);
        }
        if (detailLink != null) {
            detailLink.setText(adb ? "ADB 直连 · 点此更改" : "Shizuku · 点此更改");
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

    /**
     * 配对入口：直接发一条带输入框的通知。
     *
     * 顺序很重要 —— 配对服务只在「使用配对码配对设备」弹窗打开时才广播，
     * 所以不能让用户先回 App 点按钮再回设置。正确姿势和 Shizuku 一样：
     *   先点这里发通知 → 去开发者选项打开配对弹窗 → 下拉通知栏输码。
     */
    private void startAdbPairing() {
        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS)
                != android.content.pm.PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{android.Manifest.permission.POST_NOTIFICATIONS},
                    REQ_NOTIF);
            toast("请允许通知，配对码要在通知栏里输入");
            return;
        }
        // 提前盯着 mDNS：用户一打开配对弹窗就能抓到端口，不用等他输完码再等 25 秒
        AdbLink.startPairWatcher(this);
        PairingNotification.show(this);
        addLog("[adb] 已发通知：打开无线调试的「使用配对码配对设备」，"
                + "然后下拉通知栏输入 6 位码");
    }

    private void showAdbPairDialog() {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(20), dp(8), dp(20), 0);

        final EditText pairPort = new EditText(this);
        pairPort.setHint("配对端口（配对弹窗里的）");
        pairPort.setInputType(android.text.InputType.TYPE_CLASS_NUMBER);
        pairPort.setText(getSharedPreferences("timer", MODE_PRIVATE)
                .getString("adb_pair_port", ""));
        box.addView(pairPort);

        final EditText code = new EditText(this);
        code.setHint("6 位配对码");
        code.setInputType(android.text.InputType.TYPE_CLASS_NUMBER);
        box.addView(code);

        new AlertDialog.Builder(this)
                .setTitle("ADB 无线调试配对")
                .setMessage("配对端口和连接端口不是同一个，都在开发者选项里。")
                .setView(box)
                .setPositiveButton("配对并连接", (d, w) -> {
                    String pp = pairPort.getText().toString().trim();
                    String cc = code.getText().toString().trim();
                    getSharedPreferences("timer", MODE_PRIVATE).edit()
                            .putString("adb_pair_port", pp).apply();
                    doAdbPair(pp, cc);
                })
                .setNegativeButton("取消", null)
                .show();
    }

    private void doAdbPair(String pairPort, String code) {
        final int pp;
        try {
            pp = Integer.parseInt(pairPort);
        } catch (Throwable t) {
            toast("端口要填数字");
            return;
        }
        addLog("[adb] 开始配对：端口 " + pp);
        new Thread(() -> {
            try {
                AdbLink link = AdbLink.get(this);
                addLog("[adb] " + link.doPair(pp, code));
                Thread.sleep(800);
                addLog("[adb] " + link.doConnect());
            } catch (Throwable t) {
                addLog("[adb] 配对异常：" + t);
            }
            refreshAdbStatus();
        }).start();
    }

    private void confirmAdbRun() {
        new AlertDialog.Builder(this)
                .setTitle("一键 root + KernelSU？")
                .setMessage("通过 ADB shell 跑 /data/local/tmp/timer fake。\n\n"
                        + "- 约 15 秒，成功后 su 在 u:r:ksu:s0\n"
                        + "- 父进程会 park，用完重启清理\n"
                        + "- 运行期间不要操作设备")
                .setPositiveButton("开始", (d, w) -> {
                    beginRun();
                    new Thread(() -> {
                        try {
                            addLog("[adb] 开始一键流程");
                            String out = AdbFlow.oneTap(this, this::addLog);
                            addLog("[adb] 结束" + (out.isEmpty() ? "（无日志）" : "，见上面"));
                            boolean ok = out.contains("uid=0");
                            ui.post(() -> finishRun(ok, true,
                                    ok ? null : getString(R.string.hint_ksu)));
                        } catch (Throwable t) {
                            addLog("[adb] 执行失败：" + t);
                            ui.post(() -> finishRun(false, true, getString(R.string.hint_ksu)));
                        }
                        refreshAdbStatus();
                    }).start();
                })
                .setNegativeButton("取消", null)
                .show();
    }

    private void refreshAdbStatus() {
        if (adbStatus == null) {
            return;
        }
        if (!adbMode()) {
            adbReadyCache = false;
            ui.post(() -> {
                adbStatus.setText("当前是 Shizuku 模式");
                applyDetails();
            });
            return;
        }
        new Thread(() -> {
            boolean ok;
            try {
                ok = AdbLink.get(this).ready();
            } catch (Throwable t) {
                ok = false;
            }
            adbReadyCache = ok;
            final boolean f = ok;
            ui.post(() -> {
                adbStatus.setText(f ? "已连接 · shell 可用" : "未连接（先配对并连接）");
                applyDetails();
            });
        }).start();
    }

    private String describeManager() {
        if (mgr == null || mgr.isEmpty() || "auto".equals(mgr)) {
            return "自动识别 · 点此指定";
        }
        if (mgr.startsWith("manual:")) {
            return "手动 · " + mgr.substring(7) + " · 点此更改";
        }
        if (mgr.startsWith("auto:")) {
            return "自动 · " + mgr.substring(5) + " · 点此更改";
        }
        return mgr + " · 点此更改";
    }

    /** 列出设备上所有可用管理器，选一个写进覆盖文件。 */
    private void showManagerPicker() {
        if (service == null) {
            toast("正在连接 Shizuku…");
            bindService();
            return;
        }
        new Thread(() -> {
            String raw;
            try {
                raw = service.ksuManagers();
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
        if (service == null) {
            return;
        }
        toast("auto".equals(pkg) ? "恢复自动识别…" : "指定 " + pkg + "…");
        new Thread(() -> {
            try {
                final String r = service.setKsuManager(pkg);
                addLog(r);
                ui.post(() -> {
                    toast("auto".equals(pkg) ? "已恢复自动识别" : "已指定 " + pkg);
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

    /** 自动或手动执行准备阶段；auto=true 时不弹 toast 打断。 */
    private void prepareInternal(boolean auto) {
        if (preparing) {
            addLog("准备正在进行，忽略这次触发");
            return;
        }
        if (!safePing()) {
            if (!auto) {
                new AlertDialog.Builder(this)
                        .setTitle("Shizuku 未运行")
                        .setMessage("请先启动 Shizuku：\n\n"
                                + "1. 打开 Shizuku 应用\n"
                                + "2. 用「无线调试」启动（或通过 USB 配对启动）\n"
                                + "3. 回到这里，授权后会自动准备")
                        .setPositiveButton("确定", null)
                        .show();
            }
            return;
        }
        if (service == null) {
            bindService();
            if (!auto) {
                toast("正在连接 Shizuku…");
            }
            return;
        }
        preparing = true;
        addLog(auto ? "已获得 Shizuku 授权，自动执行准备" : "手动准备…");
        if (!auto) {
            toast("正在准备…");
        }
        new Thread(() -> {
            try {
                final String result = service.install(getPackageCodePath());
                addLog(result);
                ui.post(() -> {
                    preparing = false;
                    autoPrepared = true;
                    if (!auto) {
                        toast(result);
                    } else if (result.startsWith("安装失败") || result.contains("conf=none")) {
                        toast("准备未完成，请看日志");
                    }
                    refreshDetails();
                });
            } catch (Throwable t) {
                addLog("准备失败：" + t);
                ui.post(() -> {
                    preparing = false;
                    autoPrepared = true;
                    toast("准备失败：" + t);
                });
            }
        }).start();
    }

    /**
     * Shizuku 授权 + 用户服务连上之后自动跑一次准备。
     *
     * 只在本次进程里跑一次：失败也置位。install() 里含 am kill-all，每次都跑
     * 会把用户后台反复清掉，所以宁可让用户手动补一次，也不做无条件重试。
     */
    private void maybeAutoPrepare() {
        if (autoPrepared || preparing) {
            return;
        }
        if (!safePing()
                || safePermission() != android.content.pm.PackageManager.PERMISSION_GRANTED
                || service == null) {
            return;
        }
        prepareInternal(true);
    }

    private void toast(String text) {
        Toast.makeText(this, text, Toast.LENGTH_SHORT).show();
    }

    private void confirmShellOnly() {
        new AlertDialog.Builder(this)
                .setTitle("获取 root Shell？")
                .setMessage("运行一次 CVE-2026-98260，并保持一个 uid=0 的 shell。\n\n"
                        + "- 失败时进程会挂起（park），只有重启能清理\n"
                        + "- 重启后 root 消失\n"
                        + "- 运行期间不要操作设备")
                .setPositiveButton("运行", (d, w) -> runShellOnly())
                .setNegativeButton("取消", null)
                .show();
    }

    private void runShellOnly() {
        if (service == null) {
            addLog("请先绑定服务");
            return;
        }
        beginRun();
        new Thread(() -> {
            try {
                // Always (re)install before running: the binary may not exist
                // yet (Prepare skipped) or may have been replaced by a new build.
                String inst = service.install(getPackageCodePath());
                addLog(inst);
                if (inst.startsWith("安装失败") || inst.contains("conf=none")) {
                    addLog("准备未完成，不启动提权");
                    ui.post(() -> {
                        finishRun(false, false, getString(R.string.hint_conf_missing));
                        toast(inst);
                        refreshDetails();
                    });
                    return;
                }
                String out = service.openRoot();
                rootOpen = out.startsWith("已获得 root");
                addLog(out);
                final boolean ok = rootOpen;
                ui.post(() -> {
                    finishRun(ok, false, getString(R.string.hint_cred));
                    applyDetails();
                });
                if (rootOpen && !"active".equals(ksu)) {
                    // 备选路径：只提权。要走 KernelSU 直接点主按钮，
                    // 它会自己再跑一次（fake cred），不需要这里的 shell。
                    addLog("已获得 root Shell —— 要 KernelSU 请点「开始提权」");
                }
            } catch (Throwable t) {
                addLog("提权失败：" + t);
                ui.post(() -> finishRun(false, false, getString(R.string.hint_cred)));
            }
        }).start();
    }

    private void confirmOneTap() {
        /*
         * 已经加载过就不要再跑一遍漏洞：fake cred 那次会把父进程 park 住，
         * 再跑只会多留一个僵尸，还得重启。这里改成"复验 su" —— 开机内随时能点。
         */
        if ("active".equals(ksu)) {
            verifySu();
            return;
        }
        new AlertDialog.Builder(this)
                .setTitle("开始提权？")
                .setMessage("一次跑完：清 panic_on_warn → 伪造 cred → 关 SELinux → "
                        + "启动 rootd → ksud late-load。\n\n"
                        + "- 约 10~20 秒，成功后 su 在 u:r:ksu:s0\n"
                        + "- 父进程会挂起（park），用完重启清理\n"
                        + "- 运行期间不要操作设备")
                .setPositiveButton("开始", (d, w) -> runOneTap())
                .setNegativeButton("取消", null)
                .show();
    }

    private long oneTapStartedAt;

    /** 单独复验 su，不碰内核 —— 已加载后想再确认一次时用。 */
    private void verifySu() {
        if (service == null) {
            addLog("请先绑定服务");
            return;
        }
        new Thread(() -> {
            try {
                final String out = service.suCheck();
                addLog("—— 验证 su ——\n" + out.trim());
                final boolean ok = out.contains("u:r:ksu:s0");
                ui.post(() -> toast(ok ? "su 可用（u:r:ksu:s0）" : "su 未通过验证，看日志"));
            } catch (Throwable t) {
                addLog("验证 su 失败：" + t);
            }
        }).start();
    }

    private void runOneTap() {
        if (service == null) {
            addLog("请先绑定服务");
            return;
        }
        /*
         * 22:32 那次日志里出现了两条一模一样的流程（:27 和 :28）——
         * 重复点击会让两个 glk 进程各自 park，白白浪费一次开机。
         * 两分钟内直接忽略。
         */
        if (System.currentTimeMillis() - oneTapStartedAt < 120_000L) {
            addLog("提权流程刚跑过，忽略这次点击（失败请先重启）");
            return;
        }
        oneTapStartedAt = System.currentTimeMillis();
        beginRun();
        new Thread(() -> {
            try {
                // The fake stage re-execs the binary from /data/local/tmp; if
                // the user never pressed Prepare, that path does not exist yet.
                String inst = service.install(getPackageCodePath());
                addLog(inst);
                if (inst.startsWith("安装失败") || inst.contains("conf=none")) {
                    addLog("准备未完成，不加载 KernelSU");
                    ui.post(() -> finishRun(false, true, getString(R.string.hint_conf_missing)));
                    return;
                }
                String first = service.runDetached("fake");
                addLog(first);
                // runDetached 只带回启动后 2 秒的内容；后面整段在文件里，
                // 不主动拉就会在一次 park 之后全部丢掉。
                int seen = first.length();
                final long start = System.currentTimeMillis();
                boolean loaded = false;
                boolean aborted = false;
                String failure = null;
                while (System.currentTimeMillis() - start < 90000) {
                    if (abortRequested) {
                        aborted = true;
                        break;
                    }
                    Thread.sleep(1000);
                    String tail = service.readLog();
                    if (tail.length() > seen) {
                        addLog(tail.substring(seen).trim());
                        seen = tail.length();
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
                    final long secs = (System.currentTimeMillis() - start) / 1000;
                    if (secs % 5 == 0) {
                        ui.post(() -> {
                            if (statusSubtitle != null) {
                                statusSubtitle.setText("正在加载 KernelSU… " + secs + " 秒");
                            }
                        });
                    }
                }
                if (!loaded && failure == null && !aborted) {
                    failure = "timed out after 90s";
                }
                if (!loaded && !aborted) {
                    // park 之后进程会一直挂着，先把 UI 日志 + 原生日志一起导出
                    addLog(service.exportLog(uiLogText()));
                }
                if (loaded) {
                    parseInfo(service.info());
                }
                /*
                 * 只追加 seen 之后的部分。原来这里直接 addLog(readLog())，
                 * 会把整个文件再贴一遍 —— 23:21 / 23:22 的日志里整段重复
                 * 就是这个（同一个 pid 出现两次全流程）。
                 */
                String rest = service.readLog();
                if (rest.length() > seen) {
                    addLog(rest.substring(seen).trim());
                    seen = rest.length();
                }
                final String suOut = loaded ? service.suCheck() : "";
                if (loaded) {
                    addLog("—— 验证 su ——\n" + suOut.trim());
                }
                final boolean ok = loaded;
                final boolean suOk = suOut.contains("u:r:ksu:s0");
                final String reason = failure;
                final boolean wasAborted = aborted;
                ui.post(() -> {
                    if (wasAborted && abortRequested) {
                        // 中止已经由 abortRun() 收尾，不在这里再标一次失败
                        return;
                    }
                    if (ok) {
                        // fake 那条跑通就说明 rootd 已经在监听，root 是确实拿到的
                        rootOpen = true;
                        finishRun(true, true, null);
                        refreshDetails();
                        if (suOk) {
                            showKsuReady();
                        } else {
                            toast("KernelSU 模块已加载，但 su 还没通过验证，看日志");
                        }
                    } else {
                        String hint = wasAborted ? getString(R.string.hint_abort)
                                : (reason != null && reason.contains("90s"))
                                ? getString(R.string.hint_timeout)
                                : (reason != null && reason.contains("selinux"))
                                ? getString(R.string.hint_selinux)
                                : getString(R.string.hint_ksu);
                        finishRun(false, true, hint);
                        toast("提权未完成：" + (wasAborted ? "已中止" : "见检查点提示"));
                        addLog("提权未完成：" + reason
                                + " - parked processes remain; reboot to clean up");
                    }
                });
            } catch (Throwable t) {
                addLog("执行失败：" + t);
                ui.post(() -> finishRun(false, true, getString(R.string.hint_ksu)));
            }
        }).start();
    }

    /** 成功落地页：只剩两个动作 —— 去管理器授权，或者稍后自己用。 */
    private void showKsuReady() {
        new AlertDialog.Builder(this)
                .setTitle("KernelSU 已就绪")
                .setMessage("su 已在 u:r:ksu:s0 下可用。\n\n"
                        + "· 打开管理器给应用授权，模块/超级用户都在那里\n"
                        + "· 本次开机有效，重启即失效（也顺便清掉 park 的进程）\n"
                        + "· 想再确认一次 su，再点主按钮只会复验，不重跑漏洞")
                .setPositiveButton("打开管理器", (d, w) -> openManager())
                .setNeutralButton("重启设备", (d, w) -> reboot())
                .setNegativeButton("稍后", null)
                .show();
    }

    private void openManager() {
        String pkg = mgr == null ? "" : mgr.replaceFirst("^(auto|manual):", "");
        for (String cand : new String[]{pkg, "me.weishu.kernelsu", "me.weishu.kernelsu.next"}) {
            if (cand == null || cand.isEmpty()) {
                continue;
            }
            Intent i = getPackageManager().getLaunchIntentForPackage(cand);
            if (i != null) {
                startActivity(i);
                return;
            }
        }
        toast("没找到 KernelSU 管理器，先安装或手动打开");
    }

    private void beginRun() {
        for (int i = 0; i < STAGE_COUNT; i++) {
            stageState[i] = ST_PENDING;
            stageAttempts[i] = 0;
            stageDetail[i] = "";
            stageHint[i] = "";
        }
        stageState[0] = ST_ACTIVE;
        plantNoZombie = 0;
        abortRequested = false;
        running = true;
        renderStages();
        applyDetails();
    }

    private void finishRun(boolean ok, boolean ksuFlow, String hint) {
        running = false;
        if (ok) {
            int upto = ksuFlow ? STAGE_COUNT - 1 : STAGE_COUNT - 2;
            for (int i = 0; i <= upto; i++) {
                stageState[i] = ST_SUCCESS;
                stageHint[i] = "";
            }
            if (!ksuFlow) {
                stageDetail[STAGE_COUNT - 1] = "本次只提权，未加载 KSU";
            }
        } else {
            boolean alreadyFailed = false;
            for (int i = 0; i < STAGE_COUNT; i++) {
                if (stageState[i] == ST_FAILED) {
                    alreadyFailed = true;
                    break;
                }
            }
            if (!alreadyFailed) {
                int i = activeIndex();
                if (i < 0) {
                    for (int j = 0; j < STAGE_COUNT; j++) {
                        if (stageState[j] == ST_PENDING) {
                            i = j;
                            break;
                        }
                    }
                }
                if (i < 0) {
                    i = STAGE_COUNT - 1;
                }
                fail(i, hint);
            }
        }
        renderStages();
        applyDetails();
    }

    /** 中止：停止轮询并关闭 root shell；已 park 的内核进程只能靠重启清理。 */
    private void abortRun() {
        abortRequested = true;
        finishRun(false, true, getString(R.string.hint_abort));
        if (service != null) {
            new Thread(() -> {
                try {
                    addLog(service.closeRoot());
                } catch (Throwable t) {
                    addLog("中止失败：" + t);
                }
            }).start();
        }
        addLog("已中止：后续不再读取日志，park 的进程需重启清理");
    }

    private void reboot() {
        new AlertDialog.Builder(this)
                .setTitle("重启设备？")
                .setMessage("这是清理挂起（park）进程的唯一办法。")
                .setPositiveButton("重启", (d, w) -> {
                    if (service == null) {
                        toast("请先绑定服务");
                        return;
                    }
                    new Thread(() -> {
                        try {
                            final String result = service.rebootDevice();
                            ui.post(() -> toast(result));
                        } catch (Throwable t) {
                            ui.post(() -> toast("重启失败：" + t));
                        }
                    }).start();
                })
                .setNegativeButton("取消", null)
                .show();
    }

    private void run(String label, String args) {
        if (service == null) {
            addLog("请先绑定服务");
            return;
        }
        new Thread(() -> {
            try {
                addLog("[" + label + "]\n" + service.run(args));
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
                 */
                .version(13);
    }

    /** 当前 UI 上的全部日志（导出和复制都用它）。 */
    private String uiLogText() {
        String text = logText == null ? "" : logText.getText().toString();
        // Binder 事务上限 1 MB，留一半余量
        return text.length() > 512 * 1024 ? text.substring(text.length() - 512 * 1024) : text;
    }

    private void exportLog() {
        if (service == null) {
            toast("请先绑定服务");
            return;
        }
        final String text = uiLogText();
        new Thread(() -> {
            try {
                String r = service.exportLog(text);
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
                addLog("日志已复制");
            }
        } catch (Throwable t) {
            addLog("复制失败：" + t);
        }
    }

    private void confirmClearLog() {
        new AlertDialog.Builder(this)
                .setTitle(R.string.log_clear_title)
                .setMessage(R.string.log_clear_msg)
                .setPositiveButton(R.string.log_clear, (d, w) -> {
                    if (logText != null) {
                        logText.setText("");
                    }
                    addLog(getString(R.string.log_clear_done));
                })
                .setNegativeButton(android.R.string.cancel, null)
                .show();
    }

    private void showSettings() {
        if (running) {
            toast("正在运行，稍后再改设置");
            return;
        }
        final String[] items = {
                "连接方式：" + (adbMode() ? "ADB 直连" : "Shizuku"),
                "ADB 配对（无线调试）",
                "KernelSU 管理器",
                "vivo 适配",
                "重新准备（安装二进制 + 选 conf）",
                "诊断 ids",
                "自检（root Shell）",
                "通过 rootd 执行命令",
                "查看上次运行日志",
                "从 OTA 链接推导配置",
                "检查 Shizuku 状态",
                "只获取 root Shell（排障）",
                "清理临时文件"
        };
        new AlertDialog.Builder(this)
                .setTitle(R.string.settings_title)
                .setItems(items, (d, which) -> {
                    switch (which) {
                        case 0:
                            showLinkPicker();
                            break;
                        case 1:
                            startAdbPairing();
                            break;
                        case 2:
                            showManagerPicker();
                            break;
                        case 3:
                            showVivoPicker();
                            break;
                        case 4:
                            prepare();
                            break;
                        case 5:
                            run("ids", "ids");
                            break;
                        case 6:
                            selfCheck();
                            break;
                        case 7:
                            rootdPrompt();
                            break;
                        case 8:
                            showLastRun();
                            break;
                        case 9:
                            promptOtaUrl();
                            break;
                        case 10:
                            showShizuku();
                            break;
                        case 11:
                            confirmShellOnly();
                            break;
                        case 12:
                            cleanupTemp();
                            break;
                        default:
                            break;
                    }
                })
                .setNegativeButton(R.string.settings_close, null)
                .show();
    }

    /**
     * 手动清理临时残留。
     *
     * 自动清理只覆盖"准备阶段之前"这一个时机；如果某个 timer.new 属于 root
     * 或 SELinux 上下文不对，App 自己删不掉，只能靠这里给用户一个明确入口，
     * 并把删不掉的名字报出来（通常是提示用 root 删或重启）。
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

    private void addLog(String text) {
        if (text == null) {
            return;
        }
        String stamp = clock.format(new Date());
        StringBuilder sb = new StringBuilder();
        for (String line : text.split("\n")) {
            sb.append(stamp).append("  ").append(line).append('\n');
        }
        Log.i(TAG, text.replace('\n', ' '));
        final String block = sb.toString();
        ui.post(() -> {
            if (logText != null) {
                logText.append(block);
                if (logBody != null && logBody.getVisibility() == View.VISIBLE && autoScroll) {
                    logScroll.post(() -> logScroll.fullScroll(View.FOCUS_DOWN));
                }
            }
            trackLog(text);
            renderStages();
        });
    }
}
