package com.kpgc.timerroot.adb;

import com.kpgc.timerroot.BuildConfig;

import android.content.Context;
import android.os.SystemClock;

import io.github.muntashirakon.adb.AdbStream;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class AdbFlow {

    public interface Sink {
        void log(String line);
    }

    private static final String TMP = "/data/local/tmp";
    private static final String LOG_READ_END = "__TR_TIMER_LOG_READ_END__";
    private static final String KSUD_PATH = TMP + "/ksud.path";
    private static final String KSUD_LEGACY = TMP + "/ksud";
    private static final String KSUD_PKG = TMP + "/ksud.pkg";
    private static final String KSUD_OVERRIDE = TMP + "/ksud.pkg.override";
    private static final String KSUD_CHECK_END = "__TR_KSUD_CHECK_END__";
    private static final String KSUD_SCAN_END = "__TR_KSUD_SCAN_END__";
    private static final String[] KSU_PACKAGES = {
            "me.weishu.kernelsu", "me.weishu.kernelsu.pr", "me.weishu.kernelsu.next",
            "com.rifsxd.ksunext", "com.sukisu.nova", "com.sukisu.ultra", "com.resukisu.resukisu",
            "org.bakasu.bakasu", "me.yuki.fina", "com.kowx712.supermanager"
    };
    private static final Object ROOT_LOCK = new Object();
    private static AdbStream rootStream;
    private static StringBuilder rootOutput = new StringBuilder();
    private static boolean rootReaderFinished;
    private static boolean rootStarting;

    private AdbFlow() {
    }

    /**
     * 准备阶段：部署 timer 与匹配的 conf。
     *
     * 无线调试 TLS 通道上每条 shell 命令都是一次「发命令 → adbd fork → 等输出 → 关流」
     * 的往返，旧实现一次准备要发 5 条（uname / grep conf / 备份 / 部署 / cat）。
     * 现在把 1–4 步拼成交付到 /data/local/tmp 的单个脚本，local 侧只发一条命令，
     * 再用 ::BEGIN:REL:: / ::BEGIN:CONF:: / ::BEGIN:BACKUP:: / ::BEGIN:DEPLOY:: 切段回填。
     */
    public static String prepare(Context ctx, Sink sink) {
        try {
            AdbLink link = AdbLink.get(ctx);
            if (!link.shellReady()) {
                return "ADB shell 不可用：先完成无线调试配对并连接";
            }
            long t0 = SystemClock.elapsedRealtime();

            byte[] bin = readAsset(ctx, "timer");
            if (bin == null) {
                return "APK 里没有 assets/timer";
            }
            File ext = ctx.getExternalFilesDir(null);
            if (ext == null) {
                return "外部目录不可用，shell 拿不到二进制";
            }
            File fb = new File(ext, "timer");
            File fc = new File(ext, "timer.conf");
            File oldLog = new File(ext, "last-run.log");

            // 只预置通用 timer；配置按实际 release 单独匹配并推送。
            write(fb, bin);
            String localMd5 = md5(bin);

            String staged = stagePrepare(fb, oldLog, bin.length, localMd5);
            long localMs = SystemClock.elapsedRealtime() - t0;

            // 一条命令：校验/部署通用 timer，并取 release、匹配的外部 conf 路径和日志备份结果。
            String result = link.exec(staged, 12, "::BEGIN:END::");
            long totalMs = SystemClock.elapsedRealtime() - t0;
            String rel = seg(result, "REL");
            String confPath = seg(result, "CONF");
            String deploy = seg(result, "DEPLOY");
            boolean deployed = deploy.contains("TIMER_REUSE") || deploy.contains("TIMER_COPIED");
            boolean reused = deploy.contains("TIMER_REUSE");
            addLog(sink, "[adb][prepare] oneShot elapsed_s=" + seconds(totalMs)
                    + " local_s=" + seconds(localMs) + " reply_bytes=" + result.length()
                    + " deploy=" + (deployed ? "ok" : deploy.trim())
                    + " reuse=" + (reused ? 1 : 0)
                    + " md5=" + localMd5
                    + " conf=" + (confPath.isEmpty() ? "external-miss" : confPath));

            if (!looksLikeRelease(rel)) {
                return "取 uname -r 失败：" + (rel.isEmpty() ? result.trim() : rel);
            }
            if (!deployed) {
                return "部署失败：" + (deploy.isEmpty() ? result.trim() : deploy);
            }
            addLog(sink, "[adb] release=" + rel);
            addLog(sink, reused
                    ? "[adb] /data/local/tmp/timer 已在位且 md5 一致，跳过 timer 推送"
                    : "[adb] /data/local/tmp/timer 与本地不一致，已重新推送 timer");

            byte[] conf;
            if (!confPath.isEmpty()) {
                // 配置内容随首次部署响应返回，避免再为 cat 发起一次 TLS ADB 往返。
                addLog(sink, "[adb] conf=" + confPath + "（外部导入）");
                String text = seg(result, "CONFDATA");
                if (!rel.equals(confRelease(text))) {
                    return "conf=none（远端配置与 release=" + rel + " 不匹配；请重新导入）";
                }
                conf = text.getBytes("UTF-8");
                long confDeployT0 = SystemClock.elapsedRealtime();
                String pr = link.exec("cp " + quote(confPath) + " " + TMP
                        + "/timer.conf.new && chmod 644 " + TMP + "/timer.conf.new"
                        + " && mv -f " + TMP + "/timer.conf.new " + TMP + "/timer.conf"
                        + " && echo CONF_OK", 8);
                addLog(sink, "[adb][prepare] conf_deploy elapsed_s="
                        + seconds(SystemClock.elapsedRealtime() - confDeployT0)
                        + " bytes=" + conf.length + " ok=" + pr.contains("CONF_OK"));
                if (!pr.contains("CONF_OK")) {
                    return "部署 conf 失败：" + pr.trim();
                }
            } else {
                // APK 不带机型配置，只从应用已导入配置中选 release 完全匹配的一份。
                conf = pickLocalConf(ctx, rel);
                if (conf == null) {
                    return "conf=none（" + rel + " 没有匹配配置；请导入 .conf，或从 OTA/boot.img 推导后导入）";
                }
                addLog(sink, "[adb] conf=应用导入（release 精确匹配）");
                write(fc, conf);
                String pr = link.exec("cp " + quote(fc.getAbsolutePath()) + " " + TMP
                        + "/timer.conf.new && chmod 644 " + TMP + "/timer.conf.new"
                        + " && mv -f " + TMP + "/timer.conf.new " + TMP + "/timer.conf"
                        + " && echo CONF_OK", 8);
                if (!pr.contains("CONF_OK")) {
                    return "部署 conf 失败：" + pr.trim();
                }
            }
            boolean backedUp = result.contains("BACKUP_OK");
            addLog(sink, "[adb] timer " + bin.length + " B + conf "
                    + (conf != null ? conf.length + " B" : "（外部导入）") + " 已就位"
                    + (backedUp ? "，上次运行日志已备份到 " + oldLog.getAbsolutePath()
                    : "（无历史日志可备份）"));
            return "准备完成：release=" + rel + "，内核执行漏洞所需 timer 与配置已就位";
        } catch (Throwable t) {
            return "准备失败：" + t;
        }
    }

    /**
     * 把「取 release、找外部 conf、备份、部署通用 timer」
     * 打包成远端一条脚本，用 ::BEGIN:TAG:: 分段，收到后本地再切。
     */
    private static String stagePrepare(File fb, File oldLog, long timerBytes, String timerMd5) {
        return "REL=$(uname -r); "
                + "echo '::BEGIN:REL::'; echo \"$REL\"; "
                + "echo '::BEGIN:CONF::'; "
                + "MATCH_CONF=$(grep -l 'release *= *\"'\"$REL\"'\"' /data/local/tmp/conf.d/*.conf 2>/dev/null | head -1); "
                + "echo \"$MATCH_CONF\"; "
                + "echo '::BEGIN:CONFDATA::'; "
                + "if [ -n \"$MATCH_CONF\" ] && [ -f \"$MATCH_CONF\" ]; then cat \"$MATCH_CONF\"; fi; echo; "
                + "echo '::BEGIN:BACKUP::'; "
                + "if [ -s " + TMP + "/timer.log ]; then "
                + "toybox timeout 1 tail -c 262144 " + TMP + "/timer.log > "
                + quote(oldLog.getAbsolutePath()) + " 2>/dev/null && echo BACKUP_OK; fi; "
                // 远端已就位就跳过推送：文件在 /data 持久分区，重启后还在。
                + "echo '::BEGIN:DEPLOY::'; "
                + "T=" + TMP + "/timer; "
                + "NEED_T=1; "
                + "if [ -x \"$T\" ] && [ \"$(stat -c %s \"$T\" 2>/dev/null)\" = '" + timerBytes + "' ]"
                + " && [ \"$(md5sum \"$T\" 2>/dev/null | cut -d' ' -f1)\" = '" + timerMd5 + "' ]; then"
                + " NEED_T=0; fi; "
                + "if [ $NEED_T = 0 ]; then echo TIMER_REUSE; else "
                + "cp " + quote(fb.getAbsolutePath()) + " " + TMP + "/timer.new"
                + " && chmod 755 " + TMP + "/timer.new"
                + " && mv -f " + TMP + "/timer.new " + TMP + "/timer"
                + " && echo TIMER_COPIED; fi; "
                + "echo '::BEGIN:END::'";
    }

    /** 本地 timer 的 md5，用来和远端那份比对（大小相同也可能内容不同）。 */
    private static String md5(byte[] data) {
        try {
            java.security.MessageDigest d = java.security.MessageDigest.getInstance("MD5");
            byte[] sum = d.digest(data);
            StringBuilder sb = new StringBuilder(sum.length * 2);
            for (byte b : sum) {
                sb.append(Character.forDigit((b >> 4) & 0xF, 16));
                sb.append(Character.forDigit(b & 0xF, 16));
            }
            return sb.toString();
        } catch (Throwable t) {
            return "";
        }
    }

    /** 应用导入的 conf：files/conf.d 里按文件名排序，取第一份 release 完全匹配的；没有就 null。 */
    private static byte[] pickLocalConf(Context ctx, String rel) throws Exception {
        File dir = new File(ctx.getFilesDir(), "conf.d");
        File[] local = dir.listFiles((parent, name) -> name.endsWith(".conf"));
        if (local == null || local.length == 0) {
            return null;
        }
        Arrays.sort(local, (a, b) -> a.getName().compareTo(b.getName()));
        for (File file : local) {
            try (InputStream in = new FileInputStream(file)) {
                byte[] data = readAll(in);
                if (rel.equals(confRelease(new String(data, "UTF-8")))) {
                    return data;
                }
            }
        }
        return null;
    }

    /**
     * 取某一段的内容：从 `::BEGIN:tag::` 到下一个 `::BEGIN:` 之间。
     *
     * 旧版用 `@@TAG@@` 作分隔，标记自己就含 `@@`，indexOf 永远找不到，
     * 结果 rel 为空、"部署失败：@@REL@@"。现在分隔符里不含 '@'，不会吞交叉。
     */
    private static String seg(String text, String tag) {
        if (text == null) {
            return "";
        }
        String key = "::BEGIN:" + tag + "::";
        int start = text.indexOf(key);
        if (start < 0) {
            return "";
        }
        start += key.length();
        int end = text.indexOf("::BEGIN:", start);
        if (end < 0) {
            end = text.length();
        }
        return text.substring(start, end).trim();
    }

    private static void addLog(Sink sink, String line) {
        if (sink != null) {
            sink.log(line);
        }
    }

    /**
     * 清后台。
     *
     * 旧实现同步等 `am kill-all` 跑完再收 PREP_DONE，实测耗 2,000 ms
     * （12:xx 日志 #36→#38）。清后台只是给漏洞一把更干净的锁，不需要等结果：
     * 改成子 shell 里丢到后台、立即返回，后面 oneTap 启动命令里本来就有 150 ms 间隔。
     */
    private static void prepareSystem(AdbLink link, Sink sink) {
        if (sink != null) {
            sink.log("[adb] 清理后台（异步，不等结果）");
        }
        long t0 = SystemClock.elapsedRealtime();
        String prep = link.exec(
                "( toybox timeout 1 am kill-all >/dev/null 2>&1 & ) ; echo PREP_DONE", 2);
        long ms = SystemClock.elapsedRealtime() - t0;
        if (sink != null) {
            sink.log("[adb] 后台清理已派发（" + seconds(ms) + " 秒）"
                    + (prep.contains("PREP_DONE") ? "" : "，返回：" + prep.trim()));
        }
    }

    public static String oneTap(Context ctx, Sink sink) {
        return oneTap(ctx, sink, "", false);
    }

    public static String oneTap(Context ctx, Sink sink, String vivoMode) {
        return oneTap(ctx, sink, vivoMode, false);
    }

    public static String oneTap(Context ctx, Sink sink, String vivoMode,
                                boolean preparedAlready) {
        try {
            if (!preparedAlready) {
                String prepared = prepare(ctx, sink);
                if (!prepared.startsWith("准备完成：")) {
                    sink.log("[adb] " + prepared);
                    return prepared;
                }
            } else {
                sink.log("[adb] 复用已准备的内核执行漏洞环境，跳过重复部署");
            }

            AdbLink link = AdbLink.get(ctx);
            sink.log("[adb] 准备 KernelSU 管理器");
            String ksudState = prepareKsudForRun(link);
            sink.log("[adb] " + ksudState);
            if (ksudState.startsWith("ksud=指定管理器")
                    || ksudState.startsWith("ksud=指定包无可执行管理器库")) {
                return "指定的 KernelSU 管理器准备失败：" + ksudState;
            }
            prepareSystem(link, sink);
            /*
             * 启动命令：整体塞进 `sh -c '<整段>'`，外层 shell 不再解析内部的
             * `>` / `&` / `)`。
             *
             * 演进过程：
             *   v1  `nohup … & echo STARTED`      → timer 继承 stream 写端，
             *                                        reader.join 等满 15 s（#25→#28 15,152 ms）
             *   v2  `{ … & }`                     → mksh 报 unexpected '}'（#36）
             *   v3  `( … & )`                     → 设备上手动回放正常（STARTED），
             *                                       但经 libadb shell 协议时被外层
             *                                       eval 再解析一次，报 unexpected '> '（#38）
             *   v4  `sh -c '<v3 整段>'`           → 仍报 unexpected '> '（#38 第二次）
             *   v5  本条：vivo 前缀赋值 `TIMER_VIVO=0` 改成 `env TIMER_VIVO=0`
             *
             * 根因（设备实测）：POSIX 的 "变量前缀赋值" 只能跟简单命令，不能跟 `(`。
             * `cd … && TIMER_VIVO=0 ( … )` 在 sh 里被拆成命令名 TIMER_VIVO=0 加参数
             * `(`，后面的 `>` 就成了 unexpected token。OPPO 上 detectedVivo() 也给
             * TIMER_VIVO=0（显式关闭），所以所有设备都会踩。
             * `env VAR=value cmd …` 是普通命令，位置任意合法。
             *
             * quote() 用单引号包整段并把内部 ' 转义成 '\''，所以内层拿到的就是原样的命令。
             */
            String inner = "cd " + TMP + " && "
                    + "( " + vivoEnvCommandForm(vivoMode)
                    + "setsid nohup ./timer --conf timer.conf fake"
                    + " >timer.log 2>&1 </dev/null & ) ; sleep 0.15 ; echo STARTED";
            String run = "sh -c " + quote(inner);
            sink.log("[adb][diag] launch_inner=" + inner);
            long startT0 = SystemClock.elapsedRealtime();
            /*
             * 不在 STARTED 上等满 4 s。
             *
             * 无线调试首连 / 通道被系统回收后，adbd 的 shell stream 往往要等
             * reader.join 超时才收尾；21:26 那次日志的 launch_exec 正好 4.01 s，
             * 就是撞在这个 4 s 上限上。命令其实早就执行了，只是流没关。
             * 这里把上限压到 1 s，再用 timer.log 里是否真的出现启动标记复核。
             */
            String rr = link.exec(run, 1);
            long startMs = SystemClock.elapsedRealtime() - startT0;
            boolean started = rr.contains("STARTED");
            addLog(sink, "[adb][timing] launch_exec elapsed_s=" + seconds(startMs)
                    + " started=" + started + " cmd_len=" + run.length()
                    + " reply=" + rr.trim());
            if (!started) {
                String probe = link.exec("tail -c 8192 " + TMP + "/timer.log 2>/dev/null"
                        + "; echo " + LOG_READ_END, 2, LOG_READ_END);
                probe = stripLogReadEnd(probe);
                boolean viaLog = probe.contains("[+] pid=") || probe.contains("[scan] timer");
                addLog(sink, "[adb][timing] launch_verify elapsed_s=" + seconds(startMs)
                        + " via_log=" + viaLog + " bytes=" + probe.length());
                if (!viaLog) {
                    // 启动没成功就绝不能继续读 timer.log —— 那是上一轮的残留，
                    // 会把上一轮的 KSU_LOADED 当成这一轮的结果。
                    sink.log("[adb] 启动失败，中止本次流程：" + rr.trim());
                    return "启动失败：" + rr.trim();
                }
                sink.log("[adb] launch stream 未及时回 STARTED，但 timer.log 已在跑，继续");
                started = true;
            }
            sink.log("[adb] 已启动，等内核日志…");

            String log = "";
            String terminalMarker = "";
            long end = System.currentTimeMillis() + 90_000L;
            // 首轮 150 ms 就能命中 `[+] pid=`，不必等 700 ms；随后逐步放慢到 400 ms。
            long interval = 150;
            int polls = 0;
            long pollT0 = SystemClock.elapsedRealtime();
            while (System.currentTimeMillis() < end) {
                Thread.sleep(interval);
                interval = Math.min(400, interval + 50);
                polls++;
                String probe = link.exec("tail -c 32768 " + TMP + "/timer.log 2>/dev/null"
                        + "; echo " + LOG_READ_END, 5, LOG_READ_END);
                probe = stripLogReadEnd(probe);
                if (!probe.isEmpty() && !probe.equals(log)) {
                    String delta = logDelta(log, probe).trim();
                    if (!delta.isEmpty()) {
                        sink.log(delta);
                    }
                    log = probe;
                }
                if (log.contains("KSU_LOADED")) {
                    terminalMarker = "KSU_LOADED";
                    break;
                }
                if (log.contains("KSU_MISSING")) {
                    terminalMarker = "KSU_MISSING";
                    break;
                }
                /*
                 * fake cred 写入没生效时，子进程根本到不了 uid=0（日志就是
                 * "child did not reach euid 0"）。这时 ksud 会以 2000 跑，
                 * late-load 永远等不到 KSU_LOADED —— 立刻以失败终态返回，
                 * 不让 UI 白等 90 s。
                 */
                if (log.contains("child did not reach euid 0")) {
                    terminalMarker = "EUID_FAIL";
                    break;
                }
                /*
                 * parking without reap 不再当终态。
                 *
                 * timer.c:3732 的 park_forever("fake cred page held; reboot to clean")
                 * 是 fake 路线**成功之后**的必然收尾，日志里就是
                 * `-- parking without reap (zombie held)`。上一版把它当失败终态，
                 * 于是在 KSU_LOADED 之后立刻 break，UI 报"exploit parked"。
                 * 现在只记录，继续等 KSU_LOADED / KSU_MISSING。
                 */
                if (log.contains("selinux write failed")) {
                    terminalMarker = "selinux write failed";
                    break;
                }
                if (log.contains("fake cred write failed")) {
                    terminalMarker = "fake cred write failed";
                    break;
                }
            }
            addLog(sink, "[adb][timing] poll done elapsed_s="
                    + seconds(SystemClock.elapsedRealtime() - pollT0) + " polls=" + polls
                    + " interval_s=[0.15..0.40] read_end_marker=1 marker="
                    + (terminalMarker.isEmpty() ? "none" : terminalMarker));
            /*
             * 只有失败路径才补一次完整日志。KSU_LOADED 已经是明确成功终态，
             * 再 tail 一次会白等 2 s 上限（22:35 那次 3 s 空等就出在这里）。
             */
            if (terminalMarker.isEmpty() || !log.contains(terminalMarker)) {
                String finalLog = link.exec("tail -c 131072 " + TMP
                        + "/timer.log 2>/dev/null; echo " + LOG_READ_END, 2, LOG_READ_END);
                finalLog = stripLogReadEnd(finalLog);
                if (!finalLog.isEmpty()) {
                    log = finalLog;
                }
            }
            if (!terminalMarker.isEmpty() && !log.contains(terminalMarker)) {
                log += "\n" + terminalMarker;
            }
            return "PREPARED_OK\n" + log;
        } catch (Throwable t) {
            String error = "ADB 执行失败：" + t;
            if (sink != null) {
                sink.log("[adb] " + error);
            }
            return error;
        }
    }

    public static String openRoot(Context ctx, Sink sink, String vivoMode) {
        return openRoot(ctx, sink, vivoMode, false);
    }

    public static String openRoot(Context ctx, Sink sink, String vivoMode,
                                  boolean preparedAlready) {
        synchronized (ROOT_LOCK) {
            if (rootStarting) {
                return "root Shell 正在启动";
            }
            if (rootStream != null && !rootStream.isClosed() && !rootReaderFinished) {
                return "已获得 root\nroot Shell 已经打开";
            }
            rootStarting = true;
        }

        try {
            if (!preparedAlready) {
                String prepared = prepare(ctx, sink);
                if (!prepared.startsWith("准备完成：")) {
                    return prepared;
                }
            } else {
                sink.log("[adb] 复用已准备的内核执行漏洞环境，跳过重复部署");
            }

            AdbLink link = AdbLink.get(ctx);
            closeRoot();
            prepareSystem(link, sink);
            AdbStream stream = link.openStream("shell:cd " + TMP + " && "
                    + vivoEnv(vivoMode) + "exec ./timer --conf timer.conf shell");
            synchronized (ROOT_LOCK) {
                rootStream = stream;
                rootOutput = new StringBuilder();
                rootReaderFinished = false;
            }
            Thread reader = new Thread(() -> readRootStream(stream, sink), "TimerRoot-AdbRoot");
            reader.setDaemon(true);
            reader.start();

            long end = System.currentTimeMillis() + 60_000L;
            while (System.currentTimeMillis() < end) {
                String output = rootOutput();
                if (output.contains("uid=0")) {
                    Thread.sleep(600);
                    return "已获得 root\n";
                }
                if (output.contains("shell exec failed") || output.contains("child uid is not 0")
                        || output.contains("parking without reap")) {
                    closeRoot();
                    return "未获得 root\n";
                }
                synchronized (ROOT_LOCK) {
                    if (rootReaderFinished) {
                        break;
                    }
                }
                Thread.sleep(200);
            }
            String output = rootOutput();
            closeRoot();
            return output.contains("uid=0") ? "已获得 root\n" : "未获得 root\n";
        } catch (Throwable t) {
            closeRoot();
            return "打开 root Shell 失败：" + t;
        } finally {
            synchronized (ROOT_LOCK) {
                rootStarting = false;
            }
        }
    }

    public static String closeRoot() {
        AdbStream stream;
        synchronized (ROOT_LOCK) {
            stream = rootStream;
            rootStream = null;
            rootReaderFinished = true;
        }
        if (stream == null) {
            return "没有活动的 ADB root Shell";
        }
        try {
            stream.close();
            return "已关闭 ADB root Shell";
        } catch (Throwable t) {
            return "关闭 ADB root Shell 失败：" + t;
        }
    }

    public static String suCheck(Context ctx) {
        try {
            AdbLink link = AdbLink.get(ctx);
            if (!link.ready()) {
                return "ADB 未连接";
            }
            return runSuId(link, 15);
        } catch (Throwable t) {
            return "ADB 执行失败：" + t;
        }
    }

    /**
     * 验证 su 是否可用。
     *
     * ksud late-load 刚返回 rc=0 时，su 往往还没落到 PATH 里，所以按 KSU 的几个实际位置
     * 逐个试，最后才退回裸 `su`。返回里带 PATH_SU= 行，便于日志定位是哪一份命中的。
     *
     * 0.86：/system/bin/su 排第一。实测它才是真正命中的那份（日志 PATH_SU=/system/bin/su），
     * 前面几个候选在 ColorOS 上根本不存在，白花了一次 timeout。快验证只有 5s 预算，
     * 一个不存在的路径就能吃掉 1s+。
     */
    private static String runSuId(AdbLink link, int timeoutSec) {
        String cmd = "for s in /system/bin/su /data/adb/ksu/bin/su /debug_ramdisk/su"
                + " /system/xbin/su /sbin/su; do "
                + "if [ -x \"$s\" ]; then echo PATH_SU=$s; toybox timeout 3 \"$s\" -c id 2>&1; exit 0; fi; "
                + "done; "
                + "echo PATH_SU=path; toybox timeout 3 su -c id 2>&1";
        String r = link.exec(cmd, timeoutSec).trim();
        return r.isEmpty() ? "su 无输出（未加载）" : r;
    }

    /** 提权结果页只需一次轻量 su 验证，详细诊断留给手动复验按钮。 */
    public static String suQuickCheck(Context ctx) {
        try {
            AdbLink link = AdbLink.get(ctx);
            if (!link.ready()) {
                return "ADB 未连接";
            }
            return runSuId(link, 5);
        } catch (Throwable t) {
            return "ADB 快速 su 验证失败：" + t;
        }
    }

    public static String info(Context ctx) {
        try {
            AdbLink link = AdbLink.get(ctx);
            /* refreshAdbStatus() 已经做过一次 shell 探测；这里仅检查连接，
             * 避免回到主界面时再开一条无意义的 echo 流。 */
            if (!link.ready()) {
                return "ADB 未连接";
            }
            /* 所有卡片字段一次取回。旧版逐条开 ADB shell，su 和整份日志的
             * 超时会叠加到几十秒，尤其是在无线调试刚授权的瞬间。 */
            String raw = link.exec(
                    "printf '__TR_SELINUX__\\n'; getenforce 2>/dev/null; "
                    + "printf '__TR_SECCOMP__\\n'; "
                    + "grep -m1 Seccomp /proc/self/status | awk '{print $2}'; "
                    + "printf '__TR_SU__\\n'; toybox timeout 2 su -c id 2>&1; "
                    + "printf '__TR_LOG__\\n'; tail -c 32768 " + TMP
                    + "/timer.log 2>/dev/null; "
                    + "printf '__TR_OVERRIDE__\\n'; cat " + KSUD_OVERRIDE
                    + " 2>/dev/null; printf '__TR_PKG__\\n'; cat " + KSUD_PKG
                    + " 2>/dev/null; printf '__TR_END__\\n'", 8);
            String selinux = firstLine(section(raw, "__TR_SELINUX__", "__TR_SECCOMP__"));
            String seccomp = firstLine(section(raw, "__TR_SECCOMP__", "__TR_SU__"));
            String su = section(raw, "__TR_SU__", "__TR_LOG__").trim();
            String log = section(raw, "__TR_LOG__", "__TR_OVERRIDE__");
            String ksud = "not loaded";
            Matcher version = Pattern.compile("(?:version=|\\[ksu\\] ver=)([^\\n]*)")
                    .matcher(log);
            if (version.find()) {
                ksud = version.group(1).trim();
            } else if (selinux.contains("Permissive")) {
                ksud = "missing";
            }
            boolean rooted = su.contains("uid=0");
            boolean ksuActive = rooted && su.contains("u:r:ksu:s0");
            String manual = firstLine(section(raw, "__TR_OVERRIDE__", "__TR_PKG__"));
            String manager = manual;
            if (manager.isEmpty()) {
                manager = firstLine(section(raw, "__TR_PKG__", "__TR_END__"));
            }
            if (manager.isEmpty()) {
                manager = "auto";
            } else if (manual.isEmpty()) {
                manager = "auto:" + manager;
            } else {
                manager = "manual:" + manager;
            }
            return "build=" + BuildConfig.VERSION_NAME + "\nselinux=" + (selinux.isEmpty() ? "unknown" : selinux)
                    + "\nseccomp=" + (seccomp.isEmpty() ? "unknown" : seccomp)
                    + "\nksud=" + ksud + "\nksu=" + (ksuActive ? "active" : "not loaded")
                    + "\nmgr=" + manager + "\nroot=" + (rooted ? "1" : "0") + "\n";
        } catch (Throwable t) {
            return "ADB info failed: " + t;
        }
    }

    private static String section(String raw, String start, String end) {
        if (raw == null) {
            return "";
        }
        int a = raw.indexOf(start);
        if (a < 0) {
            return "";
        }
        a += start.length();
        while (a < raw.length() && (raw.charAt(a) == '\r' || raw.charAt(a) == '\n')) {
            a++;
        }
        int b = raw.indexOf(end, a);
        return (b < 0 ? raw.substring(a) : raw.substring(a, b)).trim();
    }

    public static String ksuManagers(Context ctx) {
        try {
            AdbLink link = AdbLink.get(ctx);
            if (!link.shellReady()) {
                return "";
            }
            StringBuilder result = new StringBuilder();
            java.util.HashSet<String> seen = new java.util.HashSet<>();
            for (String[] apk : listManagerApks(link)) {
                if (!seen.add(apk[1])) {
                    continue;
                }
                String source = apk.length > 2 ? apk[2] : "libksud.so";
                result.append(apk[1]).append('\t').append(apk[0]).append('\t')
                        .append(source).append('\n');
            }
            return result.toString();
        } catch (Throwable t) {
            return "";
        }
    }

    public static String setKsuManager(Context ctx, String pkg) {
        try {
            AdbLink link = AdbLink.get(ctx);
            if (!link.shellReady()) {
                return "ADB shell 不可用";
            }
            if (pkg == null || pkg.isEmpty() || "auto".equals(pkg)) {
                link.exec("rm -f " + KSUD_OVERRIDE + " " + KSUD_PATH + " " + KSUD_PKG
                        + " " + KSUD_LEGACY + " " + KSUD_LEGACY + ".new", 10);
                return "已恢复自动识别（下次 Root 操作时扫描）";
            }
            if (!pkg.matches("[A-Za-z0-9._]+")) {
                return "包名不合法：" + pkg;
            }
            List<String> apks = packageApks(link, pkg);
            if (apks.isEmpty()) {
                return "指定的 " + pkg + " 未安装";
            }
            String selected = "";
            for (String apk : apks) {
                selected = adoptKsud(link, apk, pkg);
                if (selected.contains("KSUD_OK")) {
                    break;
                }
            }
            if (selected.isEmpty() || !selected.contains("KSUD_OK")) {
                return "指定的 " + pkg + " 中没有可用的 ksud 原始库路径：" + selected.trim();
            }
            String saved = link.exec("printf '%s' " + quote(pkg) + " > "
                    + KSUD_OVERRIDE + " && echo OVERRIDE_OK", 10);
            return saved.contains("OVERRIDE_OK")
                    ? "已指定 " + pkg + "\n" + selected.trim()
                    : "ksud 路径已记录，但管理器覆盖设置失败：" + saved.trim();
        } catch (Throwable t) {
            return "指定管理器失败：" + t;
        }
    }

    public static String rootdExec(Context ctx, String cmd) {
        try {
            AdbLink link = AdbLink.get(ctx);
            if (!link.shellReady()) {
                return "ADB shell 不可用";
            }
            String r = link.exec("cd " + TMP + " && ./timer rootd " + quote(cmd.trim()), 30).trim();
            return r.isEmpty() ? "rootd 无输出" : r;
        } catch (Throwable t) {
            return "rootd 执行失败：" + t;
        }
    }

    /**
     * 读当前 SELinux 状态。
     *
     * 直接读 /sys/fs/selinux/enforce（内容是 0 / 1），比 getenforce 稳：
     *   - getenforce 要先 exec 一个二进制，su 域切了之后可能 EACCES
     *   - setenforce 1 之后 rootd 自己会失去权限，走 rootd 读会拿到空
     * 所以这里先试裸 shell（Enforcing 下 /sys/fs/selinux/enforce 是
     * 0644 root:root，shell 读不到），再试 su，最后才试 rootd。
     *
     * 返回 "Permissive" / "Enforcing" / "Disabled" / ""（读不到）。
     */
    public static String selinuxState(Context ctx) {
        try {
            AdbLink link = AdbLink.get(ctx);
            if (!link.shellReady()) {
                return "";
            }
            String r = link.exec("cat /sys/fs/selinux/enforce 2>&1", 6);
            String v = selFromEnforceFile(r);
            if (!v.isEmpty()) {
                return v;
            }
            r = link.exec("/system/bin/su -c 'cat /sys/fs/selinux/enforce' 2>&1", 8);
            v = selFromEnforceFile(r);
            if (!v.isEmpty()) {
                return v;
            }
            r = link.exec("cd " + TMP + " && ./timer rootd 'cat /sys/fs/selinux/enforce' 2>&1", 8);
            v = selFromEnforceFile(r);
            if (!v.isEmpty()) {
                return v;
            }
            return normalizeSel(link.exec("/system/bin/su -c getenforce 2>&1", 8));
        } catch (Throwable t) {
            return "";
        }
    }

    /** "/sys/fs/selinux/enforce" 的内容只有 0 或 1，带其他噪声时按行找。 */
    private static String selFromEnforceFile(String r) {
        if (r == null) {
            return "";
        }
        for (String line : r.split("\n")) {
            String s = line.trim();
            if ("0".equals(s)) {
                return "Permissive";
            }
            if ("1".equals(s)) {
                return "Enforcing";
            }
        }
        return "";
    }

    private static String normalizeSel(String r) {
        if (r == null) {
            return "";
        }
        if (r.contains("Permissive")) {
            return "Permissive";
        }
        if (r.contains("Enforcing")) {
            return "Enforcing";
        }
        if (r.contains("Disabled")) {
            return "Disabled";
        }
        return "";
    }

    /**
     * 切换 SELinux 宽容模式。
     *
     * 写法：su 直接写 /sys/fs/selinux/enforce（0/1），比 setenforce 少一层 exec。
     * 写完回读确认，读不到就重试几次（状态切换有微小延迟）。
     *
     * 返回可读结果；末尾一行固定是 "结果：<状态>"，调用方按 contains 判断。
     */
    public static String setSelinuxPermissive(Context ctx, boolean permissive) {
        String arg = permissive ? "0" : "1";
        String want = permissive ? "Permissive" : "Enforcing";
        StringBuilder sb = new StringBuilder();
        try {
            AdbLink link = AdbLink.get(ctx);
            if (!link.shellReady()) {
                return "结果：ADB shell 不可用";
            }
            /* ① su 直接写 sysfs —— 最直接，不依赖 rootd 活着 */
            String w1 = link.exec(
                    "/system/bin/su -c 'echo " + arg + " > /sys/fs/selinux/enforce' 2>&1", 10);
            sb.append("[su>sysfs] ").append(w1 == null ? "" : w1.trim()).append('\n');
            String after = waitSel(link, want, 5);
            if (want.equals(after)) {
                return sb + "结果：" + after;
            }
            /* ② su 调 setenforce */
            String w2 = link.exec("/system/bin/su -c 'setenforce " + arg + "' 2>&1", 10);
            sb.append("[su>setenforce] ").append(w2 == null ? "" : w2.trim()).append('\n');
            after = waitSel(link, want, 5);
            if (want.equals(after)) {
                return sb + "结果：" + after;
            }
            /* ③ rootd */
            String w3 = link.exec(
                    "cd " + TMP + " && ./timer rootd " + quote("setenforce " + arg) + " 2>&1", 10);
            sb.append("[rootd] ").append(w3 == null ? "" : w3.trim()).append('\n');
            after = waitSel(link, want, 5);
            if (want.equals(after)) {
                return sb + "结果：" + after;
            }
            sb.append("结果：").append(after.isEmpty() ? "读不到（没权限）" : after);
            return sb.toString();
        } catch (Throwable t) {
            return "结果：切换异常 " + t;
        }
    }

    /**
     * 轮询等 SELinux 状态变成 want，最多等 attempts 次（每次约 120ms）。
     * 读不到也继续等，避免写完后立刻读返回空就判定失败。
     */
    private static String waitSel(AdbLink link, String want, int attempts) {
        String last = "";
        for (int i = 0; i < attempts; i++) {
            try {
                String r = link.exec("/system/bin/su -c 'cat /sys/fs/selinux/enforce' 2>&1", 6);
                String v = selFromEnforceFile(r);
                if (v.isEmpty()) {
                    r = link.exec("cat /sys/fs/selinux/enforce 2>&1", 4);
                    v = selFromEnforceFile(r);
                }
                if (!v.isEmpty()) {
                    last = v;
                    if (want.equals(v)) {
                        return v;
                    }
                }
            } catch (Throwable ignored) {
                /* 继续重试 */
            }
            try {
                Thread.sleep(120);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
        return last;
    }

    public static String run(Context ctx, String args) {
        try {
            if (args == null || !args.trim().matches("[A-Za-z0-9_-]+(?:\\s+[0-9]+)?")) {
                return "无效的 timer 参数";
            }
            AdbLink link = AdbLink.get(ctx);
            if (!link.shellReady()) {
                return "ADB shell 不可用";
            }
            return link.exec("cd " + TMP + " && ./timer --conf timer.conf " + args.trim(), 90);
        } catch (Throwable t) {
            return "ADB 执行失败：" + t;
        }
    }

    public static String exec(Context ctx, String command) {
        try {
            AdbLink link = AdbLink.get(ctx);
            if (!link.shellReady()) {
                return "ADB shell 不可用";
            }
            return link.exec(command, 30);
        } catch (Throwable t) {
            return "ADB 执行失败：" + t;
        }
    }

    public static String exportLog(Context ctx) {
        try {
            AdbLink link = AdbLink.get(ctx);
            if (!link.shellReady()) {
                return "ADB shell 不可用";
            }
            File ext = ctx.getExternalFilesDir(null);
            if (ext == null) {
                return "外部目录不可用";
            }
            File out = new File(ext, "timer.log");
            String result = link.exec("cp -f " + TMP + "/timer.log "
                    + quote(out.getAbsolutePath()) + " && echo EXPORT_OK", 20);
            return result.contains("EXPORT_OK")
                    ? "日志已导出：" + out.getAbsolutePath()
                    : "日志导出失败：" + result.trim();
        } catch (Throwable t) {
            return "日志导出失败：" + t;
        }
    }

    public static String importConf(Context ctx, String name, String text) {
        try {
            if (text == null || text.trim().isEmpty()) {
                return "导入失败：文件是空的";
            }
            String rel = confRelease(text);
            if (rel == null) {
                return "导入失败：没找到 release = \"…\" 这一行，这不像 TimerUAF 的 conf";
            }
            for (String key : new String[]{"timer_site", "selinux_state", "task_cred_off",
                    "copy_process_low21", "task_alloc_bytes", "ksu_kmi"}) {
                if (!Pattern.compile("(?m)^\\s*" + key + "\\s*=").matcher(text).find()) {
                    return "导入失败：缺少必填字段 " + key;
                }
            }

            File dir = new File(ctx.getFilesDir(), "conf.d");
            if (!dir.isDirectory() && !dir.mkdirs()) {
                return "导入失败：建不了目录 " + dir;
            }
            String safe = (name == null || name.trim().isEmpty() ? rel : name.trim())
                    .replaceAll("[^A-Za-z0-9._-]", "_");
            if (!safe.endsWith(".conf")) {
                safe += ".conf";
            }
            File out = new File(dir, safe);
            write(out, text.getBytes("UTF-8"));

            String release = "未连接";
            try {
                AdbLink link = AdbLink.get(ctx);
                if (link.shellReady()) {
                    release = firstLine(link.exec("uname -r", 10));
                }
            } catch (Throwable ignored) {
            }
            return "已导入 " + out.getAbsolutePath() + "（" + out.length() + " 字节）\n"
                    + "  release = " + rel + "\n"
                    + (rel.equals(release) ? "  与本机一致，会用于准备"
                    : "  当前本机为 " + release + "，准备时会按 release 匹配");
        } catch (Throwable t) {
            return "导入失败：" + t;
        }
    }

    private static String confRelease(String text) {
        Matcher matcher = Pattern.compile("(?m)^\\s*release\\s*=\\s*\"([^\"]+)\"")
                .matcher(text == null ? "" : text);
        return matcher.find() ? matcher.group(1).trim() : null;
    }

    private static String prepareKsud(AdbLink link) {
        String override = firstLine(link.exec("cat " + KSUD_OVERRIDE + " 2>/dev/null; "
                + "echo; echo " + KSUD_CHECK_END, 3, KSUD_CHECK_END));
        return prepareKsud(link, override, "");
    }

    private static String prepareKsud(AdbLink link, String override, String cachedPkg) {
        override = firstLine(override);
        if (!override.isEmpty()) {
            if (!override.matches("[A-Za-z0-9._]+")) {
                return "ksud=指定管理器包名无效（" + override + "）";
            }
            List<String> apks = packageApks(link, override);
            if (apks.isEmpty()) {
                return "ksud=指定管理器未安装（" + override + "）";
            }
            for (String apk : apks) {
                String selected = adoptKsud(link, apk, override);
                if (selected.contains("KSUD_OK")) {
                    return "ksud 路径已刷新（手动指定 " + override + "，来源=" + apk + "）\n"
                            + selected.trim();
                }
            }
            return "ksud=指定包无可执行管理器库（" + override + "；已检查 "
                    + apks.size() + " 个 base/split APK）";
        }

        String cached = cachedKsud(link);
        if (!cached.isEmpty()) {
            return cached;
        }
        return prepareKsudAuto(link);
    }

    /** 先校验当前安装路径缓存；过期或缺失时再做一次全包动态扫描。 */
    private static String prepareKsudForRun(AdbLink link) {
        String override = firstLine(link.exec("cat " + KSUD_OVERRIDE + " 2>/dev/null; echo; echo "
                + KSUD_CHECK_END, 3, KSUD_CHECK_END));
        return prepareKsud(link, override, "");
    }

    /** 缓存只保存原安装路径；验证它仍属于该包当前 base/split 安装目录。 */
    private static String cachedKsud(AdbLink link) {
        String command = "P=$(cat " + KSUD_PATH + " 2>/dev/null); PKG=$(cat " + KSUD_PKG
                + " 2>/dev/null); A=$(pm path \"$PKG\" 2>/dev/null | head -1 | cut -d: -f2); "
                + "D=${A%/*}; case \"$P\" in \"$D\"/lib/*) "
                + "[ -n \"$PKG\" ] && [ -x \"$P\" ] && printf 'KSUD_CACHE\\n%s\\n%s\\n' \"$PKG\" \"$P\";; esac; "
                + "echo " + KSUD_CHECK_END;
        String state = link.exec(command, 5, KSUD_CHECK_END);
        String[] rows = state.split("\\n");
        if (rows.length < 3 || !"KSUD_CACHE".equals(rows[0].trim())) {
            return "";
        }
        String pkg = firstLine(rows[1]);
        String path = firstLine(rows[2]);
        return "ksud=" + path + "（当前管理器原始安装路径"
                + (pkg.isEmpty() ? "" : "，pkg=" + pkg) + "）";
    }

    private static String prepareKsudAuto(AdbLink link) {
        for (String[] apk : listManagerApks(link)) {
            String selected = adoptKsudPath(link, apk[2], apk[1]);
            if (selected.contains("KSUD_OK")) {
                return "ksud 自动识别 " + apk[1] + "（直用原安装库）\n" + selected.trim();
            }
        }
        return "ksud=none（所有已安装包及 split APK 的 nativeLibraryDir 中均未发现 libksud.so 或 ≥1 MiB ELF .so）";
    }

    /** 设备 ABI 顺序中优先精确 libksud.so，再用 ≥1 MiB 最大 ELF .so 兜底。 */
    private static String ksudFinderShellFunction() {
        return "find_ksud() { D=$1; ABIS=$2; "
                + "for abi in $ABIS; do case \"$abi\" in arm64-v8a) dirs=\"$abi arm64\";; "
                + "armeabi-v7a) dirs=\"$abi arm\";; *) dirs=\"$abi\";; esac; "
                + "for dir in $dirs; do p=\"$D/lib/$dir/libksud.so\"; "
                + "[ -x \"$p\" ] && { printf '%s\\n' \"$p\"; return 0; }; done; done; "
                + "best=; bestsize=1048575; "
                + "for abi in $ABIS; do case \"$abi\" in arm64-v8a) dirs=\"$abi arm64\";; "
                + "armeabi-v7a) dirs=\"$abi arm\";; *) dirs=\"$abi\";; esac; "
                + "for dir in $dirs; do for p in \"$D/lib/$dir/\"*.so; do "
                + "[ -f \"$p\" ] || continue; size=$(stat -c %s \"$p\" 2>/dev/null); "
                + "case \"$size\" in ''|*[!0-9]*) continue;; esac; "
                + "[ \"$size\" -ge 1048576 ] || continue; "
                + "if [ \"$size\" -gt \"$bestsize\" ]; then best=$p; bestsize=$size; fi; "
                + "done; done; done; [ -n \"$best\" ] && [ -x \"$best\" ] "
                + "&& printf '%s\\n' \"$best\"; }\n";
    }

    private static String installedKsudPath(AdbLink link, String apk) {
        String command = ksudFinderShellFunction() + "APK=" + quote(apk)
                + "; D=${APK%/*}; ABIS=$(getprop ro.product.cpu.abilist 2>/dev/null | tr ',' ' '); "
                + "[ -n \"$ABIS\" ] || ABIS=$(getprop ro.product.cpu.abi 2>/dev/null); "
                + "find_ksud \"$D\" \"$ABIS\"; echo " + KSUD_CHECK_END;
        String result = link.exec(command, 10, KSUD_CHECK_END);
        return firstLine(result);
    }

    /** Enumerate installed packages and split APK dirs; no package-name allowlist. */
    private static List<String[]> listManagerApks(AdbLink link) {
        ArrayList<String[]> apks = new ArrayList<>();
        String scan = ksudFinderShellFunction() + "pm list packages -f 2>/dev/null | while IFS= read -r row; do "
                + "case \"$row\" in package:*=*) ;; *) continue;; esac; "
                + "body=${row#package:}; pkg=${body##*=}; apk=${body%=*}; "
                + "case \"$apk\" in /*.apk) ;; *) continue;; esac; "
                + "d=${apk%/*}; abis=$(getprop ro.product.cpu.abilist 2>/dev/null | tr ',' ' '); "
                + "[ -n \"$abis\" ] || abis=$(getprop ro.product.cpu.abi 2>/dev/null); "
                + "found=$(find_ksud \"$d\" \"$abis\"); "
                + "[ -n \"$found\" ] && printf '%s\\t%s\\t%s\\n' \"$pkg\" \"$apk\" \"$found\"; "
                + "done; done; echo " + KSUD_SCAN_END;
        String listing = link.exec(scan, 180, KSUD_SCAN_END);
        for (String line : listing.split("\\n")) {
            line = line.trim();
            if (line.isEmpty() || line.startsWith(KSUD_SCAN_END)) {
                continue;
            }
            String[] fields = line.split("\\t", 3);
            if (fields.length < 3 || !fields[0].matches("[A-Za-z0-9._]+")) {
                continue;
            }
            apks.add(new String[]{fields[1], fields[0], fields[2]});
        }
        Collections.sort(apks, (a, b) -> {
            boolean aExact = new File(a[2]).getName().equals("libksud.so");
            boolean bExact = new File(b[2]).getName().equals("libksud.so");
            int exact = Boolean.compare(!aExact, !bExact);
            if (exact != 0) {
                return exact;
            }
            int rank = Integer.compare(packageRank(a[1]), packageRank(b[1]));
            return rank != 0 ? rank : a[1].compareTo(b[1]);
        });
        return apks;
    }

    /** pm path returns the base APK and every installed split APK. */
    private static List<String> packageApks(AdbLink link, String pkg) {
        ArrayList<String> result = new ArrayList<>();
        String paths = link.exec("pm path " + quote(pkg) + " 2>/dev/null; echo; echo "
                + KSUD_CHECK_END, 4, KSUD_CHECK_END);
        for (String line : paths.split("\\n")) {
            line = line.trim();
            if (line.startsWith("package:")) {
                String apk = line.substring(8).trim();
                if (!apk.isEmpty() && !result.contains(apk)) {
                    result.add(apk);
                }
            }
        }
        return result;
    }

    private static String adoptKsud(AdbLink link, String apk, String pkg) {
        return adoptKsudPath(link, installedKsudPath(link, apk), pkg);
    }

    private static String adoptKsudPath(AdbLink link, String path, String pkg) {
        if (path == null || path.isEmpty()) {
            return "KSUD_MISSING";
        }
        String command = "P=" + quote(path) + "; PKG=" + quote(pkg) + "; "
                + "if [ -s \"$P\" ] && [ -x \"$P\" ]; then "
                + "printf '%s\\n' \"$P\" > " + KSUD_PATH + " && "
                + "printf '%s\\n' \"$PKG\" > " + KSUD_PKG + " && "
                + "rm -f " + KSUD_LEGACY + " " + KSUD_LEGACY + ".new && echo KSUD_OK; "
                + "else echo KSUD_MISSING; fi; echo " + KSUD_CHECK_END;
        return link.exec(command, 10, KSUD_CHECK_END);
    }

    private static int packageRank(String pkg) {
        for (int i = 0; i < KSU_PACKAGES.length; i++) {
            if (KSU_PACKAGES[i].equals(pkg)) {
                return i;
            }
        }
        return KSU_PACKAGES.length;
    }

    private static String rootOutput() {
        synchronized (ROOT_LOCK) {
            return rootOutput.toString();
        }
    }

    private static void readRootStream(AdbStream stream, Sink sink) {
        byte[] buf = new byte[4096];
        try {
            int n;
            while ((n = stream.read(buf, 0, buf.length)) > 0) {
                String chunk = new String(buf, 0, n, "UTF-8");
                synchronized (ROOT_LOCK) {
                    if (rootStream == stream) {
                        rootOutput.append(chunk);
                        if (rootOutput.length() > 256 * 1024) {
                            rootOutput.delete(0, rootOutput.length() - 256 * 1024);
                        }
                    }
                }
                if (sink != null && !chunk.trim().isEmpty()) {
                    sink.log(chunk.trim());
                }
            }
        } catch (Throwable t) {
            if (sink != null && !stream.isClosed()) {
                sink.log("[adb] root Shell 日志流中断：" + t);
            }
        } finally {
            synchronized (ROOT_LOCK) {
                if (rootStream == stream) {
                    rootReaderFinished = true;
                }
            }
        }
    }

    private static boolean looksLikeRelease(String s) {
        return s.matches("[0-9]+\\.[0-9]+\\.[0-9]+.*");
    }

    private static byte[] readBytes(File f) {
        try (InputStream in = new FileInputStream(f)) {
            return readAll(in);
        } catch (Throwable t) {
            return null;
        }
    }

    private static String firstLine(String s) {
        if (s == null) {
            return "";
        }
        for (String line : s.split("\\n")) {
            String t = line.trim();
            if (!t.isEmpty() && !t.startsWith("ADB_ERROR")) {
                return t;
            }
        }
        return "";
    }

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

    private static String stripLogReadEnd(String output) {
        if (output == null || output.isEmpty()) {
            return "";
        }
        int marker = output.lastIndexOf(LOG_READ_END);
        return marker < 0 ? output : output.substring(0, marker);
    }

    private static String vivoEnv(String mode) {
        return ("1".equals(mode) || "0".equals(mode)) ? "TIMER_VIVO=" + mode + " " : "";
    }

    /**
     * 同上，但用 `env VAR=value ` 的命令形式。
     *
     * 前缀赋值只能跟简单命令，跟在 `(` 或 `&&` 之后带括号的组合会解析错
     * （设备实测 `TIMER_VIVO=0 ( … )` → `syntax error: unexpected '> '`）。
     * 所有拼进带子 shell 的命令串都用这个形式。
     */
    private static String vivoEnvCommandForm(String mode) {
        return ("1".equals(mode) || "0".equals(mode)) ? "env TIMER_VIVO=" + mode + " " : "";
    }

    private static String quote(String text) {
        return "'" + text.replace("'", "'\\''") + "'";
    }

    private static String seconds(long millis) {
        return String.format(java.util.Locale.US, "%.2f", millis / 1000.0);
    }

    private static byte[] readAsset(Context ctx, String name) {
        try (InputStream in = ctx.getAssets().open(name)) {
            return readAll(in);
        } catch (Throwable t) {
            return null;
        }
    }

    private static byte[] readAll(InputStream in) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[65536];
        int n;
        while ((n = in.read(buf)) > 0) {
            out.write(buf, 0, n);
        }
        return out.toByteArray();
    }

    private static void write(File f, byte[] data) throws Exception {
        File parent = f.getParentFile();
        if (parent != null && !parent.isDirectory() && !parent.mkdirs()) {
            throw new IllegalStateException("建不了目录 " + parent);
        }
        try (FileOutputStream out = new FileOutputStream(f)) {
            out.write(data);
        }
    }
}
