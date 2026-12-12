package com.kpgc.timerroot;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.BufferedWriter;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Runs inside the process that Shizuku starts as the shell user (uid 2000,
 * u:r:shell:s0), which is what the exploit needs for tracefs.
 */
public class UserService extends IUserService.Stub {

    /** 产品版本标记：与 APK versionName 共用固定版本源。 */
    private static final String BUILD = BuildConfig.VERSION_NAME;
    private static final String PKG = "com.kpgc.timerroot";
    private static final String BIN = "/data/local/tmp/timer";
    /** 默认 conf 路径；实际使用 confPath，写入失败时会换成备用名。 */
    private static final String CONF = "/data/local/tmp/timer.conf";
    /**
     * 当前实际生效的 conf 路径。
     *
     * 不能写死常量：/data/local/tmp 是全局目录，timer.conf 可能被别的身份
     * （比如某次用 root 跑出来的）创建成只读或别的属主。这时 shell 打开它
     * 会直接 EACCES，而目录本身是可写的 —— 删掉重建就行。删不掉就退到
     * 一个带 pid 的备用文件名，保证流程能继续。
     */
    private volatile String confPath = CONF;
    /** 导入的 conf 放这里：shell 可写，且重启后还在（不像 filesDir 只属于 app）。 */
    private static final String CONFDIR = "/data/local/tmp/conf.d";
    private static final String LOG = "/data/local/tmp/timer.log";
    /** Exact nativeLibraryDir path selected from the installed manager; never cache a copied ksud. */
    private static final String KSUD_PATH = "/data/local/tmp/ksud.path";
    private static final String KSUD_LEGACY = "/data/local/tmp/ksud";
    private static final String KSUD_PKG = "/data/local/tmp/ksud.pkg";
    /**
     * 手动指定的管理器包名；存在时优先于自动嗅探。
     * 自动嗅探已经能认任何带 libksud.so 的包，这里只是给"认错了"留一个出口：
     * 设备上同时装了两个管理器、或者某个普通 app 恰好打包了 libksud.so 时用得上。
     */
    private static final String KSU_OVERRIDE = "/data/local/tmp/ksud.pkg.override";
    private static final int MAX_OUTPUT = 20000;

    private Process rootProcess;
    private BufferedWriter rootInput;
    private final BlockingQueue<String> rootLines = new LinkedBlockingQueue<>();
    /** 最近一次成功采用的管理器包名，只用于 info() 展示。 */
    private String lastMgr = "";
    /**
     * vivo 收尾开关："1" 强制走、"0" 强制跳过、空 = 由 conf 的 vivo_disarm 决定。
     * 只影响 timer 的 TIMER_VIVO 环境变量；非 vivo 机型传 "0" 就完全等于旧行为。
     */
    private String vivoMode = "";

    public UserService() {
    }

    public UserService(android.content.Context context) {
    }

    @Override
    public void destroy() {
        closeRootInternal();
        System.exit(0);
    }

    @Override
    public void exit() {
        destroy();
    }

    @Override
    public String install(String apk) {
        try {
            // 准备阶段的必要前置：先清自己上次留下的临时文件。
            // 不清的话，timer.new 一旦被别的身份占用，本次写入就是 EACCES。
            // 这里不删 timer.log，用户还要看"上次运行日志"。
            cleanStaleTemp();
            String release = execOut("uname -r").trim();
            String confPicked = null;
            try (ZipFile zf = new ZipFile(apk)) {
                ZipEntry entry = zf.getEntry("assets/timer");
                if (entry == null) {
                    return "assets/timer not found in " + apk;
                }
                byte[] binData;
                try (InputStream in = zf.getInputStream(entry)) {
                    binData = readBytes(in);
                }
                String tmp = writeBinaryRobust(binData);
                // The old binary may still be mapped by a parked process; rename
                // over it instead of writing in place (ETXTBSY).
                Process move = Runtime.getRuntime().exec(new String[]{"/system/bin/sh",
                        "-c", "chmod 755 " + tmp + " && mv -f " + tmp + " " + BIN});
                move.waitFor();

                /* 只使用 release 与 uname -r 完全匹配的外部导入配置；APK 不打包机型配置。 */
                byte[] confData = null;
                String imported = pickExternalConf(release);
                if (imported != null) {
                    try (FileInputStream in = new FileInputStream(imported)) {
                        confData = readBytes(in);
                    }
                    if (confData != null && confData.length > 0) {
                        confPicked = imported;
                    }
                }
                if (confPicked == null) {
                    /*
                     * 不从 APK 或其他 release 猜配置；缺配置时停止准备，避免偏移错配。
                     */
                    return "conf=none（没有与 release=" + release
                            + " 匹配的配置；请导入匹配配置，或从 OTA/boot.img 推导后导入）";
                }
                confPath = writeConf(confData);
            }
            String carried = backupPreviousLog();
            return "已安装 " + new File(BIN).length() + " 字节，release=" + release
                    + ", conf=" + (confPicked == null ? "none" : confPicked)
                    + " (uid=" + android.system.Os.getuid() + ")\n" + prepareKsudForInstall()
                    + "\n" + prepareSystem() + (carried.isEmpty() ? "" : "\n" + carried);
        } catch (Throwable t) {
            return "安装失败：" + t;
        }
    }

    @Override
    public String setVivoMode(String mode) {
        if ("1".equals(mode) || "0".equals(mode)) {
            vivoMode = mode;
        } else {
            vivoMode = "";
        }
        return "vivo=" + (vivoMode.isEmpty() ? "conf" : vivoMode);
    }

    /** 把开关塞进子进程环境；空串表示不下发，交给 conf。 */
    private void applyVivoEnv(ProcessBuilder pb) {
        if (!vivoMode.isEmpty()) {
            pb.environment().put("TIMER_VIVO", vivoMode);
        }
    }

    @Override
    public String run(String args) {
        try {
            ProcessBuilder pb = new ProcessBuilder(
                    "/system/bin/sh", "-c",
                    BIN + " --conf " + confPath + " " + args + " 2>&1");
            pb.directory(new File("/data/local/tmp"));
            pb.redirectErrorStream(true);
            applyVivoEnv(pb);
            Process p = pb.start();
            String text = readAll(p.getInputStream());
            if (!p.waitFor(90, TimeUnit.SECONDS)) {
                return text + "\n[超时] 90 秒仍未结束 —— 不要 kill，重启清理";
            }
            return text;
        } catch (Throwable t) {
            return "运行失败：" + t;
        }
    }

    @Override
    public String runDetached(String args) {
        try {
            String env = vivoMode.isEmpty() ? "" : "TIMER_VIVO=" + vivoMode + " ";
            String cmd = "cd /data/local/tmp && " + env + "setsid " + BIN + " --conf " + confPath
                    + " " + args + " >" + LOG + " 2>&1 </dev/null &";
            Runtime.getRuntime().exec(new String[]{"/system/bin/sh", "-c", cmd});
            Thread.sleep(500);
            return readLogTail();
        } catch (Throwable t) {
            return "启动失败：" + t;
        }
    }

    @Override
    public String readLog() {
        try (FileInputStream in = new FileInputStream(LOG)) {
            // 1 MB 上限：原来的 20 KB 只读了文件头，fake 路线最关键的结尾会被裁掉
            return readAll(in, 1024 * 1024);
        } catch (Throwable t) {
            return "";
        }
    }

    @Override
    public String readLogTail() {
        final int maxBytes = 32 * 1024;
        try {
            File file = new File(LOG);
            long length = file.length();
            long start = Math.max(0, length - maxBytes);
            try (FileInputStream in = new FileInputStream(file)) {
                long skipped = 0;
                while (skipped < start) {
                    long n = in.skip(start - skipped);
                    if (n <= 0) {
                        break;
                    }
                    skipped += n;
                }
                return readAll(in, maxBytes);
            }
        } catch (Throwable t) {
            return "";
        }
    }

    @Override
    public String suQuickCheck() {
        try {
            String first = shell("timeout 3 su -c id 2>&1").trim();
            if (first.contains("uid=0")) {
                return first;
            }
            String fallback = shell("timeout 3 /data/adb/ksu/bin/su -c id 2>&1").trim();
            return fallback.isEmpty() ? first : fallback;
        } catch (Throwable t) {
            return "su 快速验证失败：" + t;
        }
    }

    @Override
    public String openRoot() {
        if (rootProcess != null && rootProcess.isAlive()) {
            return "root Shell 已经打开";
        }
        try {
            ProcessBuilder pb = new ProcessBuilder(BIN, "--conf", confPath, "shell");
            pb.directory(new File("/data/local/tmp"));
            pb.redirectErrorStream(true);
            applyVivoEnv(pb);
            rootProcess = pb.start();
            rootInput = new BufferedWriter(
                    new OutputStreamWriter(rootProcess.getOutputStream()));
            final BufferedReader reader = new BufferedReader(
                    new InputStreamReader(rootProcess.getInputStream()));
            rootLines.clear();
            Thread pump = new Thread(() -> {
                try {
                    String line;
                    while ((line = reader.readLine()) != null) {
                        rootLines.offer(line);
                    }
                } catch (IOException ignored) {
                }
            });
            pump.setDaemon(true);
            pump.start();
            Thread.sleep(700);
            StringBuilder out = new StringBuilder();
            boolean rooted = false;
            long deadline = System.currentTimeMillis() + 60000;
            long grace = 0;
            while (System.currentTimeMillis() < deadline) {
                String line = rootLines.poll(200, TimeUnit.MILLISECONDS);
                if (line == null) {
                    if (rooted && grace > 0 && System.currentTimeMillis() > grace) {
                        break;
                    }
                    continue;
                }
                out.append(line).append('\n');
                if (!rooted && line.contains("uid=0(root)")) {
                    rooted = true;
                    // shell 启动时紧接着还会打 Uid/Gid/Cap 和 SELinux 上下文，
                    // 立刻 break 会把这几行丢掉，留 1.2 秒收尾。
                    grace = System.currentTimeMillis() + 1200;
                    continue;
                }
                if (!rooted && (line.contains("shell exec failed")
                        || line.contains("parking without reap"))) {
                    break;
                }
            }
            return (rooted ? "已获得 root\n" : "未获得 root\n")
                    + out.toString().trim();
        } catch (Throwable t) {
            return "打开 root Shell 失败：" + t;
        }
    }

    @Override
    public String execRoot(String cmd) {
        if (rootProcess == null || !rootProcess.isAlive()) {
            return "root Shell 未打开";
        }
        try {
            rootInput.write(cmd + " 2>&1\necho __END__\n");
            rootInput.flush();
            StringBuilder sb = new StringBuilder();
            long deadline = System.currentTimeMillis() + 30000;
            while (System.currentTimeMillis() < deadline) {
                String line = rootLines.poll(200, TimeUnit.MILLISECONDS);
                if (line == null) {
                    continue;
                }
                if (line.equals("__END__")) {
                    break;
                }
                sb.append(line).append('\n');
            }
            return sb.toString();
        } catch (Throwable t) {
            return "命令执行失败：" + t;
        }
    }

    @Override
    public String closeRoot() {
        closeRootInternal();
        return "root shell closed";
    }

    /** SELinux / Seccomp / ksud, as shown on the home card. */
    @Override
    public String info() {
        String selinux = execOut("getenforce");
        String seccomp = execOut("grep -m1 Seccomp /proc/self/status | awk '{print $2}'");
        String ksud = "not loaded";
        Matcher m = Pattern.compile("(?:version=|\\[ksu\\] ver=)([^\\n]*)")
                .matcher(readLogTail());
        if (m.find()) {
            ksud = m.group(1).trim();
        } else if (selinux.contains("Permissive")) {
            ksud = "missing";
        }
        String ksu = suId() != null ? "active" : "not loaded";
        String manual = ksuOverride();
        String mgr = manual.isEmpty()
                ? (lastMgr.isEmpty() ? "auto" : "auto:" + lastMgr)
                : "manual:" + manual;
        return "build=" + BUILD + "\nselinux=" + selinux + "\nseccomp=" + seccomp
                + "\nksud=" + ksud + "\nksu=" + ksu + "\nmgr=" + mgr + "\n";
    }

    /**
     * 导出日志。优先写应用侧那份（所有路线都有：shell、诊断、KSU），
     * 再把 /data/local/tmp/timer.log 里的原生输出追加在后面。
     * shell 在 sdcard_rw 组里，可以直接写 FUSE 目录。
     */
    @Override
    public String exportLog(String uiText) {
        try {
            String ts = new java.text.SimpleDateFormat("MMdd-HHmmss", java.util.Locale.US)
                    .format(new java.util.Date());
            StringBuilder sb = new StringBuilder();
            if (uiText != null && !uiText.isEmpty()) {
                sb.append(uiText);
                if (!uiText.endsWith("\n")) {
                    sb.append('\n');
                }
            }
            String raw = "";
            File f = new File(LOG);
            if (f.isFile() && f.length() > 0) {
                sb.append("\n===== /data/local/tmp/timer.log =====\n");
                try (FileInputStream in = new FileInputStream(f)) {
                    sb.append(readAll(in, 1024 * 1024));
                }
            }
            byte[] data = sb.toString().getBytes("UTF-8");
            String[] dirs = {"/sdcard/Download", "/sdcard", "/data/local/tmp"};
            for (String d : dirs) {
                String out = d + "/timer-" + ts + ".log";
                try (FileOutputStream fo = new FileOutputStream(out)) {
                    fo.write(data);
                } catch (Throwable ignored) {
                    continue;
                }
                File o = new File(out);
                if (o.isFile() && o.length() > 0) {
                    return "日志已导出：" + out + "（" + o.length() + " 字节）";
                }
            }
            return "导出失败：没有可写目录，可用 adb pull " + LOG;
        } catch (Throwable t) {
            return "导出失败：" + t;
        }
    }

    /**
     * 通过 rootd 执行命令。
     *
     * rootd 的 socket 是 0600 / shell(2000)，所以 App 自己连不上 —— 必须由
     * 这个跑在 shell 域的用户服务代连。这也顺便把权限面收窄成"只有 shell"。
     */
    @Override
    public String rootdExec(String cmd) {
        android.net.LocalSocket sock = new android.net.LocalSocket();
        try {
            sock.connect(new android.net.LocalSocketAddress(
                    "/data/local/tmp/rootd.sock",
                    android.net.LocalSocketAddress.Namespace.FILESYSTEM));
            java.io.OutputStream os = sock.getOutputStream();
            os.write((cmd + "\n").getBytes("UTF-8"));
            os.flush();
            java.io.InputStream in = sock.getInputStream();
            byte[] buf = new byte[8192];
            StringBuilder sb = new StringBuilder();
            int n;
            while ((n = in.read(buf)) > 0) {
                sb.append(new String(buf, 0, n, "UTF-8"));
                int e = sb.indexOf("__END__\n");
                if (e >= 0) {
                    return sb.substring(0, e);
                }
                if (sb.length() > 262144) {
                    break;
                }
            }
            return sb.length() == 0 ? "" : sb.toString();
        } catch (Throwable t) {
            return "rootd 不可用：" + t;
        } finally {
            try {
                sock.close();
            } catch (Throwable ignored) {
            }
        }
    }

    /**
     * 在 /data/local/tmp/conf.d 里找 release 与 uname -r 完全一致的那份。
     * 用 grep 一次拿到「路径:声明」，避免逐个读文件。
     */
    private String pickExternalConf(String release) {
        String listing = shell("mkdir -p " + CONFDIR + " 2>/dev/null; "
                + "grep -H '^[[:space:]]*release[[:space:]]*=' " + CONFDIR
                + "/*.conf 2>/dev/null");
        Pattern p = Pattern.compile("release\\s*=\\s*\"([^\"]+)\"");
        for (String line : listing.split("\n")) {
            int c = line.indexOf(':');
            if (c <= 0) {
                continue;
            }
            Matcher m = p.matcher(line.substring(c + 1));
            if (m.find() && m.group(1).equals(release)) {
                return line.substring(0, c).trim();
            }
        }
        return null;
    }

    /**
     * 导入一份 conf（文本由 App 侧从文件选择器读出后经 binder 传进来）。
     * 只做校验 + 落盘，不立刻生效 —— 下次「准备」时按 release 匹配取用。
     */
    @Override
    public String importConf(String name, String text) {
        try {
            if (text == null || text.trim().isEmpty()) {
                return "导入失败：文件是空的";
            }
            Matcher m = Pattern.compile("(?m)^\\s*release\\s*=\\s*\"([^\"]+)\"")
                    .matcher(text);
            String rel = m.find() ? m.group(1).trim() : null;
            if (rel == null) {
                return "导入失败：没找到 release = \"…\" 这一行，这不像 TimerUAF 的 conf";
            }
            for (String k : new String[]{"timer_site", "selinux_state", "task_cred_off",
                    "copy_process_low21", "task_alloc_bytes", "ksu_kmi"}) {
                if (!Pattern.compile("(?m)^\\s*" + k + "\\s*=").matcher(text).find()) {
                    return "导入失败：缺少必填字段 " + k + "（二进制会拒绝启动）";
                }
            }
            File dir = new File(CONFDIR);
            if (!dir.isDirectory() && !dir.mkdirs()) {
                return "导入失败：建不了目录 " + CONFDIR;
            }
            /*
             * 0.81：conf.d 可能是之前 uid 0 提权时建的，owner 变成 root、
             * mode 0700/0755。本进程是 Shizuku 拉起的 uid 2000，既不是 owner
             * 也不是 group，open(O_WRONLY) 直接 EACCES——这就是日志里
             * `conf.d/xxx.conf: open failed: EACCES` 的来源，而且目录躺在
             * /data 分区，重启也不会消失，所以每次导入都撞同一堵墙。
             * 父目录 /data/local/tmp 的 owner 是 shell，删得掉这个子目录，
             * 所以先重建再写。
             */
            if (!dir.canWrite()) {
                String why = rebuildConfDir();

                if (why != null) {
                    return "导入失败：" + why;
                }
            }
            String safe = (name == null || name.trim().isEmpty() ? rel : name.trim())
                    .replaceAll("[^A-Za-z0-9._-]", "_");
            if (!safe.endsWith(".conf")) {
                safe += ".conf";
            }
            File out = new File(dir, safe);
            if (!writeConfText(out, text)) {
                /* 目录能写但文件写不进：旧文件是 root 建的，或目录刚被改回权限 */
                String why = rebuildConfDir();

                if (why != null || !writeConfText(out, text)) {
                    return "导入失败：写不进 " + out
                            + (why != null ? "（" + why + "）" : "，重建目录后仍然失败");
                }
            }
            String uname = execOut("uname -r").trim();
            boolean match = rel.equals(uname);
            return "已导入 " + out.getAbsolutePath() + "（" + out.length() + " 字节）\n"
                    + "  release = " + rel + "\n"
                    + (match ? "  与本机一致，会自动用于准备"
                             : "  注意：本机是 " + uname + "，不匹配，不会被使用");
        } catch (Throwable t) {
            return "导入失败：" + t;
        }
    }

    /** 0.81：把文本写进 conf 文件。成功返回 true，任何异常都当失败。 */
    private static boolean writeConfText(File f, String text) {
        try (FileOutputStream fo = new FileOutputStream(f)) {
            fo.write(text.getBytes("UTF-8"));
            f.setReadable(true, false);
            return true;
        } catch (Throwable t) {
            return false;
        }
    }

    /**
     * 0.81：重建 /data/local/tmp/conf.d。
     *
     * 触发场景：目录是提权后 uid 0 的进程建的，owner=root，Shizuku 的 uid 2000
     * 写不进去。重建之所以可行，是因为父目录 /data/local/tmp 的 owner 是 shell，
     * 删子目录只看父目录的 w 权限，跟子目录自己的 owner 无关。
     *
     * 能读就先 cp 到 .bak，删干净重建，再把 .conf 搬回来；搬不回来也不报错，
     * 因为原目录本来就可能读不到。
     *
     * @return null 表示成功，否则是给人看的原因
     */
    private String rebuildConfDir() {
        String bak = CONFDIR + ".bak";

        shell("rm -rf " + bak + " 2>/dev/null");
        shell("cp -r " + CONFDIR + " " + bak + " 2>/dev/null");
        shell("rm -rf " + CONFDIR + " 2>/dev/null");
        File dir = new File(CONFDIR);
        boolean made = dir.isDirectory() || dir.mkdirs();

        if (!made) {
            /* Java 的 mkdir 对 0771 父目录偶尔判失败，交给 sh 再来一次 */
            shell("mkdir -p " + CONFDIR + " 2>/dev/null");
            made = dir.isDirectory();
        }
        if (!made) {
            return CONFDIR + " 删不掉也建不了（/data/local/tmp 权限被改过？）";
        }
        dir.setReadable(true, false);
        dir.setWritable(true, false);
        dir.setExecutable(true, false);
        shell("cp " + bak + "/*.conf " + CONFDIR + "/ 2>/dev/null");
        shell("rm -rf " + bak + " 2>/dev/null");
        return null;
    }

    /**
     * 真的跑一次 su 并返回 id 输出；没拿到 uid=0 就返回 null。
     *
     * 本进程是 Shizuku 拉起来的 uid=2000 shell，所以「uid=0」只可能来自
     * KernelSU 的提权 —— 这就是它有没有生效的判据。特意不查
     * /system/bin/su 是否存在：内建 su 是内核在 execve 里顶上去的，磁盘上没这个文件，
     * 恰恰是没被 KSU 接管时才会露出一个真的（或无用的）存根。
     */
    private String suId() {
        String r = shell("timeout 2 su -c id 2>&1");
        if (r.contains("uid=0")) {
            return r;
        }
        r = shell("timeout 2 /data/adb/ksu/bin/su -c id 2>&1");
        if (r.contains("uid=0")) {
            return r;
        }
        return null;
    }

    /**
     * 端到端验证：以 shell(2000) 身份真的跑一次 su，看拿到的到底是不是 u:r:ksu:s0。
     *
     * 不能先看 /system/bin/su 在不在 —— KernelSU / KernelSU-Next 的 su 是内核
     * 内建的：sucompat 在 do_execveat_common 里把这条路径换成内核里的 blob，
     * 用 memfd 起进程（模块里的 "install su session fd failed" 就是这段），
     * 磁盘上根本没有这个文件。反过来，ColorOS 某些版本确实带了一个没用的
     * /system/bin/su 存根，文件在也不代表 hook 生效。所以只看执行结果。
     */
    @Override
    public String suCheck() {
        StringBuilder sb = new StringBuilder();
        String mods = execOut("grep '^kernelsu ' /proc/modules 2>/dev/null");
        sb.append("module: ")
                .append(mods.isEmpty() || "unknown".equals(mods) ? "未加载" : mods.trim())
                .append('\n');

        String hit = null;
        String via = null;
        String firstErr = null;
        for (String cand : new String[]{"su", "/system/bin/su",
                "/data/adb/ksu/bin/su", "/data/local/tmp/ksud su"}) {
            String r = shell("timeout 8 " + cand + " -c id 2>&1");
            if (r.contains("uid=0")) {
                hit = r;
                via = cand;
                break;
            }
            if (firstErr == null && !r.isEmpty()) {
                firstErr = cand + " -> " + r.trim();
            }
        }
        if (hit != null) {
            sb.append("via: ").append(via).append('\n');
            sb.append("id: ").append(hit.trim()).append('\n');
        } else {
            sb.append("id: 失败（")
                    .append(firstErr == null ? "没有任何输出" : firstErr)
                    .append("）\n");
        }
        sb.append("getenforce: ").append(execOut("getenforce")).append('\n');
        // /data/adb 是 0700 root，shell 直接 ls 永远 Permission denied —— 必须借 su 才看得见
        String ksuDir = via == null ? "n/a（su 不可用）"
                : shell("timeout 6 " + via + " -c 'ls -ld /data/adb/ksu /data/adb/ksu/bin 2>&1'");
        sb.append("ksu_dir: ").append(ksuDir.trim().replace('\n', ' ')).append('\n');
        return sb.toString();
    }

    @Override
    public String rebootDevice() {
        int rc = execCode("/system/bin/svc power reboot");
        if (rc != 0) {
            rc = execCode("/system/bin/su -c reboot");
        }
        if (rc != 0) {
            rc = execCode("/system/bin/reboot");
        }
        return rc == 0 ? "rebooting" : "reboot failed (rc=" + rc + ")";
    }

    private int execCode(String cmd) {
        try {
            Process p = new ProcessBuilder("/system/bin/sh", "-c", cmd)
                    .redirectErrorStream(true).start();
            return p.waitFor();
        } catch (Throwable t) {
            return -1;
        }
    }

    /**
     * Finds a root manager by content, not by package name: any installed app
     * whose nativeLibraryDir holds libksud.so is a valid manager, so forks and
     * renamed builds work without a rebuild.  The first hit is copied to
     * /data/local/tmp/ksud, which is what the late-load stage prefers; an
     * existing copy (manual push, or a manager that was since uninstalled) is
     * kept.
     */
    /**
     * 跑漏洞前的固定步骤：清掉后台进程并刷盘。
     *
     * 抢页输掉的典型原因是"页刚释放就被别的分配拿走"，后台进程越少，
     * 竞态窗口里发生的分配就越少。am kill-all 走 binder，shell 有
     * KILL_BACKGROUND_PROCESSES 权限；失败了也继续跑，只是记一行警告。
     */
    /**
     * 上一次运行的原生日志在 /data/local/tmp/timer.log，重启后仍在，但只有 shell
     * 读得到；而重启后 Shizuku 一定是停的，App 根本连不上用户服务，也就导不出来。
     * 所以在每次开跑之前，先把它拷到 App 自己的外部目录（shell 可写、App 免权限可读），
     * 这样即使这次把内核跑崩，证据也留在了 /sdcard 上。
     */
    private String backupPreviousLog() {
        try {
            File log = new File(LOG);
            if (!log.isFile() || log.length() == 0) {
                return "";
            }
            long size = log.length();
            String dir = "/sdcard/Android/data/" + PKG + "/files";
            String dst = dir + "/last-run.log";
            /* 大日志只保留尾部，避免把 install() 的关键路径拖到几十秒。 */
            String r = shell("mkdir -p " + dir + " 2>/dev/null; "
                    + "toybox timeout 1 tail -c 262144 " + LOG + " > " + dst
                    + " 2>/dev/null; echo __bk=$?").trim();
            if (r.contains("__bk=0")) {
                return "上一次日志尾部已备份：" + dst + "（原文件 " + size + " 字节）";
            }
            /* 外部目录不可写时退回 /data/local/tmp，等 Shizuku 起来还能导 */
            shell("toybox timeout 1 tail -c 262144 " + LOG + " > " + LOG
                    + ".prev 2>/dev/null");
            return "日志备份失败（" + r + "），已保留 " + LOG + ".prev";
        } catch (Throwable t) {
            return "日志备份异常：" + t;
        }
    }

    private String prepareSystem() {
        String r = shell("toybox timeout 1 am kill-all 2>&1; rc=$?; echo __prep_done:$rc");
        boolean ok = r.contains("__prep_done:0");
        return ok ? "后台清理完成（最多等待 1 秒）"
                : "后台清理超时或失败，继续执行漏洞";
    }

    /**
     * 找 KernelSU 系 Root 管理器：按本机 ABI 的 nativeLibraryDir 内容识别，不依赖包名。
     *
     * /data/app 从 Android 11 起对 shell 是 0771（只有 x、没有 r），find 第一步
     * opendir 就 EACCES；但通过 pm 走 binder 列包、拿到完整 apk 路径之后直接
     * stat 是允许的。所以顺序是：
     *   1. pm 枚举 base/split APK，对应的 nativeLibraryDir 查找原始 ELF
     *   2. 精确找 libksud.so；Nova 随机改名时取同 ABI 最大的 >=1 MiB ELF .so
     *   3. late-load 直接执行原安装路径，不生成 /data/local/tmp 的二进制副本
     */
    /** 已知 KernelSU 系包仅用于候选排序；识别本身不依赖包名。 */
    private static final String[] KSU_PACKAGES = {
            "me.weishu.kernelsu", "me.weishu.kernelsu.pr", "me.weishu.kernelsu.next",
            "com.rifsxd.ksunext", "com.sukisu.nova", "com.sukisu.ultra", "com.resukisu.resukisu",
            "org.bakasu.bakasu", "me.yuki.fina", "com.kowx712.supermanager"
    };

    private static int ksuRank(String pkg) {
        for (int i = 0; i < KSU_PACKAGES.length; i++) {
            if (KSU_PACKAGES[i].equals(pkg)) {
                return i;
            }
        }
        return KSU_PACKAGES.length;
    }

    private String prepareKsud() {
        String want = ksuOverride();

        if (!want.isEmpty()) {
            String forced = adoptFromApks(packageApks(want), want);
            if (forced != null) {
                return forced + "（手动指定 " + want + "）";
            }
        return "指定的 " + want + " 上没有可执行 ksud 原始库路径，已回落自动\n"
                    + prepareKsudAuto();
        }

        String cached = cachedKsud();
        if (!cached.isEmpty()) {
            return cached;
        }
        return prepareKsudAuto();
    }

    /** 安装阶段准备 ksud，覆盖包名未知的分支及 ABI split APK。 */
    private String prepareKsudForInstall() {
        String want = ksuOverride();
        if (!want.isEmpty()) {
            String forced = adoptFromApks(packageApks(want), want);
            if (forced != null && forced.startsWith("ksud=")) {
                return forced + "（手动指定 " + want + "）";
            }
            return "ksud=指定管理器原始路径暂不可用（" + want
                    + "），Root 阶段会继续按安装包重新识别";
        }
        String cached = cachedKsud();
        if (!cached.isEmpty()) {
            return cached;
        }
        // 不在详情刷新时全包扫描；native late-load 在用户启动 Root 后再做一次扫描。
        return "ksud=自动识别延后到 Root late-load（所有安装包动态扫描）";
    }

    /** 复用路径前核对原安装目录仍属于当前安装包，管理器更新后重新定位。 */
    private String cachedKsud() {
        String path = readFirstLine(new File(KSUD_PATH));
        if (path.isEmpty() || !isElf(new File(path)) || !new File(path).canExecute()) {
            return "";
        }
        String pkg = readFirstLine(new File(KSUD_PKG));
        boolean current = false;
        if (!pkg.isEmpty()) {
            for (String[] apk : packageApks(pkg)) {
                if (path.equals(apk[2])) {
                    current = true;
                    break;
                }
            }
        }
        if (!current) {
            return "";
        }
        if (!pkg.isEmpty()) {
            lastMgr = pkg;
        }
        return "ksud=" + path + "（沿用当前管理器安装路径"
                + (pkg.isEmpty() ? "" : "，pkg=" + pkg) + "）";
    }

    private static boolean isElf(File file) {
        if (!file.isFile() || file.length() < 4) {
            return false;
        }
        try (FileInputStream in = new FileInputStream(file)) {
            return in.read() == 0x7f && in.read() == 'E'
                    && in.read() == 'L' && in.read() == 'F';
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static String readFirstLine(File file) {
        if (!file.isFile()) {
            return "";
        }
        try (BufferedReader in = new BufferedReader(new InputStreamReader(
                new FileInputStream(file), "UTF-8"))) {
            String line = in.readLine();
            return line == null ? "" : line.trim();
        } catch (Throwable ignored) {
            return "";
        }
    }

    /**
     * 一次 pm list packages -f 获取安装路径，再检查对应 nativeLibraryDir。
     * 不逐包启动 pm path，也不解压 APK，避免扫描变慢或生成落后的 ksud 副本。
     */
    private java.util.List<String[]> listApks() {
        java.util.ArrayList<String[]> apks = new java.util.ArrayList<>();
        String listing = shell("pm list packages -f 2>/dev/null");
        for (String line : listing.split("\n")) {
            line = line.trim();
            if (!line.startsWith("package:")) {
                continue;
            }
            String body = line.substring("package:".length());
            int equals = body.lastIndexOf('=');
            if (equals <= 0) {
                continue;
            }
            String apk = body.substring(0, equals);
            String pkg = body.substring(equals + 1);
            if (!apk.endsWith(".apk") || !pkg.matches("[A-Za-z0-9._]+")) {
                continue;
            }
            String source = ksudSource(apk);
            if (!source.isEmpty()) {
                apks.add(new String[]{apk, pkg, source});
            }
        }
        // pm 是按下标顺序输出的，com.* 会排在 me.* 前面；不排序就会选中
        // 某个碰巧带 libksud.so 的普通 app（实测选到了 com.sevenk.core）。
        apks.sort((a, b) -> {
            boolean aExact = new File(a[2]).getName().equals("libksud.so");
            boolean bExact = new File(b[2]).getName().equals("libksud.so");
            int exact = Boolean.compare(!aExact, !bExact);
            return exact != 0 ? exact : Integer.compare(ksuRank(a[1]), ksuRank(b[1]));
        });
        return apks;
    }

    /** 直接读取指定管理器的 base/split APK，避免全包候选扫描漏掉新分支。 */
    private java.util.List<String[]> packageApks(String pkg) {
        java.util.ArrayList<String[]> apks = new java.util.ArrayList<>();
        if (pkg == null || !pkg.matches("[A-Za-z0-9._]+")) {
            return apks;
        }
        String paths = shell("pm path '" + pkg + "' 2>/dev/null");
        for (String line : paths.split("\\n")) {
            line = line.trim();
            if (!line.startsWith("package:")) {
                continue;
            }
            String apk = line.substring("package:".length()).trim();
            if (!apk.isEmpty()) {
                apks.add(new String[]{apk, pkg, ksudSource(apk)});
            }
        }
        return apks;
    }

    /** Returns the real installed native-library path; APK-contained entries are not executable paths. */
    private String ksudSource(String apk) {
        File apkFile = new File(apk);
        File appDir = apkFile.getParentFile();
        File library = findKsudLibrary(appDir);
        return library == null ? "" : library.getAbsolutePath();
    }

    /** Exact name first; Nova-style randomized ksud names fall back to the largest ELF .so >= 1 MiB. */
    private File findKsudLibrary(File appDir) {
        if (appDir == null) {
            return null;
        }
        String[] abis = ksudAbis();
        for (String abi : abis) {
            File exact = new File(appDir, "lib/" + abi + "/libksud.so");
            if (isElf(exact) && exact.canExecute()) {
                return exact;
            }
        }
        File largest = null;
        for (String abi : abis) {
            File libDir = new File(appDir, "lib/" + abi);
            File[] candidates = libDir.listFiles((dir, name) -> name.endsWith(".so"));
            if (candidates == null) {
                continue;
            }
            for (File candidate : candidates) {
                if (candidate.length() >= 1024L * 1024L && isElf(candidate)
                        && candidate.canExecute()
                        && (largest == null || candidate.length() > largest.length())) {
                    largest = candidate;
                }
            }
        }
        return largest;
    }

    /** Device ABI order first; APKs that only contain another architecture are skipped. */
    private String[] ksudAbis() {
        java.util.LinkedHashSet<String> result = new java.util.LinkedHashSet<>();
        String[] supported = android.os.Build.SUPPORTED_ABIS;
        if (supported != null) {
            for (String abi : supported) {
                if (abi != null && !abi.isEmpty()) {
                    result.add(abi);
                    if ("arm64-v8a".equals(abi)) result.add("arm64");
                    if ("armeabi-v7a".equals(abi)) result.add("arm");
                }
            }
        }
        if (result.isEmpty()) {
            result.add("arm64-v8a");
            result.add("arm64");
        }
        return result.toArray(new String[0]);
    }

    private String prepareKsudAuto() {
        java.util.List<String[]> apks = listApks();

        for (String[] a : apks) {
            if (a.length > 2 && !a[2].isEmpty()) {
                String selected = adoptKsud(a[2], a[1], a[2].endsWith("libksud.so")
                        ? "libksud.so" : "Nova/randomized .so heuristic");
                if (selected.startsWith("ksud=")) {
                    return selected;
                }
            }
        }
        return "ksud=none（所有已安装管理器的 nativeLibraryDir 中均未发现 libksud.so 或 ≥1 MiB ELF .so）";
    }

    /** 手动指定：在指定包当前 nativeLibraryDir 中定位精确名或 Nova 随机名候选。 */
    private String adoptFromApks(java.util.List<String[]> apks, String pkg) {
        String source = null;
        for (String[] a : apks) {
            if (!pkg.equals(a[1])) {
                continue;
            }
            String path = a.length > 2 && !a[2].isEmpty() ? a[2] : ksudSource(a[0]);
            if (!path.isEmpty()) {
                String selected = adoptKsud(path, pkg, path.endsWith("libksud.so")
                        ? "libksud.so" : "Nova/randomized .so heuristic");
                if (selected.startsWith("ksud=")) {
                    return selected;
                }
            }
            source = a[0];
        }
        return source == null ? null : "指定管理器 APK/split 的 nativeLibraryDir 中没有可执行 ksud 候选（已检查精确名和 ≥1 MiB ELF .so）";
    }

    private String ksuOverride() {
        String s = readFirstLine(new File(KSU_OVERRIDE));
        return s.contains(".") ? s : "";
    }

    /**
     * 列出可用的管理器，供界面手选。
     * 每行 "包名<TAB>apk 路径<TAB>nativeLibraryDir 库路径"；包含随机命名的大 ELF 候选。
     */
    @Override
    public String ksuManagers() {
        StringBuilder sb = new StringBuilder();
        java.util.HashSet<String> seen = new java.util.HashSet<>();
        for (String[] a : listApks()) {
            if (!seen.add(a[1])) {
                continue;
            }
            String how = a.length > 2 ? a[2] : "nativeLibraryDir";
            sb.append(a[1]).append('\t').append(a[0]).append('\t').append(how).append('\n');
        }
        return sb.toString();
    }

    /** 写/清覆盖文件，然后立刻按新选择重跑一次 ksud 定位。 */
    @Override
    public String setKsuManager(String pkg) {
        if (pkg == null || pkg.isEmpty() || "auto".equals(pkg)) {
            shell("rm -f " + KSU_OVERRIDE + " " + KSUD_PATH + " " + KSUD_PKG
                    + " " + KSUD_LEGACY + " " + KSUD_LEGACY + ".new");
            return "已恢复自动识别（下次 Root 操作时扫描）";
        }
        if (!pkg.matches("[A-Za-z0-9._]+")) {
            return "包名不合法：" + pkg;
        }
        String selected = adoptFromApks(packageApks(pkg), pkg);
        if (selected == null || selected.startsWith("指定管理器 APK/split 的 nativeLibraryDir")
                || selected.startsWith("ksud 原始安装路径不可执行")) {
            return "指定的 " + pkg + " 中没有可执行 ksud 原始库路径"
                    + (selected == null ? "（未在已安装包中发现）" : "：" + selected);
        }
        String saved = shell("printf '%s' '" + pkg + "' > " + KSU_OVERRIDE
                + " && echo OVERRIDE_OK");
        if (!saved.contains("OVERRIDE_OK")) {
            return "ksud 原始路径已记录，但管理器选择保存失败：" + saved;
        }
        return "已指定 " + pkg + "\n" + selected;
    }

    /** 记录管理器原始库路径；不复制到 /data/local/tmp，避免管理器更新后继续执行陈旧副本。 */
    private String adoptKsud(String src, String pkg, String how) {
        File source = new File(src);
        if (!isElf(source)) {
            return "ksud 候选不是 ELF：" + src;
        }
        if (!pkg.isEmpty()) {
            lastMgr = pkg;
        }
        String command = "printf '%s\\n' '" + src + "' > " + KSUD_PATH
                + " && printf '%s\\n' '" + pkg + "' > " + KSUD_PKG
                + " && rm -f " + KSUD_LEGACY + " " + KSUD_LEGACY + ".new"
                + " && [ -x '" + src + "' ] && echo KSUD_PATH_OK";
        String saved = shell(command);
        if (!saved.contains("KSUD_PATH_OK")) {
            return "ksud 原始安装路径不可执行或记录失败：" + src + "；" + saved.trim();
        }
        return "ksud=" + src + "（直用管理器原始路径，方式=" + how
                + (pkg.isEmpty() ? "" : "，pkg=" + pkg) + "）";
    }

    /** Shell output without the "unknown" placeholder execOut uses. */
    /**
     * 把 conf 落到磁盘，并返回真正生效的路径。
     *
     * 关键点：FileOutputStream 不会先删旧文件。目标已存在且不可写时
     * （只读、或属主是 root）会抛 FileNotFoundException/EACCES，这是
     * "安装失败：open failed: EACCES" 的唯一成因。所以这里：
     *   1) 先删；删不掉用 sh -c rm -f 再删
     *   2) 删完还写不进去，就换 /data/local/tmp/timer.<pid>.conf
     * 三条路径都会把文件设成 world-readable，保证 timer 进程（shell）能读。
     */
    private String writeConf(byte[] data) throws IOException {
        IOException last = null;

        for (int attempt = 0; attempt < 2; attempt++) {
            File target = new File(CONF);

            if (target.exists()) {
                if (!target.delete()) {
                    shell("rm -f " + CONF + " 2>&1");
                }
            }
            try (FileOutputStream out = new FileOutputStream(target)) {
                out.write(data);
            } catch (IOException e) {
                last = e;
                shell("rm -f " + CONF + " 2>&1");
                continue;
            }
            target.setReadable(true, false);
            return CONF;
        }

        File alt = new File("/data/local/tmp/timer."
                + android.os.Process.myPid() + ".conf");
        try (FileOutputStream out = new FileOutputStream(alt)) {
            out.write(data);
        }
        alt.setReadable(true, false);
        android.util.Log.w("TimerRoot", "timer.conf 不可写（" + last
                + "），改用 " + alt);
        return alt.getAbsolutePath();
    }

    /**
     * 判断某个 /data/local/tmp 下的文件名是否属于"本工具可清的临时残留"。
     *
     * 只认三类：
     *   timer.new              本次马上要重写的目标
     *   timer.new.<pid>        上次写不进去时回退用的唯一名
     *   timer.<pid>.conf       上次回退用的 conf 副本（当前进程自己那份除外）
     *
     * 明确不动：timer（还要按固定路径调用）、timer.conf（当前有效）、
     * timer.log（用户要看上次日志）、conf.d（用户导入的配置）、ksud*（late-load 要用）。
     */
    private boolean isTempArtifact(String name) {
        if ("timer.new".equals(name)) {
            return true;
        }
        if (name.startsWith("timer.new.")) {
            return true;
        }
        if (name.startsWith("timer.") && name.endsWith(".conf")) {
            /*
             * 注意 "timer.conf" 本身也满足上面两个条件，但它是**当前正在用的
             * conf**，不是残留。它长 10 个字符，减掉前缀 6 和后缀 5 之后是
             * substr(6, 5) —— 直接抛 StringIndexOutOfBoundsException
             * (begin 6, end 5, length 10)，把整个 install() 带崩。
             * 所以必须先判长度。
             */
            int from = "timer.".length();
            int to = name.length() - ".conf".length();
            if (to <= from) {
                return false;
            }
            String mid = name.substring(from, to);
            if (!mid.matches("\\d+")) {
                return false;
            }
            try {
                return Integer.parseInt(mid) != android.os.Process.myPid();
            } catch (NumberFormatException e) {
                return false;
            }
        }
        return false;
    }

    /**
     * 准备阶段的前置清理：把会绊住本次写入的残留删掉。
     *
     * 时机必须在这里（install 入口）而不是 App 启动时：启动时还没拿到 shell
     * 身份，删不掉 root 属主的文件，而且会毁掉"上次运行日志"。
     */
    private void cleanStaleTemp() {
        File[] list = new File("/data/local/tmp").listFiles();
        if (list == null) {
            return;
        }
        for (File f : list) {
            if (!isTempArtifact(f.getName())) {
                continue;
            }
            if (!f.delete()) {
                shell("rm -f '" + f.getAbsolutePath() + "' 2>&1");
            }
            if (f.exists()) {
                android.util.Log.w("TimerRoot", "清理失败（可能属主是 root）：" + f);
            }
        }
    }

    @Override
    public String cleanupTemp() {
        File[] list = new File("/data/local/tmp").listFiles();
        if (list == null) {
            return "无法读取 /data/local/tmp";
        }
        int gone = 0;
        int stuck = 0;
        long freed = 0;
        StringBuilder stuckNames = new StringBuilder();
        for (File f : list) {
            if (!isTempArtifact(f.getName())) {
                continue;
            }
            long len = f.length();
            if (!f.delete()) {
                shell("rm -f '" + f.getAbsolutePath() + "' 2>&1");
            }
            if (f.exists()) {
                stuck++;
                stuckNames.append(' ').append(f.getName());
            } else {
                gone++;
                freed += len;
            }
        }
        String size = freed >= 1024 * 1024
                ? String.format(java.util.Locale.US, "%.1f MB", freed / 1048576.0)
                : (freed / 1024) + " KB";
        if (gone == 0 && stuck == 0) {
            return "没有需要清理的临时文件";
        }
        String tail = stuck == 0
                ? ""
                : "；" + stuck + " 个删不掉（需 root）：" + stuckNames;
        return "已清理 " + gone + " 个，释放 " + size + tail;
    }

    /**
     * 把 exploit 二进制落到 /data/local/tmp，返回实际写入的路径。
     *
     * 不能写死 timer.new：/data/local/tmp 是全局目录，它可能被别的身份
     * （上次 root 会话、旧版本残留、restorecon 改过上下文）占着，shell 打开
     * 就是 `open failed: EACCES`，而目录本身是可写的。所以先删，删不掉再
     * sh -c rm -f，仍失败就退到带 pid 的唯一名。调用方负责 chmod + mv。
     */
    private String writeBinaryRobust(byte[] data) throws IOException {
        IOException last = null;

        for (int attempt = 0; attempt < 2; attempt++) {
            File target = new File(BIN + ".new");

            if (target.exists()) {
                if (!target.delete()) {
                    shell("rm -f " + BIN + ".new 2>&1");
                }
            }
            try (FileOutputStream out = new FileOutputStream(target)) {
                out.write(data);
                out.getFD().sync();
            } catch (IOException e) {
                last = e;
                shell("rm -f " + BIN + ".new 2>&1");
                continue;
            }
            return target.getAbsolutePath();
        }

        File alt = new File(BIN + ".new." + android.os.Process.myPid());
        try (FileOutputStream out = new FileOutputStream(alt)) {
            out.write(data);
            out.getFD().sync();
        }
        android.util.Log.w("TimerRoot", BIN + ".new 不可写（" + last
                + "），改用 " + alt);
        return alt.getAbsolutePath();
    }

    private String shell(String cmd) {
        try {
            ProcessBuilder pb = new ProcessBuilder("/system/bin/sh", "-c", cmd);
            pb.redirectErrorStream(true);
            Process p = pb.start();
            // pm list packages -f 能到几十 KB，这里不能用日志的 20 KB 上限
            String text = readAll(p.getInputStream(), 4 * 1024 * 1024).trim();
            p.waitFor();
            return text;
        } catch (Throwable t) {
            return "";
        }
    }

    private String execOut(String cmd) {
        try {
            ProcessBuilder pb = new ProcessBuilder("/system/bin/sh", "-c", cmd);
            pb.redirectErrorStream(true);
            Process p = pb.start();
            String text = readAll(p.getInputStream()).trim();
            p.waitFor();
            return text.isEmpty() ? "unknown" : text;
        } catch (Throwable t) {
            return "unknown";
        }
    }

    private void closeRootInternal() {
        try {
            if (rootInput != null) {
                rootInput.write("exit\n");
                rootInput.flush();
            }
        } catch (IOException ignored) {
        }
        if (rootProcess != null) {
            rootProcess.destroy();
            rootProcess = null;
        }
        rootInput = null;
    }

    private static byte[] readBytes(InputStream in) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[65536];
        int n;
        while ((n = in.read(buf)) > 0) {
            bos.write(buf, 0, n);
        }
        return bos.toByteArray();
    }

    private static String readAll(InputStream in) throws IOException {
        return readAll(in, MAX_OUTPUT);
    }

    private static String readAll(InputStream in, int limit) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        int total = 0;
        while ((n = in.read(buf)) > 0) {
            bos.write(buf, 0, n);
            total += n;
            if (total > limit) {
                break;
            }
        }
        return bos.toString("UTF-8");
    }
}
