package com.kpgc.timerroot;

interface IUserService {
    void destroy() = 16777114;
    void exit() = 1;
    String install(String apkPath) = 2;
    String run(String args) = 3;
    String runDetached(String args) = 4;
    String readLog() = 5;
    String openRoot() = 6;
    String execRoot(String cmd) = 7;
    String closeRoot() = 8;
    String info() = 9;
    String rebootDevice() = 10;
    String exportLog(String uiText) = 11;
    String rootdExec(String cmd) = 12;
    String suCheck() = 13;
    String importConf(String name, String text) = 14;
    String ksuManagers() = 15;
    String setKsuManager(String pkg) = 16;
    /** "1" = 强制走 vivo 收尾、"0" = 强制跳过、其它 = 由 conf 决定 */
    String setVivoMode(String mode) = 17;
    /** 只做一次快速 su -c id，供提权结果页使用。 */
    String suQuickCheck() = 18;
    /** 只读取日志尾部，避免轮询时反复传输整份日志。 */
    String readLogTail() = 19;
    /**
     * 清理 /data/local/tmp 下本工具留下的临时文件，返回人话摘要。
     * 不动 timer / timer.conf / timer.log / conf.d / ksud*（这些还在用）。
     * 编号 20：18/19 已被 suQuickCheck / readLogTail 占用。
     */
    String cleanupTemp() = 20;
    /** 列出本机已跑通的 conf 存档，每行 `release|model|savedAt|bytes`。 */
    String listArchived() = 21;
    /** 把某份存档复制到 /sdcard/Download，返回落地路径（便于回传归档）。 */
    String exportArchived(String release) = 22;
    /** 立即把当前生效的 conf 存一份（任何一条路径拿到 uid=0 后都该调一次）。 */
    String archiveConfNow() = 23;
}
