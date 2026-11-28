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
    /**
     * 清理 /data/local/tmp 下本工具留下的临时文件，返回人话摘要。
     * 不动 timer / timer.conf / timer.log / conf.d / ksud*（这些还在用）。
     */
    String cleanupTemp() = 18;
}
