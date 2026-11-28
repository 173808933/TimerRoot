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
}
