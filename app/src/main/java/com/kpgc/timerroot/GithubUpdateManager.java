package com.kpgc.timerroot;

import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageInfo;
import android.content.pm.PackageInstaller;
import android.net.Uri;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;

import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** Checks the repository's small update manifest and stages a same-version APK update. */
public final class GithubUpdateManager {
    private static final String TAG = "TimerRootUpdate";
    private static final String MANIFEST_URL =
            "https://raw.githubusercontent.com/173808933/TimerRoot/fix/adb-prep-completion-marker/latest.json";
    private static final String RELEASE_ASSET_PREFIX =
            "https://github.com/173808933/TimerRoot/releases/download/";
    private static final String PREFS = "github_update";
    private static final String PREF_CACHED_BUILD = "cached_build_id";
    private static final long MAX_MANIFEST_BYTES = 64 * 1024;
    private static final long MAX_APK_BYTES = 128L * 1024L * 1024L;
    private static final ExecutorService EXECUTOR = Executors.newSingleThreadExecutor();
    private static final Handler MAIN = new Handler(Looper.getMainLooper());

    private GithubUpdateManager() {
    }

    public interface Listener {
        void onUpdateReady(UpdateInfo update, File apk);
        void onUpToDate(String buildId);
        void onError(String message);
    }

    public interface InstallListener {
        void onInstallStarted();
        void onInstallError(String message);
    }

    public static final class UpdateInfo {
        public final String buildId;
        public final String versionName;
        public final int versionCode;
        public final String apkUrl;
        public final String releaseUrl;
        public final String releaseNotes;

        private UpdateInfo(JSONObject json) {
            buildId = json.optString("buildId", "").trim();
            versionName = json.optString("versionName", "").trim();
            versionCode = json.optInt("versionCode", -1);
            apkUrl = json.optString("apkUrl", "").trim();
            releaseUrl = json.optString("releaseUrl", "").trim();
            releaseNotes = json.optString("releaseNotes", "").trim();
        }
    }

    public static void checkAndDownload(Context context, Listener listener) {
        Context app = context.getApplicationContext();
        EXECUTOR.execute(() -> {
            try {
                UpdateInfo update = fetchManifest();
                validateManifest(update);
                if (BuildConfig.UPDATE_BUILD_ID.equals(update.buildId)) {
                    postUpToDate(listener, update.buildId);
                    return;
                }

                File apk = cachedApk(app, update);
                if (apk == null) {
                    apk = downloadApk(app, update);
                }
                validateApk(app, apk, update);
                postReady(listener, update, apk);
            } catch (Throwable t) {
                Log.w(TAG, "GitHub update check failed", t);
                postError(listener, t.getMessage() == null ? t.getClass().getSimpleName() : t.getMessage());
            }
        });
    }

    private static UpdateInfo fetchManifest() throws Exception {
        HttpURLConnection connection = openConnection(MANIFEST_URL, 12_000);
        try {
            if (connection.getResponseCode() != HttpURLConnection.HTTP_OK) {
                throw new IllegalStateException("latest.json HTTP " + connection.getResponseCode());
            }
            byte[] bytes = readLimited(connection.getInputStream(), MAX_MANIFEST_BYTES);
            return new UpdateInfo(new JSONObject(new String(bytes, java.nio.charset.StandardCharsets.UTF_8)));
        } finally {
            connection.disconnect();
        }
    }

    private static void validateManifest(UpdateInfo update) {
        if (update.buildId.isEmpty() || !update.buildId.matches("[A-Za-z0-9._-]{1,80}")) {
            throw new IllegalArgumentException("latest.json buildId is missing or malformed");
        }
        if (!"1.0.0".equals(update.versionName) || update.versionCode != 100
                || !BuildConfig.VERSION_NAME.equals(update.versionName)
                || BuildConfig.VERSION_CODE != update.versionCode) {
            throw new IllegalArgumentException("latest.json does not match fixed app version 1.0.0");
        }
        if (!update.apkUrl.startsWith(RELEASE_ASSET_PREFIX)) {
            throw new IllegalArgumentException("latest.json APK URL is outside the TimerRoot GitHub releases");
        }
    }

    private static File cachedApk(Context context, UpdateInfo update) {
        SharedPreferences prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        if (!update.buildId.equals(prefs.getString(PREF_CACHED_BUILD, ""))) {
            return null;
        }
        File file = updateFile(context, update.buildId);
        if (!file.isFile() || file.length() <= 0 || file.length() > MAX_APK_BYTES) {
            return null;
        }
        try {
            validateApk(context, file, update);
            return file;
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static File downloadApk(Context context, UpdateInfo update) throws Exception {
        File directory = new File(context.getExternalFilesDir(android.os.Environment.DIRECTORY_DOWNLOADS), "updates");
        if (!directory.isDirectory() && !directory.mkdirs()) {
            throw new IllegalStateException("cannot create app update directory");
        }
        File destination = updateFile(context, update.buildId);
        File partial = new File(directory, destination.getName() + ".part");
        if (partial.exists() && !partial.delete()) {
            throw new IllegalStateException("cannot remove incomplete APK download");
        }

        HttpURLConnection connection = openConnection(update.apkUrl, 30_000);
        try {
            if (connection.getResponseCode() != HttpURLConnection.HTTP_OK) {
                throw new IllegalStateException("APK download HTTP " + connection.getResponseCode());
            }
            long declaredSize = connection.getContentLengthLong();
            if (declaredSize > MAX_APK_BYTES) {
                throw new IllegalStateException("APK exceeds the 128 MiB update limit");
            }
            long total = 0;
            byte[] buffer = new byte[32 * 1024];
            try (InputStream in = connection.getInputStream();
                 OutputStream out = new FileOutputStream(partial)) {
                int count;
                while ((count = in.read(buffer)) != -1) {
                    total += count;
                    if (total > MAX_APK_BYTES) {
                        throw new IllegalStateException("APK exceeds the 128 MiB update limit");
                    }
                    out.write(buffer, 0, count);
                }
                out.flush();
            }
            if (total == 0 || (declaredSize >= 0 && total != declaredSize)) {
                throw new IllegalStateException("APK download ended before completion");
            }
            Files.move(partial.toPath(), destination.toPath(), StandardCopyOption.REPLACE_EXISTING);
            validateApk(context, destination, update);
            context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
                    .putString(PREF_CACHED_BUILD, update.buildId).apply();
            return destination;
        } catch (Throwable t) {
            if (partial.exists()) {
                partial.delete();
            }
            throw t;
        } finally {
            connection.disconnect();
        }
    }

    private static File updateFile(Context context, String buildId) {
        File directory = new File(context.getExternalFilesDir(android.os.Environment.DIRECTORY_DOWNLOADS), "updates");
        return new File(directory, "TimerRoot-" + buildId + ".apk");
    }

    private static void validateApk(Context context, File apk, UpdateInfo update) {
        PackageInfo info = context.getPackageManager().getPackageArchiveInfo(apk.getAbsolutePath(), 0);
        if (info == null || !context.getPackageName().equals(info.packageName)) {
            throw new IllegalArgumentException("downloaded APK package does not match TimerRoot");
        }
        long code = Build.VERSION.SDK_INT >= 28 ? info.getLongVersionCode() : info.versionCode;
        if (code != update.versionCode || !update.versionName.equals(info.versionName)) {
            throw new IllegalArgumentException("downloaded APK version metadata does not match latest.json");
        }
    }

    public static void install(Context context, File apk, String buildId, InstallListener listener) {
        Context app = context.getApplicationContext();
        EXECUTOR.execute(() -> {
            int sessionId = -1;
            try {
                PackageInstaller installer = app.getPackageManager().getPackageInstaller();
                PackageInstaller.SessionParams params = new PackageInstaller.SessionParams(
                        PackageInstaller.SessionParams.MODE_FULL_INSTALL);
                params.setAppPackageName(app.getPackageName());
                sessionId = installer.createSession(params);
                Intent status = new Intent(app, UpdateInstallReceiver.class)
                        .setAction(app.getPackageName() + ".UPDATE_INSTALL_STATUS")
                        .putExtra(UpdateInstallReceiver.EXTRA_BUILD_ID, buildId);
                int flags = PendingIntent.FLAG_UPDATE_CURRENT;
                if (Build.VERSION.SDK_INT >= 31) {
                    flags |= PendingIntent.FLAG_MUTABLE;
                }
                PendingIntent pending = PendingIntent.getBroadcast(app, sessionId, status, flags);
                try (PackageInstaller.Session session = installer.openSession(sessionId);
                     InputStream in = new FileInputStream(apk);
                     OutputStream out = session.openWrite("base.apk", 0, apk.length())) {
                    byte[] buffer = new byte[32 * 1024];
                    int count;
                    while ((count = in.read(buffer)) != -1) {
                        out.write(buffer, 0, count);
                    }
                    session.fsync(out);
                    session.commit(pending.getIntentSender());
                }
                postInstallStarted(listener);
            } catch (Throwable t) {
                if (sessionId >= 0) {
                    try {
                        app.getPackageManager().getPackageInstaller().abandonSession(sessionId);
                    } catch (Throwable ignored) {
                    }
                }
                Log.w(TAG, "Could not start package installation", t);
                postInstallError(listener, t.getMessage() == null ? t.getClass().getSimpleName() : t.getMessage());
            }
        });
    }

    private static HttpURLConnection openConnection(String address, int readTimeout) throws Exception {
        HttpURLConnection connection = (HttpURLConnection) new URL(address).openConnection();
        connection.setConnectTimeout(12_000);
        connection.setReadTimeout(readTimeout);
        connection.setInstanceFollowRedirects(true);
        connection.setRequestProperty("User-Agent", "TimerRoot/" + BuildConfig.VERSION_NAME);
        connection.setRequestProperty("Cache-Control", "no-cache, no-store");
        connection.setRequestProperty("Pragma", "no-cache");
        return connection;
    }

    private static byte[] readLimited(InputStream input, long limit) throws Exception {
        try (InputStream in = input; ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buffer = new byte[4096];
            int count;
            long total = 0;
            while ((count = in.read(buffer)) != -1) {
                total += count;
                if (total > limit) {
                    throw new IllegalStateException("update manifest exceeds size limit");
                }
                out.write(buffer, 0, count);
            }
            return out.toByteArray();
        }
    }

    private static void postReady(Listener listener, UpdateInfo update, File apk) {
        if (listener != null) MAIN.post(() -> listener.onUpdateReady(update, apk));
    }

    private static void postUpToDate(Listener listener, String buildId) {
        if (listener != null) MAIN.post(() -> listener.onUpToDate(buildId));
    }

    private static void postError(Listener listener, String message) {
        if (listener != null) MAIN.post(() -> listener.onError(message));
    }

    private static void postInstallStarted(InstallListener listener) {
        if (listener != null) MAIN.post(listener::onInstallStarted);
    }

    private static void postInstallError(InstallListener listener, String message) {
        if (listener != null) MAIN.post(() -> listener.onInstallError(message));
    }
}
