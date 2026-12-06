package com.kpgc.timerroot;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.net.Uri;
import android.os.ParcelFileDescriptor;
import android.provider.OpenableColumns;

import java.io.File;
import java.io.FileNotFoundException;

/**
 * 极简的文件分享 Provider —— 只服务「把日志/存档发给别人」这一个场景。
 *
 * 为什么不用 androidx.core 的 FileProvider：本工程没有 androidx 依赖，
 * 为了一个分享功能引入整个 core 不值得。这里只实现 openFile + query 两件事，
 * 够 QQ / 微信 这类接收方拿文件名、大小和字节流。
 *
 * 安全边界：
 *  - exported=false，外部应用无法直接申请；
 *  - 只暴露 cacheDir/shares 下的文件，用名字白名单校验（禁止 / 和 ..）；
 *  - 真正放行靠调用方发出的 FLAG_GRANT_READ_URI_PERMISSION 授权。
 */
public class LogShareProvider extends ContentProvider {

    public static final String AUTHORITY = "com.kpgc.timerroot.share";
    private static final String DIR = "shares";

    public static File sharesDir(android.content.Context ctx) {
        File d = new File(ctx.getCacheDir(), DIR);
        if (!d.isDirectory()) {
            //noinspection ResultOfMethodCallIgnored
            d.mkdirs();
        }
        return d;
    }

    public static Uri uriFor(String name) {
        return Uri.parse("content://" + AUTHORITY + "/" + name);
    }

    private File resolve(Uri uri) throws FileNotFoundException {
        String name = uri.getLastPathSegment();
        if (name == null || name.isEmpty()
                || name.contains("/") || name.contains("..")) {
            throw new FileNotFoundException("bad name: " + name);
        }
        File f = new File(sharesDir(getContext()), name);
        if (!f.isFile()) {
            throw new FileNotFoundException(name);
        }
        return f;
    }

    @Override
    public boolean onCreate() {
        return true;
    }

    @Override
    public ParcelFileDescriptor openFile(Uri uri, String mode) throws FileNotFoundException {
        if (mode != null && mode.contains("w")) {
            throw new FileNotFoundException("read-only provider");
        }
        return ParcelFileDescriptor.open(resolve(uri), ParcelFileDescriptor.MODE_READ_ONLY);
    }

    @Override
    public String getType(Uri uri) {
        return "text/plain";
    }

    @Override
    public Cursor query(Uri uri, String[] projection, String selection,
                        String[] selectionArgs, String sortOrder) {
        File f;
        try {
            f = resolve(uri);
        } catch (FileNotFoundException e) {
            return null;
        }
        String[] cols = projection != null ? projection
                : new String[]{OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE};
        MatrixCursor c = new MatrixCursor(cols, 1);
        Object[] row = new Object[cols.length];
        for (int i = 0; i < cols.length; i++) {
            if (OpenableColumns.DISPLAY_NAME.equals(cols[i])) {
                row[i] = f.getName();
            } else if (OpenableColumns.SIZE.equals(cols[i])) {
                row[i] = f.length();
            } else {
                row[i] = null;
            }
        }
        c.addRow(row);
        return c;
    }

    @Override
    public Uri insert(Uri uri, ContentValues values) {
        return null;
    }

    @Override
    public int delete(Uri uri, String selection, String[] selectionArgs) {
        return 0;
    }

    @Override
    public int update(Uri uri, ContentValues values, String selection, String[] selectionArgs) {
        return 0;
    }
}
