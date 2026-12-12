package com.kpgc.timerroot;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInstaller;
import android.os.Build;
import android.util.Log;

/** Opens Android's confirmation screen when a staged update needs user approval. */
public final class UpdateInstallReceiver extends BroadcastReceiver {
    public static final String EXTRA_BUILD_ID = "timerroot_update_build_id";
    private static final String TAG = "TimerRootUpdate";

    @Override
    public void onReceive(Context context, Intent intent) {
        int status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS,
                PackageInstaller.STATUS_FAILURE);
        if (status == PackageInstaller.STATUS_PENDING_USER_ACTION) {
            Intent confirmation;
            if (Build.VERSION.SDK_INT >= 33) {
                confirmation = intent.getParcelableExtra(Intent.EXTRA_INTENT, Intent.class);
            } else {
                confirmation = intent.getParcelableExtra(Intent.EXTRA_INTENT);
            }
            if (confirmation != null) {
                confirmation.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                try {
                    context.startActivity(confirmation);
                } catch (Throwable t) {
                    Log.e(TAG, "Could not open Android install confirmation", t);
                }
            }
            return;
        }
        if (status == PackageInstaller.STATUS_SUCCESS) {
            Log.i(TAG, "TimerRoot update installed: " + intent.getStringExtra(EXTRA_BUILD_ID));
        } else {
            Log.w(TAG, "TimerRoot update installer status=" + status + " message="
                    + intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE));
        }
    }
}
