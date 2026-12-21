package dev.mocika.shield.loader;

import android.app.Activity;
import android.app.ActivityManager;
import android.app.AlertDialog;
import android.app.Application;
import android.content.ActivityNotFoundException;
import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.os.Bundle;
import android.os.Process;

import java.util.List;
import java.util.Locale;

/** 只显示固定的故障提示。每次重试都从应用入口重新申请授权。 */
public final class ByosRecoveryActivity extends Activity {
    static final String PROCESS = ":shellsmith_recovery";

    static String processName(Context context) {
        if (Build.VERSION.SDK_INT >= 28) return Application.getProcessName();
        ActivityManager manager = context.getSystemService(ActivityManager.class);
        if (manager == null) return null;
        List<ActivityManager.RunningAppProcessInfo> processes = manager.getRunningAppProcesses();
        if (processes != null) {
            for (ActivityManager.RunningAppProcessInfo item : processes) {
                if (item.pid == Process.myPid()) return item.processName;
            }
        }
        return null;
    }

    static void show(Context context, String code) {
        android.util.Log.w("Shellsmith", "BYOS " + code);
        if (context.getApplicationInfo().processName.equals(processName(context))) {
            Intent intent = new Intent(context, ByosRecoveryActivity.class)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TASK)
                    .putExtra("reason", code);
            // 失败的入口不能留在提示页下面，否则系统可能反复拉起它。
            try {
                context.startActivity(intent);
            } catch (ActivityNotFoundException | SecurityException unavailable) {
                android.util.Log.w("Shellsmith", "BYOS recovery unavailable");
            }
        }
        // 初始化已经中断，绝不能返回框架继续安装宿主 Provider 或启动业务进程。
        System.exit(0);
    }

    static String message(String code, boolean zh) {
        if ("K03_401".equals(code) || "K03_403".equals(code) || "K17".equals(code)) {
            return zh ? "当前安装未获得授权。请联系管理员确认授权后重试。"
                    : "This installation is not authorized. Check with your administrator before retrying.";
        }
        if ("K10".equals(code) || "K12".equals(code) || "K14".equals(code) || "K15".equals(code)) {
            return zh ? "无法连接授权服务。请检查网络连接，稍后重试。"
                    : "Cannot reach the authorization service. Check your connection and try again.";
        }
        if (code != null && code.startsWith("K03_5")) {
            return zh ? "授权服务暂时不可用。请稍后重试。"
                    : "The authorization service is temporarily unavailable. Try again later.";
        }
        return zh ? "无法完成授权验证。请稍后重试，或联系管理员。"
                : "Authorization could not be verified. Try again later or contact your administrator.";
    }

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        boolean zh = "zh".equals(Locale.getDefault().getLanguage());
        String code = getIntent().getStringExtra("reason");
        Intent launch = getPackageManager().getLaunchIntentForPackage(getPackageName());
        AlertDialog.Builder dialog = new AlertDialog.Builder(this)
                .setTitle(zh ? "暂时无法启动" : "Unable to start")
                .setMessage(message(code, zh))
                .setNegativeButton(zh ? "退出" : "Exit", (view, which) -> finishAndRemoveTask())
                .setOnCancelListener(view -> finishAndRemoveTask());
        if (launch != null) {
            dialog.setPositiveButton(zh ? "重试" : "Retry", (view, which) -> {
                try {
                    startActivity(launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TASK));
                    finish();
                } catch (ActivityNotFoundException | SecurityException unavailable) {
                    finishAndRemoveTask();
                }
            });
        }
        dialog.show();
    }
}
