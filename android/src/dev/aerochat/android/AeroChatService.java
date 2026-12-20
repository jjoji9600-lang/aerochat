package dev.aerochat.android;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.IBinder;

/**
 * AeroChat 无 VPN 前台常驻服务：
 * 加载 Rust 动态库 libaerochat_android.so，在后台保活 QUIC/TCP 抗量子端到端加密聊天长连接，
 * 绝不抢占安卓 VPN 通道，与 Clash 等代理工具 100% 零冲突。
 */
public class AeroChatService extends Service {
    public static final String ACTION_STOP = "dev.aerochat.android.ACTION_STOP";
    private static final String CHANNEL_ID = "aerochat_keepalive_channel";
    private static final int NOTIF_ID = 2001;

    private static volatile String sEndpoint = null;

    static {
        System.loadLibrary("aerochat_android");
    }

    /** JNI：启动 Rust 核心引擎与仅绑定 127.0.0.1 的本地控制服务，返回 "port:token" 或 "ERR:..." */
    public static native String nativeStart(String configDir);

    /** JNI：优雅断开连接并停止 Rust 核心引擎 */
    public static native void nativeStop();

    /** 确保引擎单例已启动并返回本地端口与令牌 */
    public static synchronized String ensureStarted(String configDir) {
        if (sEndpoint == null || sEndpoint.startsWith("ERR:")) {
            sEndpoint = nativeStart(configDir);
        }
        return sEndpoint;
    }

    @Override
    public void onCreate() {
        super.onCreate();
        createNotificationChannel();
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && ACTION_STOP.equals(intent.getAction())) {
            nativeStop();
            sEndpoint = null;
            stopForeground(true);
            stopSelf();
            return START_NOT_STICKY;
        }

        ensureStarted(getFilesDir().getAbsolutePath());
        Notification notif = buildNotification();
        if (Build.VERSION.SDK_INT >= 29) {
            startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC);
        } else {
            startForeground(NOTIF_ID, notif);
        }
        return START_STICKY;
    }

    @Override
    public void onDestroy() {
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    private void createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= 26) {
            NotificationChannel ch = new NotificationChannel(
                CHANNEL_ID,
                "AeroChat 加密聊天保活",
                NotificationManager.IMPORTANCE_LOW
            );
            ch.setDescription("保持 AeroChat 端到端加密聊天长连接在后台稳定在线（不占用 VPN）");
            NotificationManager nm = getSystemService(NotificationManager.class);
            if (nm != null) {
                nm.createNotificationChannel(ch);
            }
        }
    }

    private Notification buildNotification() {
        Intent openIntent = new Intent(this, MainActivity.class);
        openIntent.setFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        int piFlags = Build.VERSION.SDK_INT >= 23
            ? (PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE)
            : PendingIntent.FLAG_UPDATE_CURRENT;
        PendingIntent openPi = PendingIntent.getActivity(this, 0, openIntent, piFlags);

        Intent stopIntent = new Intent(this, AeroChatService.class);
        stopIntent.setAction(ACTION_STOP);
        PendingIntent stopPi = PendingIntent.getService(this, 1, stopIntent, piFlags);

        Notification.Builder builder = Build.VERSION.SDK_INT >= 26
            ? new Notification.Builder(this, CHANNEL_ID)
            : new Notification.Builder(this);

        return builder
            .setContentTitle("AeroChat 加密聊天在线")
            .setContentText("端到端加密 · 无 VPN 模式 · 与 Clash 共存")
            .setSmallIcon(android.R.drawable.stat_notify_chat)
            .setOngoing(true)
            .setContentIntent(openPi)
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, "停止服务", stopPi)
            .build();
    }
}
