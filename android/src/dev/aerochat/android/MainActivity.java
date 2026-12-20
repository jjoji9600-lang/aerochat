package dev.aerochat.android;

import android.Manifest;
import android.annotation.SuppressLint;
import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.ContentResolver;
import android.content.ContentValues;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.provider.MediaStore;
import android.util.Base64;
import android.webkit.JavascriptInterface;
import android.webkit.PermissionRequest;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Toast;

import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStream;

/**
 * AeroChat 安卓主界面：
 * 承载深色触控优先的微信/Telegram 风格端到端加密图文聊天面板，
 * 完整支持原生相册多选发图（onShowFileChooser，Android 9~16 零存储权限弹窗）、
 * 原生剪贴板复制与一键保存加密图片到系统相册（MediaStore Pictures/AeroChat）、
 * 以及 WebView 端 MediaRecorder 语音录制所需的麦克风权限桥接。
 */
public class MainActivity extends Activity {
    private static final int REQ_POST_NOTIFICATIONS = 101;
    private static final int REQ_FILE_CHOOSER = 1002;
    private static final int REQ_RECORD_AUDIO = 103;

    private WebView webView;
    private ValueCallback<Uri[]> filePathCallback;
    // 等待用户在系统弹窗中授予 RECORD_AUDIO 的 WebView 权限请求
    private PermissionRequest pendingAudioPermission;

    @SuppressLint("SetJavaScriptEnabled")
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        // Android 13+ 请求通知权限以展示前台保活通知
        if (Build.VERSION.SDK_INT >= 33) {
            if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, REQ_POST_NOTIFICATIONS);
            }
        }

        // 启动无 VPN 前台常驻服务与 Rust 加密聊天核心
        String endpoint = AeroChatService.ensureStarted(getFilesDir().getAbsolutePath());
        Intent svc = new Intent(this, AeroChatService.class);
        if (Build.VERSION.SDK_INT >= 26) {
            startForegroundService(svc);
        } else {
            startService(svc);
        }

        webView = new WebView(this);
        webView.setBackgroundColor(Color.parseColor("#0b1120"));
        WebSettings ws = webView.getSettings();
        ws.setJavaScriptEnabled(true);
        ws.setDomStorageEnabled(true);
        ws.setAllowFileAccess(false);
        ws.setAllowContentAccess(true);
        ws.setBuiltInZoomControls(false);

        webView.setWebViewClient(new WebViewClient());
        webView.setWebChromeClient(new WebChromeClient() {
            @Override
            public boolean onShowFileChooser(
                WebView view,
                ValueCallback<Uri[]> callback,
                FileChooserParams fileChooserParams
            ) {
                // 若存在未完成的文件选择回调，先安全取消避免 WebView 卡死
                if (filePathCallback != null) {
                    filePathCallback.onReceiveValue(null);
                    filePathCallback = null;
                }
                filePathCallback = callback;

                try {
                    Intent intent = new Intent(Intent.ACTION_GET_CONTENT);
                    intent.addCategory(Intent.CATEGORY_OPENABLE);
                    intent.setType("image/*");
                    intent.putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true);
                    startActivityForResult(
                        Intent.createChooser(intent, "选择要发送的图片"),
                        REQ_FILE_CHOOSER
                    );
                    return true;
                } catch (Exception e) {
                    filePathCallback = null;
                    Toast.makeText(MainActivity.this, "无法打开系统相册: " + e.getMessage(), Toast.LENGTH_SHORT).show();
                    return false;
                }
            }

            @Override
            public void onPermissionRequest(final PermissionRequest request) {
                // 只放行音频采集（语音消息录音），其余资源（摄像头等）一律拒绝
                final String[] resources = request.getResources();
                boolean wantsAudio = false;
                if (resources != null) {
                    for (String res : resources) {
                        if (PermissionRequest.RESOURCE_AUDIO_CAPTURE.equals(res)) {
                            wantsAudio = true;
                        }
                    }
                }
                if (!wantsAudio) {
                    request.deny();
                    return;
                }
                if (checkSelfPermission(Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED) {
                    request.grant(new String[]{PermissionRequest.RESOURCE_AUDIO_CAPTURE});
                } else {
                    // 先拒绝之前挂起的旧请求，再发起系统运行时授权；授权结果在 onRequestPermissionsResult 中回传
                    if (pendingAudioPermission != null) {
                        pendingAudioPermission.deny();
                    }
                    pendingAudioPermission = request;
                    requestPermissions(new String[]{Manifest.permission.RECORD_AUDIO}, REQ_RECORD_AUDIO);
                }
            }

            @Override
            public void onPermissionRequestCanceled(PermissionRequest request) {
                if (pendingAudioPermission == request) {
                    pendingAudioPermission = null;
                }
            }
        });

        // 暴露安卓原生剪贴板与相册保存能力
        webView.addJavascriptInterface(new AndroidBridge(), "AndroidBridge");
        setContentView(webView);

        if (endpoint != null && !endpoint.startsWith("ERR:") && endpoint.contains(":")) {
            String[] parts = endpoint.split(":", 2);
            String url = "http://127.0.0.1:" + parts[0] + "/?t=" + parts[1];
            webView.loadUrl(url);
        } else {
            String err = endpoint == null ? "引擎未返回端口" : endpoint;
            Toast.makeText(this, "AeroChat 启动失败: " + err, Toast.LENGTH_LONG).show();
            webView.loadData(
                "<html><body style='background:#0b1120;color:#fca5a5;padding:24px;font-family:sans-serif'>"
                    + "<h2>AeroChat 启动异常</h2><p>" + escapeHtml(err) + "</p></body></html>",
                "text/html; charset=utf-8",
                "UTF-8"
            );
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        if (requestCode == REQ_FILE_CHOOSER) {
            if (filePathCallback == null) {
                return;
            }
            Uri[] results = null;
            if (resultCode == Activity.RESULT_OK && data != null) {
                ClipData clipData = data.getClipData();
                if (clipData != null && clipData.getItemCount() > 0) {
                    int count = clipData.getItemCount();
                    results = new Uri[count];
                    for (int i = 0; i < count; i++) {
                        results[i] = clipData.getItemAt(i).getUri();
                    }
                } else {
                    Uri single = data.getData();
                    if (single != null) {
                        results = new Uri[]{single};
                    }
                }
            }
            filePathCallback.onReceiveValue(results);
            filePathCallback = null;
            return;
        }
        super.onActivityResult(requestCode, resultCode, data);
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        if (requestCode == REQ_RECORD_AUDIO) {
            PermissionRequest pending = pendingAudioPermission;
            pendingAudioPermission = null;
            if (pending != null) {
                boolean granted = grantResults.length > 0
                    && grantResults[0] == PackageManager.PERMISSION_GRANTED;
                if (granted) {
                    pending.grant(new String[]{PermissionRequest.RESOURCE_AUDIO_CAPTURE});
                } else {
                    pending.deny();
                    Toast.makeText(this, "未授予麦克风权限，无法录制语音消息", Toast.LENGTH_SHORT).show();
                }
            }
            return;
        }
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
    }

    @Override
    public void onBackPressed() {
        if (webView != null && webView.canGoBack()) {
            webView.goBack();
        } else {
            // 返回键退回后台，维持加密聊天长连接不断线
            moveTaskToBack(true);
        }
    }

    private static String escapeHtml(String s) {
        if (s == null) return "";
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }

    /** 供前端页面调用的安卓原生桥接能力 */
    private class AndroidBridge {
        /** 使用系统原生 ClipboardManager 复制文字 */
        @JavascriptInterface
        public boolean copyText(String text) {
            try {
                ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                if (cm != null) {
                    cm.setPrimaryClip(ClipData.newPlainText("AeroChat", text == null ? "" : text));
                    return true;
                }
            } catch (Exception ignored) {
            }
            return false;
        }

        /**
         * 将前端传入的 Base64 图片保存到相册：
         * - Android 10+ (API 29+)：使用 MediaStore.Images.Media + RELATIVE_PATH = "Pictures/AeroChat" 写入系统相册（零存储权限弹窗）
         * - Android 9 (API 28)：回落至应用专属目录 getExternalFilesDir(Environment.DIRECTORY_PICTURES)/AeroChat
         */
        @JavascriptInterface
        public String saveImage(String fileName, String mimeType, String base64Data) {
            if (base64Data == null || base64Data.isEmpty()) {
                return "ERR:图片数据为空";
            }
            try {
                String pureB64 = base64Data;
                int commaIdx = pureB64.indexOf(',');
                if (commaIdx >= 0 && pureB64.substring(0, commaIdx).contains("base64")) {
                    pureB64 = pureB64.substring(commaIdx + 1);
                }
                byte[] bytes = Base64.decode(pureB64, Base64.DEFAULT);
                if (bytes == null || bytes.length == 0) {
                    return "ERR:图片解码为空";
                }

                String safeMime = (mimeType == null || mimeType.trim().isEmpty())
                    ? "image/jpeg"
                    : mimeType.trim().toLowerCase();
                String ext = mimeToExt(safeMime);
                String safeName = sanitizeFileName(fileName, ext);

                if (Build.VERSION.SDK_INT >= 29) {
                    ContentValues values = new ContentValues();
                    values.put(MediaStore.Images.Media.DISPLAY_NAME, safeName);
                    values.put(MediaStore.Images.Media.MIME_TYPE, safeMime);
                    values.put(MediaStore.Images.Media.RELATIVE_PATH, Environment.DIRECTORY_PICTURES + "/AeroChat");
                    values.put(MediaStore.Images.Media.IS_PENDING, 1);

                    ContentResolver resolver = getContentResolver();
                    Uri uri = resolver.insert(MediaStore.Images.Media.EXTERNAL_CONTENT_URI, values);
                    if (uri == null) {
                        return "ERR:无法创建相册条目";
                    }
                    try (OutputStream os = resolver.openOutputStream(uri)) {
                        if (os == null) {
                            resolver.delete(uri, null, null);
                            return "ERR:无法打开相册写入流";
                        }
                        os.write(bytes);
                        os.flush();
                    } catch (Exception writeErr) {
                        resolver.delete(uri, null, null);
                        throw writeErr;
                    }

                    ContentValues done = new ContentValues();
                    done.put(MediaStore.Images.Media.IS_PENDING, 0);
                    resolver.update(uri, done, null, null);
                    return "已保存到相册 Pictures/AeroChat/" + safeName;
                } else {
                    File baseDir = getExternalFilesDir(Environment.DIRECTORY_PICTURES);
                    if (baseDir == null) {
                        baseDir = getFilesDir();
                    }
                    File targetDir = new File(baseDir, "AeroChat");
                    if (!targetDir.exists() && !targetDir.mkdirs()) {
                        return "ERR:无法创建本地图片目录";
                    }
                    File outFile = new File(targetDir, safeName);
                    try (FileOutputStream fos = new FileOutputStream(outFile)) {
                        fos.write(bytes);
                        fos.flush();
                    }
                    return "已保存到 " + outFile.getAbsolutePath();
                }
            } catch (Exception e) {
                return "ERR:保存图片失败: " + e.getMessage();
            }
        }
    }

    private static String mimeToExt(String mime) {
        if (mime.contains("png")) return ".png";
        if (mime.contains("webp")) return ".webp";
        if (mime.contains("gif")) return ".gif";
        return ".jpg";
    }

    private static String sanitizeFileName(String raw, String fallbackExt) {
        String name = raw == null ? "" : raw.trim();
        name = name.replace('\\', '_').replace('/', '_').replace("..", "_");
        if (name.isEmpty()) {
            name = "aerochat_" + System.currentTimeMillis() + fallbackExt;
        } else if (!name.contains(".")) {
            name = name + fallbackExt;
        }
        return name;
    }
}
