package com.example;

import android.Manifest;
import android.annotation.SuppressLint;
import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.database.Cursor;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Color;
import android.media.MediaRecorder;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.provider.ContactsContract;
import android.provider.MediaStore;
import android.provider.OpenableColumns;
import android.util.Base64;
import android.view.View;
import android.view.Window;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.webkit.PermissionRequest;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.FrameLayout;
import android.window.OnBackInvokedCallback;
import android.window.OnBackInvokedDispatcher;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

/**
 * Pure Java Android Activity (zero Kotlin, zero AndroidX dependencies — directly buildable
 * in Termux without Gradle as well as in Android Studio / AI Studio).
 *
 * Hosts a hardened edge-to-edge WebView running CipherChat's Bootstrap + FontAwesome +
 * Google Fonts UI with native E2EE cryptography, GitHub REST API v3 backend,
 * zero-permission Android Photo Picker, SAF document picker, and MediaRecorder voice notes.
 */
public final class MainActivity extends Activity implements ChatBridge.HostCallbacks {

    private static final int REQ_PICK_IMAGE = 1001;
    private static final int REQ_PICK_DOCUMENT = 1002;
    private static final int REQ_AUDIO_PERMISSION = 1003;
    private static final int REQ_CONTACTS_PERMISSION = 1004;
    private static final int REQ_CAMERA_PERMISSION = 1005;
    private static final int REQ_PICK_QR_IMAGE = 1006;

    private static final String ASSET_HOST = "appassets.androidplatform.net";
    private static final String START_URL = "https://" + ASSET_HOST + "/index.html";

    private WebView webView;
    private ChatBridge chatBridge;
    private LocalStore localStore;

    private String pendingMediaChatId;
    private String pendingVoiceChatId;
    private MediaRecorder mediaRecorder;
    private File currentVoiceFile;
    private long voiceRecordStartMs;

    private volatile int insetTopDp = 0;
    private volatile int insetBottomDp = 0;
    private volatile boolean pageLoaded = false;

    @SuppressLint("SetJavaScriptEnabled")
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        localStore = new LocalStore(this);
        CryptoEngine cryptoEngine = new CryptoEngine(this);
        GitHubBackendService githubService = new GitHubBackendService(localStore);
        chatBridge = new ChatBridge(this, cryptoEngine, localStore, githubService, this);

        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(Color.BLACK);

        webView = new WebView(this);
        webView.setBackgroundColor(Color.BLACK);
        webView.setOverScrollMode(View.OVER_SCROLL_NEVER);

        WebSettings settings = webView.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setDomStorageEnabled(false);
        settings.setDatabaseEnabled(false);
        settings.setAllowFileAccess(false);
        settings.setAllowContentAccess(false);
        settings.setAllowFileAccessFromFileURLs(false);
        settings.setAllowUniversalAccessFromFileURLs(false);
        settings.setMediaPlaybackRequiresUserGesture(false);
        settings.setBuiltInZoomControls(false);
        settings.setDisplayZoomControls(false);
        settings.setSupportZoom(false);
        settings.setLoadWithOverviewMode(true);
        settings.setUseWideViewPort(true);
        settings.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);

        webView.addJavascriptInterface(chatBridge, "AndroidBridge");

        webView.setWebChromeClient(new WebChromeClient() {
            @Override
            public void onPermissionRequest(PermissionRequest request) {
                runOnUiThread(() -> {
                    if (request == null) return;
                    Uri origin = request.getOrigin();
                    boolean trustedOrigin = origin != null
                            && "https".equalsIgnoreCase(origin.getScheme())
                            && ASSET_HOST.equalsIgnoreCase(origin.getHost());
                    String[] resources = request.getResources();
                    boolean wantsVideo = false;
                    if (resources != null) {
                        for (String r : resources) {
                            if (PermissionRequest.RESOURCE_VIDEO_CAPTURE.equals(r)) {
                                wantsVideo = true;
                            }
                        }
                    }
                    if (trustedOrigin && wantsVideo
                            && checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) {
                        request.grant(new String[]{PermissionRequest.RESOURCE_VIDEO_CAPTURE});
                    } else {
                        request.deny();
                    }
                });
            }
        });
        webView.setWebViewClient(new WebViewClient() {
            @Override
            public WebResourceResponse shouldInterceptRequest(WebView view, WebResourceRequest request) {
                Uri uri = request != null ? request.getUrl() : null;
                if (uri != null
                        && "https".equalsIgnoreCase(uri.getScheme())
                        && ASSET_HOST.equalsIgnoreCase(uri.getHost())) {
                    return serveLocalAsset(uri.getPath());
                }
                return super.shouldInterceptRequest(view, request);
            }

            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                Uri uri = request.getUrl();
                if (uri != null
                        && "https".equalsIgnoreCase(uri.getScheme())
                        && ASSET_HOST.equalsIgnoreCase(uri.getHost())) {
                    return false;
                }
                // Block any navigation away from local bundled UI to protect the JS bridge
                return true;
            }

            @Override
            public void onPageFinished(WebView view, String url) {
                super.onPageFinished(view, url);
                pageLoaded = true;
                applySafeAreaInsetsToWebView();
                if (chatBridge != null) {
                    chatBridge.processPendingInviteIfReady();
                }
            }
        });

        root.addView(webView, new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT
        ));

        root.setOnApplyWindowInsetsListener((v, insets) -> {
            float density = getResources().getDisplayMetrics().density;
            int topPx;
            int bottomPx;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                android.graphics.Insets sysBars = insets.getInsets(
                        WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
                android.graphics.Insets ime = insets.getInsets(WindowInsets.Type.ime());
                topPx = sysBars.top;
                bottomPx = Math.max(sysBars.bottom, ime.bottom);
            } else {
                topPx = insets.getSystemWindowInsetTop();
                bottomPx = insets.getSystemWindowInsetBottom();
            }
            insetTopDp = Math.round(topPx / Math.max(density, 1f));
            insetBottomDp = Math.round(bottomPx / Math.max(density, 1f));
            applySafeAreaInsetsToWebView();
            return insets;
        });

        setContentView(root);
        configureEdgeToEdge(localStore.getThemeMode());
        root.requestApplyInsets();
        captureInviteIntent(getIntent());
        webView.loadUrl(START_URL);

        registerBackHandler();
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        captureInviteIntent(intent);
        if (pageLoaded && chatBridge != null) {
            chatBridge.processPendingInviteIfReady();
        }
    }

    private void captureInviteIntent(Intent intent) {
        if (intent == null) return;
        Uri data = intent.getData();
        if (data == null) return;
        String scheme = data.getScheme();
        boolean isCipherScheme = "cipherchat".equalsIgnoreCase(scheme);
        boolean isHttpsInvite = ("https".equalsIgnoreCase(scheme) || "http".equalsIgnoreCase(scheme))
                && (data.getQueryParameter("u") != null
                || data.getQueryParameter("invite") != null
                || data.getQueryParameter("group") != null);
        if (isCipherScheme || isHttpsInvite) {
            String raw = data.toString();
            if (raw.length() <= 512) {
                localStore.savePendingInviteUri(raw);
            }
        }
    }

    private WebResourceResponse serveLocalAsset(String rawPath) {
        String rel = (rawPath == null) ? "" : rawPath;
        while (rel.startsWith("/")) {
            rel = rel.substring(1);
        }
        if (rel.isEmpty()) {
            rel = "index.html";
        }
        if (rel.contains("..") || rel.contains("\\")) {
            return new WebResourceResponse(
                    "text/plain", "UTF-8", 403, "Forbidden", null,
                    new ByteArrayInputStream(new byte[0]));
        }
        try {
            InputStream stream = getAssets().open("www/" + rel);
            String lower = rel.toLowerCase(Locale.US);
            String mime = "application/octet-stream";
            String encoding = null;
            if (lower.endsWith(".html")) {
                mime = "text/html";
                encoding = "UTF-8";
            } else if (lower.endsWith(".css")) {
                mime = "text/css";
                encoding = "UTF-8";
            } else if (lower.endsWith(".js")) {
                mime = "application/javascript";
                encoding = "UTF-8";
            } else if (lower.endsWith(".json")) {
                mime = "application/json";
                encoding = "UTF-8";
            } else if (lower.endsWith(".svg")) {
                mime = "image/svg+xml";
                encoding = "UTF-8";
            } else if (lower.endsWith(".jpg") || lower.endsWith(".jpeg")) {
                mime = "image/jpeg";
            } else if (lower.endsWith(".png")) {
                mime = "image/png";
            } else if (lower.endsWith(".webp")) {
                mime = "image/webp";
            }
            return new WebResourceResponse(mime, encoding, stream);
        } catch (Exception e) {
            return new WebResourceResponse(
                    "text/plain", "UTF-8", 404, "Not Found", null,
                    new ByteArrayInputStream(new byte[0]));
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (webView != null) webView.onResume();
        if (chatBridge != null) chatBridge.startPolling();
    }

    @Override
    protected void onPause() {
        stopVoiceRecorderInternal(false);
        if (chatBridge != null) chatBridge.stopPolling();
        if (webView != null) webView.onPause();
        super.onPause();
    }

    @Override
    protected void onDestroy() {
        stopVoiceRecorderInternal(false);
        if (chatBridge != null) chatBridge.shutdown();
        if (webView != null) {
            webView.removeJavascriptInterface("AndroidBridge");
            webView.destroy();
        }
        super.onDestroy();
    }

    @SuppressWarnings("deprecation")
    private void configureEdgeToEdge(String themeMode) {
        Window window = getWindow();
        if (window == null) return;
        View decorView = window.getDecorView();
        window.setStatusBarColor(Color.TRANSPARENT);
        window.setNavigationBarColor(Color.TRANSPARENT);
        boolean lightIcons = !"light".equals(themeMode);

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            window.setDecorFitsSystemWindows(false);
            WindowInsetsController controller = decorView != null
                    ? decorView.getWindowInsetsController()
                    : null;
            if (controller != null) {
                int mask = WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS
                        | WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS;
                controller.setSystemBarsAppearance(lightIcons ? 0 : mask, mask);
            }
        } else if (decorView != null) {
            int flags = View.SYSTEM_UI_FLAG_LAYOUT_STABLE
                    | View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN
                    | View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION;
            if (!lightIcons && Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                flags |= View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR
                        | View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR;
            }
            decorView.setSystemUiVisibility(flags);
        }
    }

    private void registerBackHandler() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            getOnBackInvokedDispatcher().registerOnBackInvokedCallback(
                    OnBackInvokedDispatcher.PRIORITY_DEFAULT,
                    this::handleBackPress
            );
        }
    }

    @SuppressWarnings("deprecation")
    @Override
    public void onBackPressed() {
        handleBackPress();
    }

    private void handleBackPress() {
        if (webView != null && pageLoaded) {
            webView.evaluateJavascript(
                    "(function(){ return window.CipherApp && window.CipherApp.handleBack ? window.CipherApp.handleBack() : false; })()",
                    value -> {
                        if (!"true".equals(value)) {
                            finish();
                        }
                    }
            );
        } else {
            finish();
        }
    }

    private void applySafeAreaInsetsToWebView() {
        if (!pageLoaded || webView == null) return;
        final String js = "document.documentElement.style.setProperty('--sat','" + insetTopDp + "px');"
                + "document.documentElement.style.setProperty('--sab','" + insetBottomDp + "px');";
        runOnUiThread(() -> {
            if (webView != null) {
                webView.evaluateJavascript(js, null);
            }
        });
    }

    // ==================== ChatBridge.HostCallbacks ====================

    @Override
    public void dispatchToJs(String eventName, String jsonPayload) {
        runOnUiThread(() -> {
            if (webView == null || !pageLoaded) return;
            String safeEvent = JSONObject.quote(eventName);
            String safeJson = JSONObject.quote(jsonPayload == null ? "{}" : jsonPayload);
            webView.evaluateJavascript(
                    "if(window.CipherApp && window.CipherApp.onNativeEvent){"
                            + "window.CipherApp.onNativeEvent(" + safeEvent + "," + safeJson + ");}",
                    null
            );
        });
    }

    @Override
    public void onThemeChanged(String themeMode) {
        runOnUiThread(() -> configureEdgeToEdge(themeMode));
    }

    @Override
    public void requestPickImage(String chatId) {
        runOnUiThread(() -> {
            pendingMediaChatId = chatId;
            Intent intent;
            // Zero-permission Android Photo Picker on API 33+, SAF fallback on older APIs
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                intent = new Intent(MediaStore.ACTION_PICK_IMAGES);
                intent.setType("image/*");
            } else {
                intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
                intent.addCategory(Intent.CATEGORY_OPENABLE);
                intent.setType("image/*");
            }
            try {
                startActivityForResult(intent, REQ_PICK_IMAGE);
            } catch (Exception e) {
                Intent fallback = new Intent(Intent.ACTION_OPEN_DOCUMENT);
                fallback.addCategory(Intent.CATEGORY_OPENABLE);
                fallback.setType("image/*");
                startActivityForResult(fallback, REQ_PICK_IMAGE);
            }
        });
    }

    @Override
    public void requestPickDocument(String chatId) {
        runOnUiThread(() -> {
            pendingMediaChatId = chatId;
            Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
            intent.addCategory(Intent.CATEGORY_OPENABLE);
            intent.setType("*/*");
            startActivityForResult(intent, REQ_PICK_DOCUMENT);
        });
    }

    @Override
    public void requestStartVoiceRecording(String chatId) {
        runOnUiThread(() -> {
            pendingVoiceChatId = chatId;
            if (checkSelfPermission(Manifest.permission.RECORD_AUDIO) != PackageManager.PERMISSION_GRANTED) {
                requestPermissions(new String[]{Manifest.permission.RECORD_AUDIO}, REQ_AUDIO_PERMISSION);
                return;
            }
            startVoiceRecorderInternal();
        });
    }

    @Override
    public void requestStopVoiceRecording(boolean send) {
        runOnUiThread(() -> stopVoiceRecorderInternal(send));
    }

    @Override
    public void requestSyncContacts() {
        runOnUiThread(() -> {
            if (checkSelfPermission(Manifest.permission.READ_CONTACTS) != PackageManager.PERMISSION_GRANTED) {
                requestPermissions(new String[]{Manifest.permission.READ_CONTACTS}, REQ_CONTACTS_PERMISSION);
                return;
            }
            readDeviceContactsAsync();
        });
    }

    @Override
    public void requestShareText(String title, String text) {
        runOnUiThread(() -> {
            try {
                Intent share = new Intent(Intent.ACTION_SEND);
                share.setType("text/plain");
                share.putExtra(Intent.EXTRA_TEXT, text == null ? "" : text);
                startActivity(Intent.createChooser(share, title == null ? "Share" : title));
            } catch (Exception ignored) {
            }
        });
    }

    @Override
    public void requestSmsInvite(String phoneNumber, String message) {
        runOnUiThread(() -> {
            String cleanPhone = phoneNumber == null ? "" : phoneNumber.replaceAll("[^0-9+]", "");
            try {
                if (!cleanPhone.isEmpty()) {
                    Intent smsIntent = new Intent(Intent.ACTION_SENDTO, Uri.parse("smsto:" + cleanPhone));
                    smsIntent.putExtra("sms_body", message == null ? "" : message);
                    startActivity(smsIntent);
                    return;
                }
            } catch (Exception ignored) {
            }
            requestShareText("Invite to CipherChat", message);
        });
    }

    @Override
    public void requestCameraForQr() {
        runOnUiThread(() -> {
            if (checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
                requestPermissions(new String[]{Manifest.permission.CAMERA}, REQ_CAMERA_PERMISSION);
                return;
            }
            chatBridge.onCameraPermissionResult(true);
        });
    }

    @Override
    public void requestPickQrImage() {
        runOnUiThread(() -> {
            Intent intent;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                intent = new Intent(MediaStore.ACTION_PICK_IMAGES);
                intent.setType("image/*");
            } else {
                intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
                intent.addCategory(Intent.CATEGORY_OPENABLE);
                intent.setType("image/*");
            }
            try {
                startActivityForResult(intent, REQ_PICK_QR_IMAGE);
            } catch (Exception e) {
                Intent fallback = new Intent(Intent.ACTION_OPEN_DOCUMENT);
                fallback.addCategory(Intent.CATEGORY_OPENABLE);
                fallback.setType("image/*");
                startActivityForResult(fallback, REQ_PICK_QR_IMAGE);
            }
        });
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode == REQ_AUDIO_PERMISSION) {
            if (grantResults.length > 0 && grantResults[0] == PackageManager.PERMISSION_GRANTED) {
                startVoiceRecorderInternal();
            } else {
                chatBridge.notifyVoiceState(false, "Microphone permission denied.");
            }
        } else if (requestCode == REQ_CONTACTS_PERMISSION) {
            if (grantResults.length > 0 && grantResults[0] == PackageManager.PERMISSION_GRANTED) {
                readDeviceContactsAsync();
            } else {
                chatBridge.onContactsPermissionDenied();
            }
        } else if (requestCode == REQ_CAMERA_PERMISSION) {
            boolean granted = grantResults.length > 0 && grantResults[0] == PackageManager.PERMISSION_GRANTED;
            chatBridge.onCameraPermissionResult(granted);
        }
    }

    private void readDeviceContactsAsync() {
        new Thread(() -> {
            JSONArray list = new JSONArray();
            Set<String> seenKeys = new HashSet<>();
            String[] projection = new String[]{
                    ContactsContract.CommonDataKinds.Phone.DISPLAY_NAME_PRIMARY,
                    ContactsContract.CommonDataKinds.Phone.NUMBER,
                    ContactsContract.CommonDataKinds.Phone.NORMALIZED_NUMBER
            };
            try (Cursor cursor = getContentResolver().query(
                    ContactsContract.CommonDataKinds.Phone.CONTENT_URI,
                    projection,
                    null,
                    null,
                    ContactsContract.CommonDataKinds.Phone.DISPLAY_NAME_PRIMARY + " ASC"
            )) {
                if (cursor != null) {
                    int nameIdx = cursor.getColumnIndex(ContactsContract.CommonDataKinds.Phone.DISPLAY_NAME_PRIMARY);
                    int numIdx = cursor.getColumnIndex(ContactsContract.CommonDataKinds.Phone.NUMBER);
                    int normIdx = cursor.getColumnIndex(ContactsContract.CommonDataKinds.Phone.NORMALIZED_NUMBER);

                    while (cursor.moveToNext() && list.length() < 500) {
                        String rawName = nameIdx >= 0 ? cursor.getString(nameIdx) : "";
                        String rawNum = normIdx >= 0 ? cursor.getString(normIdx) : null;
                        if (rawNum == null || rawNum.trim().isEmpty()) {
                            rawNum = numIdx >= 0 ? cursor.getString(numIdx) : "";
                        }
                        String normalized = PhoneUtils.normalizePhone(rawNum);
                        if (normalized.isEmpty()) continue;

                        String dedupeKey = PhoneUtils.matchingSuffix(normalized);
                        if (dedupeKey.isEmpty() || !seenKeys.add(dedupeKey)) continue;

                        String safeName = (rawName == null || rawName.trim().isEmpty())
                                ? PhoneUtils.formatDisplayPhone(normalized)
                                : rawName.trim();
                        if (safeName.length() > 60) safeName = safeName.substring(0, 60);

                        JSONObject item = new JSONObject();
                        item.put("name", safeName);
                        item.put("phone", normalized);
                        item.put("phoneDisplay", PhoneUtils.formatDisplayPhone(normalized));
                        list.put(item);
                    }
                }
            } catch (Exception ignored) {
            }
            chatBridge.onDeviceContactsFetched(list);
        }).start();
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (resultCode != RESULT_OK || data == null || data.getData() == null) {
            return;
        }
        Uri uri = data.getData();
        if (requestCode == REQ_PICK_QR_IMAGE) {
            handlePickedQrImage(uri);
            return;
        }
        String targetChatId = pendingMediaChatId;
        if (targetChatId == null) return;

        if (requestCode == REQ_PICK_IMAGE) {
            handlePickedImage(targetChatId, uri);
        } else if (requestCode == REQ_PICK_DOCUMENT) {
            handlePickedDocument(targetChatId, uri);
        }
    }

    private void handlePickedQrImage(Uri uri) {
        new Thread(() -> {
            try {
                byte[] jpegBytes = readAndCompressImage(uri);
                if (jpegBytes != null && jpegBytes.length > 0) {
                    String b64 = Base64.encodeToString(jpegBytes, Base64.NO_WRAP);
                    chatBridge.onQrImagePicked(b64);
                }
            } catch (Exception ignored) {
            }
        }).start();
    }

    // ==================== NATIVE MEDIA & VOICE HELPERS ====================

    private void handlePickedImage(String chatId, Uri uri) {
        new Thread(() -> {
            try {
                String fileName = queryDisplayName(uri, "photo.jpg");
                byte[] jpegBytes = readAndCompressImage(uri);
                if (jpegBytes != null) {
                    chatBridge.sendMediaFromNative(chatId, "image", fileName, "image/jpeg", jpegBytes, 0);
                }
            } catch (Exception ignored) {
            }
        }).start();
    }

    private void handlePickedDocument(String chatId, Uri uri) {
        new Thread(() -> {
            try {
                String fileName = queryDisplayName(uri, "document.bin");
                String mimeType = getContentResolver().getType(uri);
                if (mimeType == null || mimeType.isEmpty()) mimeType = "application/octet-stream";
                byte[] raw = readUriBytes(uri, 1500 * 1024);
                chatBridge.sendMediaFromNative(chatId, "file", fileName, mimeType, raw, 0);
            } catch (Exception ignored) {
            }
        }).start();
    }

    private byte[] readAndCompressImage(Uri uri) throws Exception {
        BitmapFactory.Options bounds = new BitmapFactory.Options();
        bounds.inJustDecodeBounds = true;
        try (InputStream is = getContentResolver().openInputStream(uri)) {
            if (is == null) return null;
            BitmapFactory.decodeStream(is, null, bounds);
        }

        int maxDim = 1080;
        int sample = 1;
        while ((bounds.outWidth / sample) > maxDim * 2 || (bounds.outHeight / sample) > maxDim * 2) {
            sample *= 2;
        }

        BitmapFactory.Options opts = new BitmapFactory.Options();
        opts.inSampleSize = sample;
        Bitmap bmp;
        try (InputStream is = getContentResolver().openInputStream(uri)) {
            if (is == null) return null;
            bmp = BitmapFactory.decodeStream(is, null, opts);
        }
        if (bmp == null) return null;

        int w = bmp.getWidth();
        int h = bmp.getHeight();
        if (w > maxDim || h > maxDim) {
            float scale = Math.min((float) maxDim / w, (float) maxDim / h);
            Bitmap scaled = Bitmap.createScaledBitmap(bmp, Math.round(w * scale), Math.round(h * scale), true);
            if (scaled != bmp) bmp.recycle();
            bmp = scaled;
        }

        ByteArrayOutputStream out = new ByteArrayOutputStream();
        bmp.compress(Bitmap.CompressFormat.JPEG, 78, out);
        bmp.recycle();
        return out.toByteArray();
    }

    private byte[] readUriBytes(Uri uri, int maxBytes) throws Exception {
        try (InputStream is = getContentResolver().openInputStream(uri);
             ByteArrayOutputStream bos = new ByteArrayOutputStream()) {
            if (is == null) return new byte[0];
            byte[] buf = new byte[8192];
            int total = 0;
            int n;
            while ((n = is.read(buf)) != -1) {
                total += n;
                if (total > maxBytes) {
                    throw new IllegalArgumentException("File exceeds 1.5 MB encrypted sync limit");
                }
                bos.write(buf, 0, n);
            }
            return bos.toByteArray();
        }
    }

    private String queryDisplayName(Uri uri, String fallback) {
        try (Cursor c = getContentResolver().query(uri, null, null, null, null)) {
            if (c != null && c.moveToFirst()) {
                int idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                if (idx >= 0) {
                    String name = c.getString(idx);
                    if (name != null && !name.trim().isEmpty()) {
                        return name.trim();
                    }
                }
            }
        } catch (Exception ignored) {
        }
        return fallback;
    }

    @SuppressWarnings("deprecation")
    private void startVoiceRecorderInternal() {
        stopVoiceRecorderInternal(false);
        try {
            currentVoiceFile = new File(getCacheDir(), "voice_" + System.currentTimeMillis() + ".m4a");
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                mediaRecorder = new MediaRecorder(this);
            } else {
                mediaRecorder = new MediaRecorder();
            }
            mediaRecorder.setAudioSource(MediaRecorder.AudioSource.MIC);
            mediaRecorder.setOutputFormat(MediaRecorder.OutputFormat.MPEG_4);
            mediaRecorder.setAudioEncoder(MediaRecorder.AudioEncoder.AAC);
            mediaRecorder.setAudioEncodingBitRate(48000);
            mediaRecorder.setAudioSamplingRate(24000);
            mediaRecorder.setMaxDuration(60000);
            mediaRecorder.setOutputFile(currentVoiceFile.getAbsolutePath());
            mediaRecorder.prepare();
            mediaRecorder.start();
            voiceRecordStartMs = System.currentTimeMillis();
            chatBridge.notifyVoiceState(true, "Recording encrypted voice note...");
        } catch (Exception e) {
            stopVoiceRecorderInternal(false);
            chatBridge.notifyVoiceState(false, "Voice recording unavailable on this device.");
        }
    }

    private void stopVoiceRecorderInternal(boolean send) {
        if (mediaRecorder == null) return;
        int durationSec = Math.max(1, (int) ((System.currentTimeMillis() - voiceRecordStartMs) / 1000L));
        try {
            mediaRecorder.stop();
        } catch (Exception ignored) {
        }
        try {
            mediaRecorder.release();
        } catch (Exception ignored) {
        }
        mediaRecorder = null;

        File file = currentVoiceFile;
        String chatId = pendingVoiceChatId;
        currentVoiceFile = null;

        chatBridge.notifyVoiceState(false, "");

        if (send && file != null && file.exists() && file.length() > 128 && chatId != null) {
            new Thread(() -> {
                try (FileInputStream fis = new FileInputStream(file);
                     ByteArrayOutputStream bos = new ByteArrayOutputStream()) {
                    byte[] buf = new byte[4096];
                    int n;
                    while ((n = fis.read(buf)) != -1) {
                        bos.write(buf, 0, n);
                    }
                    chatBridge.sendMediaFromNative(
                            chatId, "voice", "voice_note.m4a", "audio/mp4", bos.toByteArray(), durationSec);
                } catch (Exception ignored) {
                } finally {
                    file.delete();
                }
            }).start();
        } else if (file != null) {
            file.delete();
        }
    }
}
