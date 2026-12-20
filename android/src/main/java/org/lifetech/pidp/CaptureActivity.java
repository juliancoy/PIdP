package org.lifetech.pidp;

import android.Manifest;
import android.app.Activity;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Bundle;
import android.view.WindowManager;
import android.webkit.PermissionRequest;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import java.io.IOException;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

public final class CaptureActivity extends Activity {
    private static final String ORIGIN = "https://appassets.androidplatform.net";
    private static final int CAMERA_PERMISSION = 1;
    private static final Map<String, String> ASSETS;
    private static final Map<String, String> HEADERS;

    static {
        Map<String, String> assets = new HashMap<>();
        assets.put("/index.html", "text/html");
        for (String module : new String[] {"capture", "detector", "challenge", "vision"}) {
            assets.put("/" + module + ".mjs", "text/javascript");
        }
        assets.put("/face_landmarker.task", "application/octet-stream");
        for (String runtime : new String[] {"vision_wasm_internal", "vision_wasm_module_internal"}) {
            assets.put("/wasm/" + runtime + ".js", "text/javascript");
            assets.put("/wasm/" + runtime + ".wasm", "application/wasm");
        }
        ASSETS = Collections.unmodifiableMap(assets);

        Map<String, String> headers = new HashMap<>();
        headers.put("Content-Security-Policy",
            "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'unsafe-inline'; "
            + "connect-src 'self'; base-uri 'none'; form-action 'none'");
        headers.put("Permissions-Policy", "camera=(self), microphone=()");
        headers.put("X-Content-Type-Options", "nosniff");
        HEADERS = Collections.unmodifiableMap(headers);
    }

    private static boolean isAppOrigin(Uri url) {
        return ORIGIN.equals(url.getScheme() + "://" + url.getAuthority());
    }

    private WebView view;
    private PermissionRequest pending;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        view = new WebView(this);
        view.getSettings().setJavaScriptEnabled(true);
        view.getSettings().setDomStorageEnabled(true);
        view.getSettings().setAllowFileAccess(false);
        view.getSettings().setAllowContentAccess(false);
        view.getSettings().setMediaPlaybackRequiresUserGesture(false);
        view.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView webView, WebResourceRequest request) {
                return true;
            }

            @Override
            public WebResourceResponse shouldInterceptRequest(WebView webView, WebResourceRequest request) {
                Uri url = request.getUrl();
                String path = url.getPath();
                String type = "GET".equals(request.getMethod()) && isAppOrigin(url)
                    && path != null ? ASSETS.get(path) : null;
                if (type != null) {
                    try {
                        return new WebResourceResponse(type, type.startsWith("text/") ? "UTF-8" : null,
                            200, "OK", HEADERS, getAssets().open(path.substring(1)));
                    } catch (IOException missingAsset) {
                        return new WebResourceResponse("text/plain", "UTF-8", 500, "Missing asset", Collections.emptyMap(), null);
                    }
                }
                return new WebResourceResponse("text/plain", "UTF-8", 403, "Forbidden", Collections.emptyMap(), null);
            }
        });
        view.setWebChromeClient(new WebChromeClient() {
            @Override
            public void onPermissionRequest(PermissionRequest request) {
                if (!isAppOrigin(request.getOrigin()) || pending != null
                    || request.getResources().length != 1
                    || !PermissionRequest.RESOURCE_VIDEO_CAPTURE.equals(request.getResources()[0])) {
                    request.deny();
                    return;
                }
                if (checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) {
                    request.grant(new String[] {PermissionRequest.RESOURCE_VIDEO_CAPTURE});
                    return;
                }
                pending = request;
                requestPermissions(new String[] {Manifest.permission.CAMERA}, CAMERA_PERMISSION);
            }

            @Override
            public void onPermissionRequestCanceled(PermissionRequest request) {
                if (pending == request) pending = null;
            }
        });
        view.setOnApplyWindowInsetsListener((content, insets) -> {
            content.setPadding(insets.getSystemWindowInsetLeft(), insets.getSystemWindowInsetTop(),
                insets.getSystemWindowInsetRight(), insets.getSystemWindowInsetBottom());
            return insets;
        });
        setContentView(view);
        view.loadUrl(ORIGIN + "/index.html");
    }

    @Override
    public void onRequestPermissionsResult(int code, String[] permissions, int[] results) {
        super.onRequestPermissionsResult(code, permissions, results);
        if (code != CAMERA_PERMISSION || pending == null) return;
        PermissionRequest request = pending;
        pending = null;
        if (results.length == 1 && results[0] == PackageManager.PERMISSION_GRANTED) {
            request.grant(new String[] {PermissionRequest.RESOURCE_VIDEO_CAPTURE});
        } else {
            request.deny();
        }
    }

    @Override
    protected void onStop() {
        super.onStop();
        view.reload();
    }

    @Override
    protected void onDestroy() {
        if (pending != null) pending.deny();
        view.destroy();
        super.onDestroy();
    }
}
