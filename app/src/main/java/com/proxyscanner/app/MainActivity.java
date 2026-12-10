package com.proxyscanner.app;

import android.app.Activity;
import android.content.*;
import android.os.Bundle;
import android.webkit.*;
import java.util.*;
import java.util.concurrent.*;
import org.json.JSONObject;

public class MainActivity extends Activity {
    private WebView web;
    private final ExecutorService jobs = Executors.newSingleThreadExecutor();
    private final ExecutorService authJobs = Executors.newFixedThreadPool(4);

    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        web = new WebView(this);
        web.getSettings().setJavaScriptEnabled(true);
        web.addJavascriptInterface(new Bridge(), "Android");
        web.loadUrl("file:///android_asset/index.html");
        setContentView(web);
    }

    @Override protected void onDestroy() { jobs.shutdownNow(); authJobs.shutdownNow(); super.onDestroy(); }

    private void js(String code) { runOnUiThread(() -> web.evaluateJavascript(code, null)); }

    private String appName(int uid) {
        String[] p = getPackageManager().getPackagesForUid(uid);
        if (p == null || p.length == 0) return "UID " + uid;
        try { return getPackageManager().getApplicationLabel(getPackageManager().getApplicationInfo(p[0], 0)).toString(); }
        catch (Exception e) { return p[0]; }
    }

    private void checkAll(List<String[]> list) throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(8);
        CountDownLatch done = new CountDownLatch(list.size());
        js("start(" + list.size() + ")");
        for (String[] t : list) pool.execute(() -> {
            try {
                ProxyChecker.Result r = ProxyChecker.check(t[0], Integer.parseInt(t[1]));
                JSONObject o = new JSONObject().put("host", t[0]).put("port", t[1]).put("app", t[2])
                        .put("type", r.type).put("status", r.status).put("ms", r.ms);
                js("add(" + o + ")");
            } catch (Exception ignored) { }
            finally { done.countDown(); }
        });
        pool.shutdown();
        done.await();
        js("finish()");
    }

    private class Bridge {
        @JavascriptInterface public void scan() {
            jobs.execute(() -> {
                try {
                    List<String[]> list = new ArrayList<>();
                    for (RootScanner.Conn c : RootScanner.scan())
                        if (c.uid != getApplicationInfo().uid)
                            list.add(new String[]{c.host, "" + c.port, appName(c.uid) + (c.local ? " • local" : "")});
                    checkAll(list);
                } catch (Exception e) { js("fail(" + JSONObject.quote(String.valueOf(e.getMessage())) + ")"); }
            });
        }
        @JavascriptInterface public void manual(String text) {
            jobs.execute(() -> {
                try {
                    List<String[]> list = new ArrayList<>();
                    for (String line : text.split("\\s+")) {
                        int i = line.lastIndexOf(':');
                        if (i < 1 || !line.substring(i + 1).matches("\\d{1,5}")) continue;
                        int port = Integer.parseInt(line.substring(i + 1));
                        if (port > 0 && port < 65536) list.add(new String[]{line.substring(0, i), "" + port, "Manual"});
                    }
                    checkAll(list);
                } catch (Exception e) { js("fail(" + JSONObject.quote(String.valueOf(e.getMessage())) + ")"); }
            });
        }
        // One at a time, so tests don't slow each other down and skew the numbers.
        @JavascriptInterface public void latency(String key, String host, String port, String type, String user, String pass, boolean auth) {
            jobs.execute(() -> {
                long ms = ProxyChecker.latency(host, Integer.parseInt(port), type, auth ? user : null, auth ? pass : null);
                js("latencyResult(" + JSONObject.quote(key) + "," + ms + ")");
            });
        }
        @JavascriptInterface public void copy(String s) {
            runOnUiThread(() -> {
                ((ClipboardManager) getSystemService(CLIPBOARD_SERVICE)).setPrimaryClip(ClipData.newPlainText("proxy", s));
                android.widget.Toast.makeText(MainActivity.this, "Copied", android.widget.Toast.LENGTH_SHORT).show();
            });
        }
        @JavascriptInterface public void verifyAuth(int index, String host, String port, String type, String user, String pass) {
            authJobs.execute(() -> {
                ProxyChecker.Result r = ProxyChecker.checkAuth(host, Integer.parseInt(port), type, user, pass);
                js("authResult(" + index + "," + JSONObject.quote(r.status) + "," + r.ms + ")");
            });
        }
    }
}
