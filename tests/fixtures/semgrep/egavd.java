package com.ex.fixture;

import android.util.Log;

public class Fixture {
    static final String IV = "0000000000000000";
    static final byte[] SECRET_KEY = "k".getBytes();
    byte[] ivBytes = new byte[16];

    void crypto(String key, String pass, byte[] salt) throws Exception {
        // ruleid: weak-crypto-ecb
        Cipher a = Cipher.getInstance("AES");
        // ruleid: weak-crypto-ecb
        Cipher b = Cipher.getInstance("AES/ECB/PKCS5Padding");
        // ruleid: weak-crypto-ecb
        Cipher c = Cipher.getInstance("DES/CBC/PKCS5Padding");
        // ok: weak-crypto-ecb
        Cipher d = Cipher.getInstance("AES/GCM/NoPadding");
        // ruleid: weak-crypto-constant-iv
        IvParameterSpec i1 = new IvParameterSpec(IV.getBytes());
        // ruleid: weak-crypto-constant-iv
        IvParameterSpec i2 = new IvParameterSpec(ivBytes);
        // ok: weak-crypto-constant-iv
        IvParameterSpec i3 = new IvParameterSpec(randomBytes);
        // ruleid: weak-crypto-constant-key
        SecretKeySpec k1 = new SecretKeySpec(SECRET_KEY, "AES");
        // ruleid: weak-crypto-constant-key
        byte[] kb = key.getBytes("UTF-8");
        // ruleid: weak-crypto-pbe-salt
        KeySpec ks = new PBEKeySpec(pass.toCharArray(), salt, 1000, 256);
    }

    boolean login(String username, String password) {
        // ruleid: hardcoded-credential-compare
        if (username.equals("devadmin")) {
            return true;
        }
        // ok: hardcoded-credential-compare
        return title.equals("admin");
    }

    static class TM implements X509TrustManager {
        // ruleid: tls-trustmanager-no-validation, tls-trustmanager-partial-check
        public void checkServerTrusted(X509Certificate[] chain, String authType) {
        }
    }

    static class TM2 implements X509TrustManager {
        // ok: tls-trustmanager-no-validation, tls-trustmanager-partial-check
        public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            chain[0].checkValidity();
            throw new CertificateException("x");
        }
    }

    // ruleid: tls-hostname-verifier-weak
    public boolean verify(String hostname, SSLSession session) {
        return true;
    }

    void tls(InetAddress addr) throws Exception {
        // ruleid: tls-allow-all-hostnames
        Object v = SSLSocketFactory.ALLOW_ALL_HOSTNAME_VERIFIER;
        // ruleid: tls-insecure-socket-factory
        SSLSocketFactory f = SSLCertificateSocketFactory.getInsecure(0, null);
        // ruleid: tls-unpinned-https
        HttpsURLConnection h = (HttpsURLConnection) url.openConnection();
        // ruleid: cleartext-http-connection
        HttpURLConnection u = (HttpURLConnection) url.openConnection();
        // ruleid: cleartext-http-connection
        HttpPost p = new HttpPost(protocol + "host");
        // ruleid: cleartext-plain-socket
        Socket s = new Socket();
    }

    static class Client extends WebViewClient {
        // ruleid: tls-webview-ssl-error-proceed
        public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {
            handler.proceed();
        }

        // ruleid: webview-unvalidated-navigation
        public boolean shouldOverrideUrlLoading(WebView wv, String url) {
            return false;
        }

        // ruleid: webview-http-auth-proceed
        public void onReceivedHttpAuthRequest(WebView view, HttpAuthHandler handler, String host, String realm) {
            handler.proceed(user, pass);
        }
    }

    void web(WebView wv, WebSettings ws) {
        // ruleid: webview-javascript-enabled
        ws.setJavaScriptEnabled(true);
        // ok: webview-javascript-enabled
        ws.setJavaScriptEnabled(false);
        // ruleid: webview-js-interface
        wv.addJavascriptInterface(new Object(), "x");
        // ruleid: webview-file-content-access
        ws.setAllowFileAccessFromFileURLs(true);
        // ruleid: webview-file-base-url
        wv.loadDataWithBaseURL("file:///www.google.com", data, "text/html", "UTF-8", null);
        // ruleid: webview-cookies
        CookieManager cm = CookieManager.getInstance();
    }

    void storage(Context ctx, KeyStore ks) throws Exception {
        // ruleid: storage-world-readable
        ctx.getSharedPreferences("p", 1);
        // ok: storage-world-readable
        ctx.getSharedPreferences("p", 0);
        // ruleid: storage-external
        File f = Environment.getExternalStorageDirectory();
        // ruleid: storage-keystore-unprotected
        ks.setEntry("alias", entry, null);
    }

    void sql(SQLiteDatabase db, ContentResolver cr, String user, String query) {
        // ruleid: sqli-concatenated-query
        db.rawQuery("SELECT * FROM t WHERE u='" + user + "'", null);
        // ruleid: sqli-concatenated-query
        db.execSQL(query);
        // ok: sqli-concatenated-query
        db.execSQL("DROP TABLE t");
        // ruleid: sqli-selection-without-args
        cr.query(uri, null, selection, null, null);
        // ok: sqli-selection-without-args
        cr.query(uri, null, null, null, null);
    }

    void icc(Context ctx, Intent in) throws Exception {
        // ruleid: intent-pending-intent
        PendingIntent pi = PendingIntent.getService(ctx, 0, new Intent(), 0);
        // ruleid: intent-parse-uri
        Intent parsed = Intent.parseUri(url, 1);
        // ruleid: intent-forwarded-from-extras
        startActivity((Intent) in.getParcelableExtra("next"));
        // ruleid: component-runtime-permission-check
        if (checkCallingOrSelfPermission("p") == 0) {
            return;
        }
        // ruleid: component-dynamic-receiver-unprotected
        registerReceiver(recv, filter);
        // ok: component-dynamic-receiver-unprotected
        registerReceiver(recv, filter, "perm", null);
    }

    static class R extends BroadcastReceiver {
        // ruleid: component-receiver-no-action-check
        public void onReceive(Context context, Intent intent) {
            deleteFiles();
        }
    }

    static class R2 extends BroadcastReceiver {
        // ok: component-receiver-no-action-check
        public void onReceive(Context context, Intent intent) {
            if (intent.getAction().equals("x")) {
                deleteFiles();
            }
        }
    }

    static class P extends ContentProvider {
        // ruleid: component-provider-call
        public Bundle call(String method, String arg, Bundle extras) {
            return null;
        }
    }

    void leaks(SmsManager sm, String id) {
        // ruleid: leak-sms-send
        sm.sendTextMessage("+1", null, id, null, null);
        // ruleid: leak-log-variable
        Log.i("TAG", id);
        // ok: leak-log-variable
        Log.i("TAG", "constant");
    }
}
