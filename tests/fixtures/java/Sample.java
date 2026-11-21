package edu.ksu.cs.benign;

import javax.crypto.Cipher;

// Cipher.getInstance("DES") in a comment must not match
public class Sample extends Activity {
    private static final String URL = "http://x/{not a brace}";

    public Sample() {
        super();
        init("AES");
    }

    @Override
    protected void onCreate(Bundle b) throws Exception {
        if (b != null && check(b.get("k"))) {
            Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");
        }
        button.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                Cipher.getInstance("AES");
            }
        });
        try (Scanner sc = new Scanner(file)) {
            sc.next();
        }
        Runnable r = () -> {
            Cipher.getInstance("RSA");
        };
    }

    static class Receiver extends BroadcastReceiver {
        public void onReceive(Context c, Intent i) {
            /* a { brace in a comment */
            String s = "}";
            for (int k = 0; k < 3; k++) {
                db.execSQL(s);
            }
        }
    }
}
