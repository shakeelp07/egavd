package edu.ex;

import android.util.Log;
import android.view.View;
import java.util.List;

/* loaded from: classes.dex */
public class Main extends Activity {
    static final String KEY;

    static {
        KEY = "k\"ey";
    }

    public Main() {
        super();
    }

    @Override // android.app.Activity
    protected void onCreate(Bundle bundle) {
        super.onCreate(bundle);
        Log.d("TAG", "created");
        findViewById(1).setOnClickListener(new View.OnClickListener() { // from class: edu.ex.Main.1
            @Override // android.view.View.OnClickListener
            public void onClick(View v) {
                Log.i("TAG", "clicked\n");
            }
        });
    }

    void send(String s) {
        Log.d("TAG", s);
    }

    void send(String s, int n) {
        Log.d("TAG", s + n);
    }

    <T> void each(List<T> items, T extra) {
    }

    void broken() {
        /*
            Code decompiled incorrectly, please refer to instructions dump.
        */
        throw new UnsupportedOperationException("Method not decompiled: edu.ex.Main.broken():void");
    }

    static class Helper {
        int value() {
            return 1;
        }
    }
}
