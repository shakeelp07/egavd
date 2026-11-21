package de.ecspride;

/**
 * @testcase_name Fixture1
 * @description Device id is leaked to the log
 * 		from a thread and via SMS.
 * @dataflow source -> sink
 * @number_of_leaks 2
 */
public class MainActivity extends Activity {
    protected void onCreate(Bundle b) {
        final String id = tm.getDeviceId(); // source
        new Thread(new Runnable() {
            public void run() {
                Log.d("DroidBench", id); //  sink, leak
            }
        }).start();
        sms.sendTextMessage("+49", null,
            id, null, null); // sink, leak
        Log.i("TAG", "constant"); // sink, no leak
        Log.i("TAG", "x"); // just a log, not a sink comment
    }
}
