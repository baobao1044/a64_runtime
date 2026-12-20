package android.app;
import android.os.Bundle;
public class Activity {
    public int proofSuperCalls;
    public Bundle proofLastBundle;
    public void onCreate(Bundle b) {
        proofSuperCalls++;
        proofLastBundle = b;
    }
}
