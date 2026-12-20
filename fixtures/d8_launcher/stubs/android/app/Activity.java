package android.app;

import android.content.Context;
import android.os.Bundle;
import android.view.View;

public class Activity extends Context {
    public Bundle oracleState;
    public View oracleContent;

    protected void onCreate(Bundle state) {
        oracleState = state;
    }

    public void setContentView(View content) {
        if (oracleState == null || oracleContent != null) {
            throw new IllegalStateException("expected one content view after super.onCreate");
        }
        oracleContent = content;
    }
}
