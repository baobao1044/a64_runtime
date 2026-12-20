package android.app;

import android.content.Context;
import android.os.Bundle;
import android.view.View;

public class Activity extends Context {
    private View top;
    public Activity() {}
    protected void onCreate(Bundle saved) {}
    public void setContentView(View view) {
        top = view;
    }
    public View testAttachedView() {
        return top;
    }
}
