package android.widget;

import android.content.Context;
import android.view.View;

public class TextView extends View {
    private CharSequence text;
    public TextView(Context context) {}
    public void setText(CharSequence value) {
        text = value;
    }
    public CharSequence testText() {
        return text;
    }
}
