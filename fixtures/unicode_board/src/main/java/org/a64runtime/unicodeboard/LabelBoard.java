package org.a64runtime.unicodeboard;

import android.app.Activity;
import android.os.Bundle;
import android.widget.TextView;

public final class LabelBoard extends Activity {
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        setContentView(R.layout.label_board);
        ((TextView) findViewById(R.id.dex_phrase)).setText("G\u00f5: \uD83D\uDE80 \"<&>\" '\u0111'");
        ((TextView) findViewById(R.id.wrapped_phrase)).setText(
                "12345678901234567890123456789012345\uD83D\uDE80Z");
    }
}
