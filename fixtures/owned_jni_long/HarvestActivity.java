package org.a64runtime.gardentally;

import android.app.Activity;
import android.os.Bundle;
import android.widget.TextView;

/** Separate owned test DEX, intentionally retaining the original JNI ABI name. */
public final class HarvestActivity extends Activity {
    private static native long estimate(int beans, int peas);

    private static long relay(int beans, int peas) {
        return estimate(beans, peas);
    }

    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        long ordinary = relay(2, 3);
        long wide = relay(100000, 100000);
        long negative = relay(-5, 3);
        long other = relay(3, 3);
        StringBuilder caption = new StringBuilder();
        caption.append(ordinary).append("|").append(wide).append("|").append(negative);
        caption.append("|").append((int) (wide >> 32)).append(":").append((int) wide);
        caption.append("|").append((int) (negative >> 32)).append(":").append((int) negative);
        caption.append("|").append(other);
        TextView text = new TextView(this);
        text.setText(caption.toString());
        setContentView(text);
    }
}
