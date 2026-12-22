package org.a64runtime.wideresult;

import android.app.Activity;
import android.os.Bundle;
import android.widget.TextView;

/** Owned DEX-only component: independent arithmetic, no native methods or library. */
public final class WideActivity extends Activity {
    private static long reading(int whole, int ticks) {
        return ((long) whole << 32) + ticks;
    }

    private static long relay(int whole, int ticks) {
        return reading(whole, ticks);
    }

    private static int narrow(int first, int second) {
        return first + second;
    }

    @Override public void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        long positive = relay(3, 1234567890);
        long negative = relay(-3, 1234567890);
        long small = relay(0, -14);
        StringBuilder output = new StringBuilder();
        output.append(positive).append("|").append(negative).append("|").append(small);
        output.append("|").append((int) (positive >> 32)).append(":").append((int) positive);
        output.append("|").append((int) (negative >> 32)).append(":").append((int) negative);
        output.append("|").append(narrow(-7, -5));
        TextView view = new TextView(this);
        view.setText(output.toString());
        setContentView(view);
    }
}
