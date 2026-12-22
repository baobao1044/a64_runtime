package org.a64runtime.gardentally;

import android.app.Activity;
import android.os.Bundle;
import android.view.Gravity;
import android.widget.LinearLayout;
import android.widget.TextView;

public final class HarvestActivity extends Activity {
    static {
        System.loadLibrary("gardentally");
    }

    private static native long estimate(int beans, int peas);

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        int beans = getIntent().getIntExtra("beans", 0);
        int peas = getIntent().getIntExtra("peas", 0);
        LinearLayout screen = new LinearLayout(this);
        screen.setOrientation(LinearLayout.VERTICAL);
        screen.setGravity(Gravity.CENTER);
        TextView title = new TextView(this);
        title.setText("Harvest Estimate");
        title.setTextSize(28);
        screen.addView(title);
        TextView result = new TextView(this);
        result.setText("Estimated pods: " + estimate(beans, peas));
        result.setTextSize(22);
        screen.addView(result);
        setContentView(screen);
    }
}
