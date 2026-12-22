package org.a64runtime.gardentally;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.view.Gravity;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

public final class GardenActivity extends Activity {
    private int beans;
    private int peas;
    private TextView beanLabel;
    private TextView peaLabel;

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        if (state != null) {
            beans = state.getInt("beans");
            peas = state.getInt("peas");
        }
        LinearLayout screen = new LinearLayout(this);
        screen.setOrientation(LinearLayout.VERTICAL);
        screen.setGravity(Gravity.CENTER);
        TextView title = new TextView(this);
        title.setText("Garden Tally");
        title.setTextSize(28);
        screen.addView(title);
        beanLabel = new TextView(this);
        peaLabel = new TextView(this);
        screen.addView(beanLabel);
        screen.addView(peaLabel);
        addButton(screen, "Plant bean", () -> { beans++; refresh(); });
        addButton(screen, "Plant pea", () -> { peas++; refresh(); });
        addButton(screen, "Estimate harvest", () -> {
            Intent estimate = new Intent(this, HarvestActivity.class);
            estimate.putExtra("beans", beans);
            estimate.putExtra("peas", peas);
            startActivity(estimate);
        });
        refresh();
        setContentView(screen);
    }

    private void addButton(LinearLayout screen, String caption, Runnable action) {
        Button button = new Button(this);
        button.setAllCaps(false);
        button.setText(caption);
        button.setOnClickListener(view -> action.run());
        screen.addView(button);
    }

    private void refresh() {
        beanLabel.setText("Beans: " + beans);
        peaLabel.setText("Peas: " + peas);
    }

    @Override protected void onSaveInstanceState(Bundle state) {
        super.onSaveInstanceState(state);
        state.putInt("beans", beans);
        state.putInt("peas", peas);
    }
}
