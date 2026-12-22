package org.a64runtime.daymark;

import android.app.Activity;
import android.os.Bundle;
import android.widget.TextView;

public final class DaymarkActivity extends Activity {
    private TextView status;
    private int choice;

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        setContentView(R.layout.daymark);
        status = findViewById(R.id.status);
        findViewById(R.id.early_slot).setOnClickListener(view -> pick(1));
        findViewById(R.id.late_slot).setOnClickListener(view -> pick(2));
        findViewById(R.id.clear_choice).setOnClickListener(view -> pick(0));
        pick(state == null ? 0 : state.getInt("choice"));
    }

    private void pick(int value) {
        choice = value;
        switch (choice) {
            case 1: status.setText(R.string.early_result); break;
            case 2: status.setText(R.string.late_result); break;
            default: status.setText(R.string.unpicked);
        }
    }

    @Override protected void onSaveInstanceState(Bundle state) {
        super.onSaveInstanceState(state);
        state.putInt("choice", choice);
    }
}
