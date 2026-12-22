package example.settingssummary;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

public class SettingsActivity extends Activity implements View.OnClickListener {
    private int count;
    private Button increment;
    private Button summary;
    private TextView value;

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        LinearLayout page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);
        TextView title = new TextView(this);
        title.setText(R.string.settings);
        page.addView(title);
        value = new TextView(this);
        value.setText(Integer.toString(count));
        page.addView(value);
        increment = new Button(this);
        increment.setText("Increment");
        increment.setOnClickListener(this);
        page.addView(increment);
        summary = new Button(this);
        summary.setText("Show summary");
        summary.setOnClickListener(this);
        page.addView(summary);
        setContentView(page);
    }

    @Override public void onClick(View view) {
        if (view == increment) {
            ++count;
            value.setText(Integer.toString(count));
        } else if (view == summary) {
            Intent next = new Intent(this, SummaryActivity.class);
            next.putExtra("count", count);
            startActivity(next);
        }
    }
}
