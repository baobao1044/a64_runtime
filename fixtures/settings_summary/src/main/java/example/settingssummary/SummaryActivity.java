package example.settingssummary;

import android.app.Activity;
import android.os.Bundle;
import android.widget.TextView;

public class SummaryActivity extends Activity {
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        TextView result = new TextView(this);
        result.setText("Summary: " + getIntent().getIntExtra("count", -1));
        setContentView(result);
    }
}
