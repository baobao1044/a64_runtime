package org.a64runtime.scoreboard;

import android.app.Activity;
import android.os.Bundle;
import android.view.View;
import android.widget.TextView;

public final class ScoreActivity extends Activity {
    private TextView tally;
    private int points;

    @Override
    public void onCreate(Bundle state) {
        super.onCreate(state);
        setContentView(R.layout.scoreboard);
        tally = (TextView) findViewById(R.id.tally);
        points = state == null ? 0 : state.getInt("points");
        render();
        bind(R.id.pair, 2);
        bind(R.id.bonus, 5);
    }

    private void bind(int id, final int award) {
        findViewById(id).setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View view) {
                points += award;
                render();
            }
        });
    }

    private void render() {
        tally.setText(getString(R.string.score, points));
    }

    @Override
    protected void onSaveInstanceState(Bundle state) {
        super.onSaveInstanceState(state);
        state.putInt("points", points);
    }
}
