package com.example.portablebutton;

import android.app.Activity;
import android.os.Bundle;
import android.view.View;
import android.widget.Button;

public final class TapScreen extends Activity implements View.OnClickListener {
    private Button button;
    private int count;

    @Override
    public void onCreate(Bundle saved) {
        super.onCreate(saved);
        button = new Button(this);
        button.setText("0 · Chờ <tap>&");
        button.setOnClickListener(this);
        setContentView(button);
    }

    @Override
    public void onClick(View who) {
        if (who != button) {
            return;
        }
        int next = count + 1;
        if (next > 2) {
            return;
        }
        count = next;
        if (next == 1) {
            button.setText("1 · Chạm ☀ <one>&");
        } else {
            button.setText("2 · Xong ☂ <two>&");
        }
    }
}
