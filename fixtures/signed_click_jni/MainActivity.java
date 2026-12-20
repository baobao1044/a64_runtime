package com.example.clickfixture;

import android.app.Activity;
import android.os.Bundle;
import android.view.View;
import android.widget.Button;
import com.example.nativefixture.Smoke;

public final class MainActivity extends Activity implements View.OnClickListener {
    private Button button;
    private int count;

    @Override
    public void onCreate(Bundle state) {
        super.onCreate(state);
        Button shown = new Button(this);
        button = shown;
        shown.setText("0");
        shown.setOnClickListener(this);
        setContentView(shown);
    }

    @Override
    public void onClick(View clicked) {
        if (clicked != button) {
            return;
        }
        count++;
        button.setText(Integer.toString(Smoke.answer() + count));
    }
}
