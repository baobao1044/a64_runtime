package com.example.portableviewliteral;

import android.app.Activity;
import android.os.Bundle;
import android.widget.TextView;

public final class UnicodeScreen extends Activity {
    @Override
    public void onCreate(Bundle saved) {
        super.onCreate(saved);
        TextView view = new TextView(this);
        view.setText("Chào thế giới ☀ <tag>& \"7R\"");
        setContentView(view);
    }
}
