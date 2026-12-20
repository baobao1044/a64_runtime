package com.example.portableviewresource;

import android.app.Activity;
import android.os.Bundle;
import android.widget.TextView;

public final class ResourceScreen extends Activity {
    @Override
    public void onCreate(Bundle saved) {
        super.onCreate(saved);
        TextView view = new TextView(this);
        view.setText(getString(R.string.guest_caption));
        setContentView(view);
    }
}
