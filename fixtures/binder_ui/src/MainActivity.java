package com.example.binderactivity;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.os.Bundle;
import android.view.View;
import android.widget.Button;

public final class MainActivity extends Activity implements View.OnClickListener {
    private Button button;
    private EchoConnection connection;
    private int taps;

    @Override
    public void onCreate(Bundle saved) {
        super.onCreate(saved);
        button = new Button(this);
        button.setOnClickListener(this);
        setContentView(button);
        connection = new EchoConnection();
        bindService(new Intent(this, EchoService.class), connection, Context.BIND_AUTO_CREATE);
        render();
    }

    private void render() {
        button.setText(Integer.toString(connection.lastReply + taps));
    }

    @Override
    public void onClick(View who) {
        taps++;
        render();
    }
}
