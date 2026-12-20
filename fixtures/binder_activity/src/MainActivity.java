package com.example.binderactivity;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.os.Bundle;

public final class MainActivity extends Activity {
    @Override
    public void onCreate(Bundle saved) {
        super.onCreate(saved);
        bindService(new Intent(this, EchoService.class), new EchoConnection(), Context.BIND_AUTO_CREATE);
    }
}
