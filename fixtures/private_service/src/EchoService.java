package com.example.privateservice;

import android.app.Service;
import android.content.Intent;
import android.os.IBinder;

public final class EchoService extends Service {
    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    public static int mix(int request) {
        return request + 7;
    }
}
