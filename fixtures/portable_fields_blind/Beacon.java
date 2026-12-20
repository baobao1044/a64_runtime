package com.orbitforge.winterharbor;
import android.app.Activity;
import android.os.Bundle;

class Dial {
    int notch;
    public int seek(int n) { return notch + n; }
}
final class OffsetDial extends Dial {
    @Override public int seek(int n) { return (notch - n) * 4; }
}
final class Bay {
    Dial west;
    Dial east;
    int load;
}
public final class Beacon extends Activity {
    private Bay bay;
    private int bias;
    @Override public void onCreate(Bundle cold) {
        super.onCreate(cold);
        Bay local = new Bay();
        Dial left = new OffsetDial();
        Dial right = new Dial();
        left.notch = -11;
        right.notch = 28;
        local.west = left;
        local.east = right;
        local.load = right.notch + local.load;
        right.notch = right.notch + 5;
        if (local.load > 0) {
            local.load = local.load - 10;
        } else {
            local.load = -7;
        }
        this.bay = local;
        this.bias = 2147483646;
    }
    private static int blend(int a, int b) { return a * 3 - b; }
    public int report() {
        int west = bay.west.seek(bay.load);
        int east = bay.east.seek(7);
        return bias - blend(west, east);
    }
}
