package com.example.portablealpha;

class Transform {
    public int apply(int x) {
        return x;
    }
}

final class Times extends Transform {
    @Override
    public int apply(int x) {
        return scale(x);
    }

    static int scale(int x) {
        return x * 3;
    }
}

final class Plus extends Transform {
    @Override
    public int apply(int x) {
        return x + 7;
    }
}

public final class Entry {
    public static int run(int x) {
        Transform t;
        if (x < 0) {
            t = new Times();
        } else {
            t = new Plus();
        }
        return t.apply(x);
    }

    public static int unsupported(int x) {
        return Math.abs(x);
    }
}
