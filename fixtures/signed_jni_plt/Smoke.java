package com.example.nativefixture;

public final class Smoke {
    private Smoke() {}

    private static native int nativeAnswer(int value);

    public static int answer() {
        return nativeAnswer(37);
    }
}
