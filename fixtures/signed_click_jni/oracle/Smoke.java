package com.example.nativefixture;

// JVM-only stand-in for the native dependency. Never passed to D8.
public final class Smoke {
    public static int response;
    public static int calls;

    public static int answer() {
        calls++;
        return response;
    }
}
