package com.example.standard;

/** Arithmetic-only frontend compatibility fixture. No Android or Google APIs. */
public final class Smoke {
    private Smoke() {}
    public static int answer() { return 42; }
    public static int control() { return -17; }
}
