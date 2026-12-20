package com.example.nativefixture;

// JVM-only test double. The genuine native declaration, not this class, enters D8.
public final class Smoke {
    public static int calls;
    public static int lastArg = -1;

    public static int answer(int value) {
        calls++;
        lastArg = value;
        return value + 7;
    }
}
