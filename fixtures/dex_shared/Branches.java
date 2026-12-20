package com.example.dexshared;

public final class Branches {
    private Branches() {}

    public static int countUp() {
        int sum = 0;
        int i = 0;
        while (i < 6) {
            sum += 7;
            i++;
        }
        return sum;
    }

    public static int countDown() {
        int oddSum = 0;
        int correction = 12;
        int odd = 1;
        int remaining = 6;
        while (remaining != 0) {
            oddSum += odd;
            correction--;
            odd += 2;
            remaining--;
        }
        return oddSum + correction;
    }

    public static int control() {
        int value = 0;
        int remaining = 3;
        while (remaining != 0) {
            value -= 5;
            remaining--;
        }
        return value == -15 ? value - 2 : 99;
    }
}
