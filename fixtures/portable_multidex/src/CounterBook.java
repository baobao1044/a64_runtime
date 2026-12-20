package com.example.fieldmultidex;

final class CounterBook {
    int count;
    Branch branch;
}

class Branch {
    public int score(int x) {
        return x - 5;
    }
}

final class RoutingMath {
    static int adjust(int x) {
        return x + 8;
    }
}
