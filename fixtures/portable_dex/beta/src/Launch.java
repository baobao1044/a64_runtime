package com.example.portablebeta;

class Root {
    public int score(int x) {
        return x;
    }
}

class Middle extends Root {
    @Override
    public int score(int x) {
        if (x >= 3) {
            return Arithmetic.combine(x, 2);
        }
        return Arithmetic.combine(x, -2);
    }
}

final class Tip extends Middle {
}

final class Arithmetic {
    static int combine(int x, int k) {
        return x * k + 11;
    }
}

public final class Launch {
    public static int evaluate(int x) {
        Root root = new Tip();
        return root.score(x);
    }
}
