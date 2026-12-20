package com.example.fieldalpha;

class BaseValue {
    int amount;
}

final class ChildValue extends BaseValue {
    int amount;
}

public final class Entry {
    public static int run(int x) {
        ChildValue first = new ChildValue();
        ChildValue second = new ChildValue();
        BaseValue firstBase = first;
        BaseValue secondBase = second;
        firstBase.amount = x + 5;
        first.amount = x * 3;
        secondBase.amount = x - 2;
        first.amount = first.amount + 1;
        return 3 * firstBase.amount + 5 * first.amount
                + 7 * secondBase.amount + 11 * second.amount;
    }
}
