package com.example.fieldlifecycle;

import android.app.Activity;
import android.os.Bundle;

class Factor {
    public int calculate(int input) {
        return input;
    }
}

final class Boost extends Factor {
    @Override
    public int calculate(int input) {
        return input * 2 + 3;
    }
}

final class Book {
    int quantity;
    Factor operation;
}

public final class LedgerScreen extends Activity {
    private int output;

    public LedgerScreen() {
        super();
    }

    @Override
    public void onCreate(Bundle saved) {
        super.onCreate(saved);
        Book book = new Book();
        book.operation = new Boost();
        if (book.quantity == 0) {
            book.quantity = 9;
        } else {
            book.quantity = -2;
        }
        output = book.operation.calculate(book.quantity);
    }

    public int report() {
        return output;
    }
}
