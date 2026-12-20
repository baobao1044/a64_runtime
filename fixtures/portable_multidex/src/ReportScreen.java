package com.example.fieldmultidex;

import android.app.Activity;
import android.os.Bundle;

final class TripleBranch extends Branch {
    @Override
    public int score(int x) {
        return RoutingMath.adjust(x * 3);
    }
}

public final class ReportScreen extends Activity {
    private int result;

    public ReportScreen() {
        super();
    }

    @Override
    public void onCreate(Bundle saved) {
        super.onCreate(saved);
        CounterBook book = new CounterBook();
        book.branch = new TripleBranch();
        book.count = book.count + 17;
        result = book.branch.score(book.count);
    }

    public int report() {
        return result;
    }
}
