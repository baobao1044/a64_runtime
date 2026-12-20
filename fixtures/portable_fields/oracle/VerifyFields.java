import android.os.Bundle;
import com.example.fieldalpha.Entry;
import com.example.fieldlifecycle.LedgerScreen;

public final class VerifyFields {
    public static void main(String[] ignored) {
        int[][] cases = {
            {Integer.MIN_VALUE, -2147483642},
            {-5, -119},
            {0, 6},
            {2, 56},
            {3, 81},
            {5, 131},
            {Integer.MAX_VALUE, 2147483629}
        };
        System.out.println("OpenJDK pure Java: input alpha");
        for (int[] test : cases) {
            int alpha = Entry.run(test[0]);
            if (alpha != test[1]) {
                throw new AssertionError("unexpected JVM result for " + test[0]);
            }
            System.out.printf("%d %d%n", test[0], alpha);
        }
        LedgerScreen guest = new LedgerScreen();
        LedgerScreen untouched = new LedgerScreen();
        int before = guest.report();
        guest.onCreate(new Bundle());
        int after = guest.report();
        guest.onCreate(null);
        int repeated = guest.report();
        int fresh = untouched.report();
        if (before != 0 || after != 21 || repeated != 21 || fresh != 0) {
            throw new AssertionError("unexpected stub-only lifecycle state");
        }
        System.out.printf("OpenJDK test-only stubs (not Android): before=%d after=%d repeated=%d untouched=%d%n",
                before, after, repeated, fresh);
    }
}
