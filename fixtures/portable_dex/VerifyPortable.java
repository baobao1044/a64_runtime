import com.example.portablealpha.Entry;
import com.example.portablebeta.Launch;

public final class VerifyPortable {
    public static void main(String[] ignored) {
        int[][] cases = {
            {Integer.MIN_VALUE, Integer.MIN_VALUE, 11},
            {-5, -15, 21},
            {0, 7, 11},
            {2, 9, 7},
            {3, 10, 17},
            {5, 12, 21},
            {Integer.MAX_VALUE, -2147483642, 9}
        };
        for (int[] test : cases) {
            int alpha = Entry.run(test[0]);
            int beta = Launch.evaluate(test[0]);
            if (alpha != test[1] || beta != test[2]) {
                throw new AssertionError("unexpected JVM result for " + test[0]);
            }
            System.out.printf("%d %d %d%n", test[0], alpha, beta);
        }
        if (Entry.unsupported(-5) != 5) {
            throw new AssertionError("ordinary JVM external call did not return 5");
        }
    }
}
