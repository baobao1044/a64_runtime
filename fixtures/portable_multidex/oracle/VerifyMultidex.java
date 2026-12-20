import android.os.Bundle;
import com.example.fieldmultidex.ReportScreen;

public final class VerifyMultidex {
    public static void main(String[] ignored) {
        ReportScreen main = new ReportScreen();
        ReportScreen untouched = new ReportScreen();
        int before = main.report();
        main.onCreate(new Bundle());
        int after = main.report();
        main.onCreate(null);
        int repeated = main.report();
        int fresh = untouched.report();
        if (before != 0 || after != 59 || repeated != 59 || fresh != 0) {
            throw new AssertionError("unexpected values in stubbed JVM lifecycle");
        }
        System.out.printf("OpenJDK test-only stubs (not Android): before=%d after=%d repeated=%d untouched=%d%n",
                before, after, repeated, fresh);
    }
}
