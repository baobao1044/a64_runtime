import android.os.Bundle;
import android.view.View;
import android.widget.Button;
import com.example.clickfixture.MainActivity;
import com.example.nativefixture.Smoke;

final class Oracle {
    private static void observe(String label, Button button, String expected, int calls) {
        String actual = String.valueOf(button.getText());
        if (!expected.equals(actual) || Smoke.calls != calls) {
            throw new AssertionError(label + ": got " + actual + "/" + Smoke.calls
                    + ", expected " + expected + "/" + calls);
        }
        System.out.println(label + "=" + actual);
    }

    public static void main(String[] args) {
        Smoke.response = Integer.parseInt(args[0]);
        MainActivity app = new MainActivity();
        Bundle state = new Bundle();
        app.onCreate(state);
        if (app.oracleState != state || !(app.oracleContent instanceof Button)) {
            throw new AssertionError("expected super.onCreate and a Button content view");
        }
        Button button = (Button) app.oracleContent;
        if (button.context != app) {
            throw new AssertionError("expected Activity context on Button");
        }
        View wrong = new View(app);
        observe("initial", button, "0", 0);
        app.onClick(wrong);
        observe("wrong1", button, "0", 0);
        if (!button.performClick()) {
            throw new AssertionError("listener not registered");
        }
        observe("click1", button, Integer.toString(Smoke.response + 1), 1);
        app.onClick(wrong);
        observe("wrong2", button, Integer.toString(Smoke.response + 1), 1);
        if (!button.performClick()) {
            throw new AssertionError("listener not retained");
        }
        observe("click2", button, Integer.toString(Smoke.response + 2), 2);
    }
}
