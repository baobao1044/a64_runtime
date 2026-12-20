import android.os.Bundle;
import android.view.View;
import android.widget.Button;
import com.example.clickfixture.MainActivity;

final class Oracle {
    private static void observe(String step, Button view, String expected) {
        String actual = String.valueOf(view.getText());
        if (!expected.equals(actual)) {
            throw new AssertionError(step + ": " + actual + " != " + expected);
        }
        System.out.println(step + "=" + actual);
    }

    public static void main(String[] args) {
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
        observe("initial", button, "0");
        app.onClick(wrong);
        observe("wrong1", button, "0");
        if (!button.performClick()) {
            throw new AssertionError("listener not installed");
        }
        observe("click1", button, "1");
        app.onClick(wrong);
        observe("wrong2", button, "1");
        if (!button.performClick()) {
            throw new AssertionError("listener not retained");
        }
        observe("click2", button, "2");
    }
}
