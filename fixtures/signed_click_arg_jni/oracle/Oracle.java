import android.os.Bundle;
import android.view.View;
import android.widget.Button;
import com.example.clickfixture.MainActivity;
import com.example.nativefixture.Smoke;

final class Oracle {
    private static void observe(String label, Button button, String text, int calls, int arg) {
        String actual = String.valueOf(button.getText());
        if (!text.equals(actual) || Smoke.calls != calls || Smoke.lastArg != arg) {
            throw new AssertionError(label + ": got " + actual + "/" + Smoke.calls + "/" + Smoke.lastArg);
        }
        System.out.println(label + "=" + actual + ",calls=" + Smoke.calls + ",arg=" + Smoke.lastArg);
    }

    public static void main(String[] args) {
        MainActivity app = new MainActivity();
        Bundle state = new Bundle();
        app.onCreate(state);
        if (app.oracleState != state || !(app.oracleContent instanceof Button)) {
            throw new AssertionError("expected Activity created with a Button");
        }
        Button button = (Button) app.oracleContent;
        if (button.context != app) {
            throw new AssertionError("expected Button owned by the Activity");
        }
        View wrong = new View(app);
        observe("initial", button, "0", 0, -1);
        app.onClick(wrong);
        observe("wrong1", button, "0", 0, -1);
        if (!button.performClick()) {
            throw new AssertionError("Button listener was not registered");
        }
        observe("click1", button, "8", 1, 1);
        app.onClick(wrong);
        observe("wrong2", button, "8", 1, 1);
        if (!button.performClick()) {
            throw new AssertionError("Button listener was not retained");
        }
        observe("click2", button, "9", 2, 2);
    }
}
