import android.os.Bundle;
import android.view.View;
import android.widget.Button;
import com.example.portablebutton.TapScreen;

public final class VerifyButtons {
    private static final String INITIAL = "0 · Chờ <tap>&";
    private static final String FIRST = "1 · Chạm ☀ <one>&";
    private static final String SECOND = "2 · Xong ☂ <two>&";

    private static void expect(boolean ok, String reason) {
        if (!ok) {
            throw new AssertionError(reason);
        }
    }

    public static void main(String[] args) {
        TapScreen screen = new TapScreen();
        screen.onCreate(new Bundle());
        View attached = screen.testAttachedView();
        if (args[0].equals("detached")) {
            expect(attached == null, "detached has an attached view");
            System.out.println("detached: no attached view");
            return;
        }
        expect(attached instanceof Button, "missing attached Button");
        Button button = (Button) attached;
        expect(INITIAL.equals(button.testText()), "wrong initial Unicode text");
        if (args[0].equals("no-listener")) {
            expect(!button.testClick(), "listener should be absent");
            expect(INITIAL.equals(button.testText()), "no-listener text changed");
            System.out.println("no-listener: attached Button remains at label 0");
            return;
        }
        screen.onClick(new Button(screen));
        expect(INITIAL.equals(button.testText()), "foreign View affected the guest");
        expect(button.testClick() && FIRST.equals(button.testText()), "first click mismatch");
        screen.onClick(null);
        expect(FIRST.equals(button.testText()), "null View affected the guest");
        expect(button.testClick() && SECOND.equals(button.testText()), "second click mismatch");
        expect(button.testClick() && SECOND.equals(button.testText()), "third click changed capped state");
        expect(button == screen.testAttachedView(), "guest did not retain the attached object");
        System.out.println("taps: same attached Button labels 0, 1, 2, 2; foreign/null View ignored");
    }
}
