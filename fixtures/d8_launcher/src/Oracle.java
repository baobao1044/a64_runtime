import android.os.Bundle;
import android.widget.TextView;
import com.example.d8launcher.MainActivity;

final class Oracle {
    public static void main(String[] args) {
        MainActivity activity = new MainActivity();
        Bundle state = new Bundle();
        activity.onCreate(state);
        if (activity.oracleState != state || !(activity.oracleContent instanceof TextView)) {
            throw new AssertionError("onCreate must forward the state and attach a TextView");
        }
        TextView label = (TextView) activity.oracleContent;
        if (label.context != activity || !args[0].contentEquals(label.getText())) {
            throw new AssertionError("expected launcher context and guest text");
        }
        System.out.println(label.getText());
    }
}
