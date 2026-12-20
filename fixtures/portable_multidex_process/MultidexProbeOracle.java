import com.example.fieldmultidex.ReportScreen;

public class MultidexProbeOracle {
  public static void main(String[] ignored) {
    ReportScreen live = new ReportScreen();
    ReportScreen untouched = new ReportScreen();
    int zero = live.report();
    live.onCreate(null);
    int first = live.report();
    int separate = untouched.report();
    ReportScreen second = new ReportScreen();
    second.onCreate(null);
    System.out.println("before=" + zero + " after=" + first +
                       " untouched=" + separate + " fresh_after=" + second.report());
  }
}
