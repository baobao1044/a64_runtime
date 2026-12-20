import com.orbitforge.winterharbor.Beacon;
public class StubOracle {
  public static void main(String[] args) {
    Beacon a = new Beacon();
    Beacon b = new Beacon();
    a.onCreate(null);
    int r1 = a.report();
    b.onCreate(null);
    int r2 = b.report();
    if (a.proofSuperCalls != 1 || b.proofSuperCalls != 1 || a.proofLastBundle != null ||
        b.proofLastBundle != null || r1 != r2 || r1 != a.report()) {
        throw new AssertionError("unexpected stub oracle");
    }
    System.out.println("instance_a=" + r1 + " instance_b=" + r2 + " super=1 bundle=null");
  }
}
