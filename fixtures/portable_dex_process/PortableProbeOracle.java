import com.example.portablealpha.Entry;
import com.example.portablebeta.Launch;

public final class PortableProbeOracle {
    public static void main(String[] args) {
        for (String arg : args) {
            int input = Integer.parseInt(arg);
            int alpha = Entry.run(input);
            int beta = Launch.evaluate(input);
            int abs = Entry.unsupported(input);
            System.out.println(input + " " + alpha + " " + beta + " " + abs);
        }
    }
}
