import java.io.FileOutputStream;
import java.io.ObjectOutputStream;
import java.util.Date;

/** Writes a serialised java.util.Date: an object of a class the attacker chooses (pair 11 test). */
public class Gen {
    public static void main(String[] args) throws Exception {
        try (ObjectOutputStream out = new ObjectOutputStream(new FileOutputStream(args[0]))) {
            out.writeObject(new Date(0));
        }
    }
}
