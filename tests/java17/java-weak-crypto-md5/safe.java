import java.security.MessageDigest;

public class WeakHash {
    public void good() throws Exception {
        MessageDigest messageDigest = MessageDigest.getInstance("SHA-512");
        byte[] hash = messageDigest.digest("password".getBytes());
    }
}
