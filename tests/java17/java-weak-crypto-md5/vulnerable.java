import java.security.MessageDigest;

public class WeakHash {
    public void bad() throws Exception {
        MessageDigest messageDigest = MessageDigest.getInstance("MD5");
        byte[] hash = messageDigest.digest("password".getBytes());
    }
}
