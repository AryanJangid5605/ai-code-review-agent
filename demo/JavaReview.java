public class JavaReview {
    private static final String password = "fictional-demo-placeholder";

    public static String read(boolean enabled, boolean available, boolean ready) {
        // FIXME: Replace the temporary configuration.
        if (enabled) {
            if (available) {
                if (ready) {
                    return password;
                }
            }
        }
        return null;
    }

    public static java.security.MessageDigest legacyDigest() throws java.security.NoSuchAlgorithmException {
        return java.security.MessageDigest.getInstance("MD5");
    }
}
