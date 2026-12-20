import com.android.apksig.ApkSigner;
import com.android.apksig.ApkVerifier;
import java.io.File;
import java.io.FileInputStream;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPublicKey;
import java.util.Arrays;
import java.util.Collections;

/** Separate official apksig signer/verifier for synthetic v3 and v2+v3 test fixtures. */
public final class ApksigV3Fixture {
    private static void sign(File store, File input, File output, boolean companion) throws Exception {
        char[] password = "fixture-only".toCharArray();
        KeyStore storage = KeyStore.getInstance("PKCS12");
        PrivateKey key;
        try (FileInputStream bytes = new FileInputStream(store)) {
            storage.load(bytes, password);
            key = (PrivateKey) storage.getKey("fixture", password);
        } finally {
            Arrays.fill(password, '\0');
        }
        X509Certificate cert = (X509Certificate) storage.getCertificate("fixture");
        if (key == null || cert == null || !(cert.getPublicKey() instanceof RSAPublicKey)
                || ((RSAPublicKey) cert.getPublicKey()).getModulus().bitLength() != 2048) {
            throw new AssertionError("expected the ephemeral RSA-2048 identity");
        }
        ApkSigner.SignerConfig cfg = new ApkSigner.SignerConfig.Builder(
            "fixture", key, Collections.singletonList(cert)).build();
        new ApkSigner.Builder(Collections.singletonList(cfg))
            .setMinSdkVersion(companion ? 24 : 28)
            .setV1SigningEnabled(false)
            .setV2SigningEnabled(companion)
            .setV3SigningEnabled(true)
            .setV4SigningEnabled(false)
            .setVerityEnabled(false)
            .setInputApk(input)
            .setOutputApk(output)
            .build().sign();
    }

    private static String hash(X509Certificate cert) throws Exception {
        byte[] raw = MessageDigest.getInstance("SHA-256").digest(cert.getEncoded());
        StringBuilder hex = new StringBuilder();
        for (byte b : raw) {
            hex.append(Character.forDigit((b & 0xff) >>> 4, 16));
            hex.append(Character.forDigit(b & 0xf, 16));
        }
        return hex.toString();
    }

    private static void verify(File apk, int min, int max) throws Exception {
        ApkVerifier.Result r = new ApkVerifier.Builder(apk)
            .setMinCheckedPlatformVersion(min)
            .setMaxCheckedPlatformVersion(max)
            .build().verify();
        int count = r.getSignerCertificates().size();
        String cert = count == 1 ? hash(r.getSignerCertificates().get(0)) : "-";
        System.out.println("valid=" + r.isVerified() + " v1=" + r.isVerifiedUsingV1Scheme()
            + " v2=" + r.isVerifiedUsingV2Scheme() + " v3=" + r.isVerifiedUsingV3Scheme()
            + " v31=" + r.isVerifiedUsingV31Scheme() + " v4=" + r.isVerifiedUsingV4Scheme()
            + " signers=" + count + " sha256=" + cert + " warnings=" + r.getWarnings().size()
            + " errors=" + r.getAllErrors().size());
    }

    public static void main(String[] args) throws Exception {
        if (args.length == 5 && "sign".equals(args[0]) && ("v3".equals(args[1]) || "both".equals(args[1]))) {
            sign(new File(args[2]), new File(args[3]), new File(args[4]), "both".equals(args[1]));
        } else if (args.length == 4 && "verify".equals(args[0])) {
            verify(new File(args[1]), Integer.parseInt(args[2]), Integer.parseInt(args[3]));
        } else {
            throw new IllegalArgumentException("sign v3|both <fixture.p12> <source.apk> <output.apk> | verify <apk> <min> <max>");
        }
    }
}
