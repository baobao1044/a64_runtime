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

/** Reference library wrapper for fixture-only, ephemeral signing and separate verification. */
public final class ApksigFixture {
    private static void sign(File store, File input, File output) throws Exception {
        char[] pass = "fixture-only".toCharArray();
        KeyStore storage = KeyStore.getInstance("PKCS12");
        try (FileInputStream bytes = new FileInputStream(store)) {
            storage.load(bytes, pass);
        }
        PrivateKey key;
        try {
            key = (PrivateKey) storage.getKey("fixture", pass);
        } finally {
            Arrays.fill(pass, '\0');
        }
        X509Certificate cert = (X509Certificate) storage.getCertificate("fixture");
        if (key == null || cert == null || !"RSA".equals(key.getAlgorithm())) {
            throw new AssertionError("expected project-only RSA fixture identity");
        }
        ApkSigner.SignerConfig cfg = new ApkSigner.SignerConfig.Builder(
            "fixture", key, Collections.singletonList(cert)).build();
        new ApkSigner.Builder(Collections.singletonList(cfg))
            .setMinSdkVersion(24)
            .setV1SigningEnabled(false)
            .setV2SigningEnabled(true)
            .setV3SigningEnabled(false)
            .setV4SigningEnabled(false)
            .setVerityEnabled(false)
            .setInputApk(input)
            .setOutputApk(output)
            .build().sign();
    }

    private static void verify(File apk) throws Exception {
        ApkVerifier.Result result = new ApkVerifier.Builder(apk)
            .setMinCheckedPlatformVersion(24)
            .setMaxCheckedPlatformVersion(27)
            .build().verify();
        if (!result.isVerified() || !result.isVerifiedUsingV2Scheme()
                || result.isVerifiedUsingV1Scheme() || result.isVerifiedUsingV3Scheme()
                || result.isVerifiedUsingV31Scheme() || result.isVerifiedUsingV4Scheme()
                || result.getSignerCertificates().size() != 1) {
            throw new AssertionError("expected v2-only with one verified signer: " + result.getAllErrors());
        }
        X509Certificate cert = result.getSignerCertificates().get(0);
        if (!(cert.getPublicKey() instanceof RSAPublicKey)
                || ((RSAPublicKey) cert.getPublicKey()).getModulus().bitLength() != 2048) {
            throw new AssertionError("expected an RSA-2048 certificate");
        }
        byte[] hash = MessageDigest.getInstance("SHA-256").digest(cert.getEncoded());
        StringBuilder certHash = new StringBuilder();
        for (byte b : hash) {
            certHash.append(Character.forDigit((b & 0xff) >>> 4, 16));
            certHash.append(Character.forDigit(b & 0xf, 16));
        }
        System.out.println("v2-only rsa2048 cert_sha256=" + certHash
                           + " warnings=" + result.getWarnings().size());
    }

    public static void main(String[] args) throws Exception {
        if (args.length == 4 && "sign".equals(args[0])) {
            sign(new File(args[1]), new File(args[2]), new File(args[3]));
        } else if (args.length == 2 && "verify".equals(args[0])) {
            verify(new File(args[1]));
        } else {
            throw new IllegalArgumentException("sign <fixture.p12> <owned-unsigned> <output> | verify <apk>");
        }
    }
}
