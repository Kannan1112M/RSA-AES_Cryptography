package com.example.RSA_AES.service;

import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.openssl.PEMKeyPair;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;

import java.io.FileInputStream;
import java.io.FileReader;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

/**
 * Loads RSA keys from PEM files or PKCS12 keystore. If none provided, callers can generate ephemeral keys.
 */
public final class RSAKeyLoader {

    private RSAKeyLoader() {}

    public static PrivateKey loadPrivateKeyFromPEM(Path pemPath) throws Exception {
        try (PEMParser parser = new PEMParser(new FileReader(pemPath.toFile()))) {
            Object obj = parser.readObject();
            JcaPEMKeyConverter converter = new JcaPEMKeyConverter();
            if (obj instanceof PEMKeyPair) {
                KeyPair kp = converter.getKeyPair((PEMKeyPair) obj);
                return kp.getPrivate();
            } else if (obj instanceof PrivateKeyInfo) {
                return converter.getPrivateKey((PrivateKeyInfo) obj);
            } else {
                throw new IllegalArgumentException("Unsupported PEM object: " + obj.getClass());
            }
        }
    }

    public static PublicKey loadPublicKeyFromPEM(Path pemPath) throws Exception {
        byte[] all = Files.readAllBytes(pemPath);
        String pem = new String(all);
        String stripped = pem
                .replace("-----BEGIN PUBLIC KEY-----", "")
                .replace("-----END PUBLIC KEY-----", "")
                .replaceAll("\\s+", "");
        byte[] der = Base64.getDecoder().decode(stripped);
        X509EncodedKeySpec spec = new X509EncodedKeySpec(der);
        KeyFactory kf = KeyFactory.getInstance("RSA");
        return kf.generatePublic(spec);
    }

    public static KeyPair loadFromPKCS12(Path pkcs12Path, char[] password, String alias) throws Exception {
        try (InputStream is = new FileInputStream(pkcs12Path.toFile())) {
            KeyStore ks = KeyStore.getInstance("PKCS12");
            ks.load(is, password);
            PrivateKey privateKey = (PrivateKey) ks.getKey(alias, password);
            java.security.cert.Certificate cert = ks.getCertificate(alias);
            PublicKey publicKey = cert.getPublicKey();
            return new KeyPair(publicKey, privateKey);
        }
    }
}
