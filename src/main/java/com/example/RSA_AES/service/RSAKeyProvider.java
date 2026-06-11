package com.example.RSA_AES.service;

import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

//import javax.annotation.PostConstruct;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;

@Component
public class RSAKeyProvider {

    private static final Logger log = LoggerFactory.getLogger(RSAKeyProvider.class);

    @Value("${crypto.rsa.public-key-pem:}")
    private String publicKeyPemPath;

    @Value("${crypto.rsa.private-key-pem:}")
    private String privateKeyPemPath;

    @Value("${crypto.rsa.pkcs12.path:}")
    private String pkcs12Path;

    @Value("${crypto.rsa.pkcs12.password:}")
    private String pkcs12Password;

    @Value("${crypto.rsa.pkcs12.alias:}")
    private String pkcs12Alias;

    private PublicKey publicKey;
    private PrivateKey privateKey;

    @PostConstruct
    public void init() {
        try {
            // Try PEMs first
            if (publicKeyPemPath != null && !publicKeyPemPath.isBlank()
                    && Files.exists(Path.of(publicKeyPemPath))) {
                publicKey = RSAKeyLoader.loadPublicKeyFromPEM(Path.of(publicKeyPemPath));
                log.info("Loaded RSA public key from PEM: {}", publicKeyPemPath);
            }

            if (privateKeyPemPath != null && !privateKeyPemPath.isBlank()
                    && Files.exists(Path.of(privateKeyPemPath))) {
                privateKey = RSAKeyLoader.loadPrivateKeyFromPEM(Path.of(privateKeyPemPath));
                log.info("Loaded RSA private key from PEM: {}", privateKeyPemPath);
            }

            // Try PKCS12 if keys not found
            if ((publicKey == null || privateKey == null)
                    && pkcs12Path != null && !pkcs12Path.isBlank()
                    && Files.exists(Path.of(pkcs12Path))) {
                KeyPair kp = RSAKeyLoader.loadFromPKCS12(Path.of(pkcs12Path),
                        pkcs12Password == null ? null : pkcs12Password.toCharArray(), pkcs12Alias);
                publicKey = kp.getPublic();
                privateKey = kp.getPrivate();
                log.info("Loaded RSA keypair from PKCS#12: {}", pkcs12Path);
            }

            if (publicKey == null || privateKey == null) {
                // Fallback: generate ephemeral keypair (useful for local dev/tests)
                KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
                kpg.initialize(2048);
                KeyPair kp = kpg.generateKeyPair();
                publicKey = kp.getPublic();
                privateKey = kp.getPrivate();
                log.warn("No RSA keys configured - generated ephemeral keypair. This should not be used in production.");
            }

        } catch (Exception e) {
            throw new RuntimeException("Failed to initialize RSA keys", e);
        }
    }

    public PublicKey getPublicKey() {
        return publicKey;
    }

    public PrivateKey getPrivateKey() {
        return privateKey;
    }
}
