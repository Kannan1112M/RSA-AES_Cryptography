package com.example.RSA_AES;

import com.example.RSA_AES.dto.DecryptRequest;
import com.example.RSA_AES.dto.EncryptResponse;
import com.example.RSA_AES.service.CryptoService;
import com.example.RSA_AES.service.RSAKeyProvider;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockMultipartFile;

import javax.crypto.KeyGenerator;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.PrivateKey;

class CryptoServiceTest {

    static class TestRSAKeyProvider extends RSAKeyProvider {
        private final PublicKey publicKey;
        private final PrivateKey privateKey;

        TestRSAKeyProvider(PublicKey pub, PrivateKey priv) {
            this.publicKey = pub;
            this.privateKey = priv;
        }

        @Override
        public PublicKey getPublicKey() { return publicKey; }

        @Override
        public PrivateKey getPrivateKey() { return privateKey; }
    }

    @Test
    void encryptDecrypt_roundtrip() throws Exception {
        // generate RSA keypair for test
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();

        RSAKeyProvider provider = new TestRSAKeyProvider(kp.getPublic(), kp.getPrivate());
        CryptoService service = new CryptoService(provider);

        byte[] data = "The quick brown fox jumps over the lazy dog".getBytes();
        MockMultipartFile file = new MockMultipartFile("file", "hello.txt", "text/plain", data);

        EncryptResponse resp = service.encryptFile(file);
        Assertions.assertNotNull(resp.getEncryptedAESKey());
        Assertions.assertNotNull(resp.getEncryptedFile());
        Assertions.assertNotNull(resp.getIv());

        DecryptRequest dr = new DecryptRequest();
        dr.setEncryptedAESKey(resp.getEncryptedAESKey());
        dr.setEncryptedFile(resp.getEncryptedFile());
        dr.setIv(resp.getIv());

        byte[] out = service.decrypt(dr);
        Assertions.assertArrayEquals(data, out);
    }
}
