package com.example.RSA_AES.service;

import com.example.RSA_AES.dto.DecryptRequest;
import com.example.RSA_AES.dto.EncryptResponse;
import org.springframework.stereotype.Service;
import org.springframework.web.multipart.MultipartFile;

import javax.crypto.SecretKey;
import java.util.Base64;

@Service
public class CryptoService {

    private final RSAKeyProvider keyProvider;

    public CryptoService(RSAKeyProvider keyProvider) {
        this.keyProvider = keyProvider;
    }

    public EncryptResponse encryptFile(MultipartFile file) throws Exception {
        byte[] plaintext = file.getBytes();

        SecretKey aesKey = AESUtil.generateKey();
        byte[] iv = AESUtil.generateIV();

        byte[] ciphertext = AESUtil.encrypt(plaintext, aesKey, iv);

        // Wrap AES key with RSA OAEP SHA-256
        String wrappedKey = RSAUtil.wrapKey(aesKey.getEncoded(), keyProvider.getPublicKey());

        return EncryptResponse.builder()
                .encryptedFile(AESUtil.encodeBase64(ciphertext))
                .encryptedAESKey(wrappedKey)
                .iv(AESUtil.encodeBase64(iv))
                .build();
    }

    public byte[] decrypt(DecryptRequest req) throws Exception {
        byte[] ciphertext = AESUtil.decodeBase64(req.getEncryptedFile());
        String wrappedKey = req.getEncryptedAESKey();
        byte[] iv = AESUtil.decodeBase64(req.getIv());

        byte[] aesKeyBytes = RSAUtil.unwrapKey(wrappedKey, keyProvider.getPrivateKey());
        SecretKey aesKey = AESUtil.fromBytes(aesKeyBytes);

        return AESUtil.decrypt(ciphertext, aesKey, iv);
    }
}