package com.example.RSA_AES.service;

import javax.crypto.Cipher;

import java.security.PrivateKey;
import java.security.PublicKey;
// removed unused imports
import java.util.Base64;

//

/**
 * RSA utilities. Uses RSA/ECB/OAEPWithSHA-256AndMGF1Padding for key wrapping.
 */
public final class RSAUtil {

    private static final String RSA_OAEP_TRANSFORMATION = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";

    private RSAUtil() {}

    public static String wrapKey(byte[] keyToWrap, PublicKey publicKey) throws Exception {
        Cipher cipher = Cipher.getInstance(RSA_OAEP_TRANSFORMATION);
        cipher.init(Cipher.ENCRYPT_MODE, publicKey);
        return Base64.getEncoder().encodeToString(cipher.doFinal(keyToWrap));
    }

    public static byte[] unwrapKey(String wrappedKeyB64, PrivateKey privateKey) throws Exception {
        Cipher cipher = Cipher.getInstance(RSA_OAEP_TRANSFORMATION);
        cipher.init(Cipher.DECRYPT_MODE, privateKey);
        return cipher.doFinal(Base64.getDecoder().decode(wrappedKeyB64));
    }
}