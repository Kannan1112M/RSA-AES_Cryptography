package com.example.RSA_AES.dto;

import lombok.Data;

@Data
public class DecryptRequest {

    private String encryptedFile;
    private String encryptedAESKey;
    private String iv;
}