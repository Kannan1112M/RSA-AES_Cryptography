package com.example.RSA_AES.dto;

import lombok.Builder;
import lombok.Data;

@Data
@Builder
public class EncryptResponse {

    private String encryptedFile;
    private String encryptedAESKey;
    private String iv;
}