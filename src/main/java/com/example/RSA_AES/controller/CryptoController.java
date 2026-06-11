package com.example.RSA_AES.controller;

import com.example.RSA_AES.dto.DecryptRequest;
import com.example.RSA_AES.dto.EncryptResponse;
import com.example.RSA_AES.service.CryptoService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

@RestController
@RequestMapping("/api/crypto")
@RequiredArgsConstructor
public class CryptoController {

    private final CryptoService cryptoService;

    @PostMapping(value = "/encrypt", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public ResponseEntity<EncryptResponse> encryptFile(@RequestParam("file") MultipartFile file) throws Exception {
        EncryptResponse response = cryptoService.encryptFile(file);
        return ResponseEntity.ok(response);
    }

    @PostMapping(value = "/decrypt", consumes = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<byte[]> decrypt(@RequestBody DecryptRequest request) throws Exception {
        byte[] decrypted = cryptoService.decrypt(request);

        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_OCTET_STREAM);
        ContentDisposition cd = ContentDisposition.attachment().filename("decrypted.png").build();
        headers.setContentDisposition(cd);

        return ResponseEntity.ok().headers(headers).body(decrypted);
    }
}