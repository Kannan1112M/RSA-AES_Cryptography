RSA_AES — Hybrid Encryption Project
📌 Description

This is a Spring Boot REST API that demonstrates hybrid cryptography using AES and RSA.

AES (symmetric encryption) is used to encrypt the actual message (fast and efficient).
RSA (asymmetric encryption) is used to securely encrypt the AES key.

This ensures secure data transmission with both speed and security.

🛠️ Tech Stack
Java
Spring Boot
REST API
AES Encryption
RSA Encryption
Maven
🚀 How to Run the Project
1. Build the project
mvn clean install
2. Run the application
mvn spring-boot:run

The application will run at:

http://localhost:8080
🔐 Encrypt API
Endpoint
POST /api/encrypt
Request
{
  "message": "Hello, world!"
}
Response
{
  "ciphertext": "base64 encrypted data",
  "encryptedKey": "base64 RSA encrypted AES key",
  "iv": "base64 initialization vector"
}
🔓 Decrypt API
Endpoint
POST /api/decrypt
Request
{
  "ciphertext": "base64 encrypted data",
  "encryptedKey": "base64 RSA encrypted AES key",
  "iv": "base64 initialization vector"
}
Response
{
  "message": "Hello, world!"
}
🧪 Example cURL Request
Encrypt
curl -X POST http://localhost:8080/api/encrypt \
-H "Content-Type: application/json" \
-d '{"message":"Hello"}'
🔒 Concept
AES is used for fast encryption of data
RSA is used to securely encrypt the AES key
This hybrid approach provides both security and performance
