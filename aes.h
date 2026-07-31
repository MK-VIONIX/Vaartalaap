#ifndef AES_H
#define AES_H

#include <string>

// The fixed shared key for AES encryption
extern const std::string SHARED_AES_KEY;

// Encrypts plaintext using AES-128-CBC and returns a Base64-encoded ciphertext.
std::string encrypt_aes_128(const std::string& plaintext, const std::string& key);

// Decrypts a Base64-encoded ciphertext using AES-128-CBC and returns the plaintext.
std::string decrypt_aes_128(const std::string& ciphertext_b64, const std::string& key);

#endif // AES_H
