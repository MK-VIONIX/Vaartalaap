#include "aes.h"
#include <vector>
#include <algorithm>
#include <cstring>
#include <cctype>

// Define the shared fixed key
const std::string SHARED_AES_KEY = "Mohitchatserver";

// Fixed Initialization Vector (IV) for CBC mode
static const unsigned char FIXED_IV[16] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
};

// AES S-box
static const unsigned char sbox[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
};

// AES Inverse S-box
static const unsigned char inv_sbox[256] = {
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d
};

// Rcon
static const unsigned char Rcon[11] = {
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36
};

// Galois Field Multiplication Helpers
inline unsigned char multiply_by_2(unsigned char x) {
    return (x & 0x80) ? ((x << 1) ^ 0x1b) : (x << 1);
}

inline unsigned char multiply_by_3(unsigned char x) {
    return multiply_by_2(x) ^ x;
}

inline unsigned char multiply_by_9(unsigned char x) {
    unsigned char x2 = multiply_by_2(x);
    unsigned char x4 = multiply_by_2(x2);
    unsigned char x8 = multiply_by_2(x4);
    return x8 ^ x;
}

inline unsigned char multiply_by_11(unsigned char x) {
    unsigned char x2 = multiply_by_2(x);
    unsigned char x4 = multiply_by_2(x2);
    unsigned char x8 = multiply_by_2(x4);
    return x8 ^ x2 ^ x;
}

inline unsigned char multiply_by_13(unsigned char x) {
    unsigned char x2 = multiply_by_2(x);
    unsigned char x4 = multiply_by_2(x2);
    unsigned char x8 = multiply_by_2(x4);
    return x8 ^ x4 ^ x;
}

inline unsigned char multiply_by_14(unsigned char x) {
    unsigned char x2 = multiply_by_2(x);
    unsigned char x4 = multiply_by_2(x2);
    unsigned char x8 = multiply_by_2(x4);
    return x8 ^ x4 ^ x2;
}

// AES State Transformation Functions
static void sub_bytes(unsigned char state[4][4]) {
    for (int r = 0; r < 4; r++) {
        for (int c = 0; c < 4; c++) {
            state[r][c] = sbox[state[r][c]];
        }
    }
}

static void inv_sub_bytes(unsigned char state[4][4]) {
    for (int r = 0; r < 4; r++) {
        for (int c = 0; c < 4; c++) {
            state[r][c] = inv_sbox[state[r][c]];
        }
    }
}

static void shift_rows(unsigned char state[4][4]) {
    // Row 1: Shift left by 1
    unsigned char temp = state[1][0];
    state[1][0] = state[1][1];
    state[1][1] = state[1][2];
    state[1][2] = state[1][3];
    state[1][3] = temp;

    // Row 2: Shift left by 2
    temp = state[2][0];
    state[2][0] = state[2][2];
    state[2][2] = temp;
    temp = state[2][1];
    state[2][1] = state[2][3];
    state[2][3] = temp;

    // Row 3: Shift left by 3 (right by 1)
    temp = state[3][3];
    state[3][3] = state[3][2];
    state[3][2] = state[3][1];
    state[3][1] = state[3][0];
    state[3][0] = temp;
}

static void inv_shift_rows(unsigned char state[4][4]) {
    // Row 1: Shift right by 1
    unsigned char temp = state[1][3];
    state[1][3] = state[1][2];
    state[1][2] = state[1][1];
    state[1][1] = state[1][0];
    state[1][0] = temp;

    // Row 2: Shift right by 2 (same as left by 2)
    temp = state[2][0];
    state[2][0] = state[2][2];
    state[2][2] = temp;
    temp = state[2][1];
    state[2][1] = state[2][3];
    state[2][3] = temp;

    // Row 3: Shift right by 3 (left by 1)
    temp = state[3][0];
    state[3][0] = state[3][1];
    state[3][1] = state[3][2];
    state[3][2] = state[3][3];
    state[3][3] = temp;
}

static void mix_columns(unsigned char state[4][4]) {
    unsigned char temp[4];
    for (int c = 0; c < 4; c++) {
        temp[0] = multiply_by_2(state[0][c]) ^ multiply_by_3(state[1][c]) ^ state[2][c] ^ state[3][c];
        temp[1] = state[0][c] ^ multiply_by_2(state[1][c]) ^ multiply_by_3(state[2][c]) ^ state[3][c];
        temp[2] = state[0][c] ^ state[1][c] ^ multiply_by_2(state[2][c]) ^ multiply_by_3(state[3][c]);
        temp[3] = multiply_by_3(state[0][c]) ^ state[1][c] ^ state[2][c] ^ multiply_by_2(state[3][c]);
        for (int r = 0; r < 4; r++) {
            state[r][c] = temp[r];
        }
    }
}

static void inv_mix_columns(unsigned char state[4][4]) {
    unsigned char temp[4];
    for (int c = 0; c < 4; c++) {
        temp[0] = multiply_by_14(state[0][c]) ^ multiply_by_11(state[1][c]) ^ multiply_by_13(state[2][c]) ^ multiply_by_9(state[3][c]);
        temp[1] = multiply_by_9(state[0][c]) ^ multiply_by_14(state[1][c]) ^ multiply_by_11(state[2][c]) ^ multiply_by_13(state[3][c]);
        temp[2] = multiply_by_13(state[0][c]) ^ multiply_by_9(state[1][c]) ^ multiply_by_14(state[2][c]) ^ multiply_by_11(state[3][c]);
        temp[3] = multiply_by_11(state[0][c]) ^ multiply_by_13(state[1][c]) ^ multiply_by_9(state[2][c]) ^ multiply_by_14(state[3][c]);
        for (int r = 0; r < 4; r++) {
            state[r][c] = temp[r];
        }
    }
}

static void add_round_key(unsigned char state[4][4], const unsigned char round_key[16]) {
    for (int r = 0; r < 4; r++) {
        for (int c = 0; c < 4; c++) {
            state[r][c] ^= round_key[c * 4 + r];
        }
    }
}

// Key Expansion
static void key_expansion(const unsigned char key[16], unsigned char round_keys[176]) {
    for (int i = 0; i < 16; i++) {
        round_keys[i] = key[i];
    }

    int bytes_generated = 16;
    int rcon_iteration = 1;
    unsigned char temp[4];

    while (bytes_generated < 176) {
        for (int i = 0; i < 4; i++) {
            temp[i] = round_keys[bytes_generated - 4 + i];
        }

        if (bytes_generated % 16 == 0) {
            // RotWord
            unsigned char k = temp[0];
            temp[0] = temp[1];
            temp[1] = temp[2];
            temp[2] = temp[3];
            temp[3] = k;

            // SubWord
            temp[0] = sbox[temp[0]];
            temp[1] = sbox[temp[1]];
            temp[2] = sbox[temp[2]];
            temp[3] = sbox[temp[3]];

            // XOR with Rcon
            temp[0] ^= Rcon[rcon_iteration++];
        }

        for (int i = 0; i < 4; i++) {
            round_keys[bytes_generated] = round_keys[bytes_generated - 16] ^ temp[i];
            bytes_generated++;
        }
    }
}

// Encrypt a single 16-byte block
static void aes_encrypt_block(const unsigned char input[16], unsigned char output[16], const unsigned char round_keys[176]) {
    unsigned char state[4][4];
    for (int r = 0; r < 4; r++) {
        for (int c = 0; c < 4; c++) {
            state[r][c] = input[c * 4 + r];
        }
    }

    add_round_key(state, round_keys);

    for (int round = 1; round < 10; round++) {
        sub_bytes(state);
        shift_rows(state);
        mix_columns(state);
        add_round_key(state, round_keys + round * 16);
    }

    sub_bytes(state);
    shift_rows(state);
    add_round_key(state, round_keys + 160);

    for (int r = 0; r < 4; r++) {
        for (int c = 0; c < 4; c++) {
            output[c * 4 + r] = state[r][c];
        }
    }
}

// Decrypt a single 16-byte block
static void aes_decrypt_block(const unsigned char input[16], unsigned char output[16], const unsigned char round_keys[176]) {
    unsigned char state[4][4];
    for (int r = 0; r < 4; r++) {
        for (int c = 0; c < 4; c++) {
            state[r][c] = input[c * 4 + r];
        }
    }

    add_round_key(state, round_keys + 160);

    for (int round = 9; round >= 1; round--) {
        inv_shift_rows(state);
        inv_sub_bytes(state);
        add_round_key(state, round_keys + round * 16);
        inv_mix_columns(state);
    }

    inv_shift_rows(state);
    inv_sub_bytes(state);
    add_round_key(state, round_keys);

    for (int r = 0; r < 4; r++) {
        for (int c = 0; c < 4; c++) {
            output[c * 4 + r] = state[r][c];
        }
    }
}

// Base64 Encoding Helpers
static const std::string base64_chars =
             "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
             "abcdefghijklmnopqrstuvwxyz"
             "0123456789+/";

static inline bool is_base64(unsigned char c) {
    return (isalnum(c) || (c == '+') || (c == '/'));
}

static std::string base64_encode(const unsigned char* bytes_to_encode, unsigned int in_len) {
    std::string ret;
    int i = 0;
    int j = 0;
    unsigned char char_array_3[3];
    unsigned char char_array_4[4];

    while (in_len--) {
        char_array_3[i++] = *(bytes_to_encode++);
        if (i == 3) {
            char_array_4[0] = (char_array_3[0] & 0xfc) >> 2;
            char_array_4[1] = ((char_array_3[0] & 0x03) << 4) + ((char_array_3[1] & 0xf0) >> 4);
            char_array_4[2] = ((char_array_3[1] & 0x0f) << 2) + ((char_array_3[2] & 0xc0) >> 6);
            char_array_4[3] = char_array_3[2] & 0x3f;

            for (i = 0; i < 4; i++) {
                ret += base64_chars[char_array_4[i]];
            }
            i = 0;
        }
    }

    if (i) {
        for (j = i; j < 3; j++) {
            char_array_3[j] = '\0';
        }

        char_array_4[0] = (char_array_3[0] & 0xfc) >> 2;
        char_array_4[1] = ((char_array_3[0] & 0x03) << 4) + ((char_array_3[1] & 0xf0) >> 4);
        char_array_4[2] = ((char_array_3[1] & 0x0f) << 2) + ((char_array_3[2] & 0xc0) >> 6);

        for (j = 0; j < i + 1; j++) {
            ret += base64_chars[char_array_4[j]];
        }

        while (i++ < 3) {
            ret += '=';
        }
    }

    return ret;
}

static std::string base64_decode(const std::string& encoded_string) {
    size_t in_len = encoded_string.size();
    int i = 0;
    int j = 0;
    int in_ = 0;
    unsigned char char_array_4[4], char_array_3[3];
    std::string ret;

    while (in_len-- && (encoded_string[in_] != '=') && is_base64(encoded_string[in_])) {
        char_array_4[i++] = encoded_string[in_];
        in_++;
        if (i == 4) {
            for (i = 0; i < 4; i++) {
                char_array_4[i] = base64_chars.find(char_array_4[i]) & 0xff;
            }

            char_array_3[0] = (char_array_4[0] << 2) + ((char_array_4[1] & 0x30) >> 4);
            char_array_3[1] = ((char_array_4[1] & 0xf) << 4) + ((char_array_4[2] & 0x3c) >> 2);
            char_array_3[2] = ((char_array_4[2] & 0x3) << 6) + char_array_4[3];

            for (i = 0; i < 3; i++) {
                ret += char_array_3[i];
            }
            i = 0;
        }
    }

    if (i) {
        for (j = 0; j < i; j++) {
            char_array_4[j] = base64_chars.find(char_array_4[j]) & 0xff;
        }

        char_array_3[0] = (char_array_4[0] << 2) + ((char_array_4[1] & 0x30) >> 4);
        char_array_3[1] = ((char_array_4[1] & 0xf) << 4) + ((char_array_4[2] & 0x3c) >> 2);

        for (j = 0; j < i - 1; j++) {
            ret += char_array_3[j];
        }
    }

    return ret;
}

// AES-128 CBC Encryption
std::string encrypt_aes_128(const std::string& plaintext, const std::string& key) {
    // 1. Prepare key (16 bytes)
    unsigned char key_bytes[16] = {0};
    std::memcpy(key_bytes, key.c_str(), std::min(key.length(), (size_t)16));

    // Expand key
    unsigned char round_keys[176];
    key_expansion(key_bytes, round_keys);

    // 2. PKCS#7 Padding
    size_t pad_len = 16 - (plaintext.length() % 16);
    std::vector<unsigned char> padded(plaintext.begin(), plaintext.end());
    for (size_t i = 0; i < pad_len; i++) {
        padded.push_back(static_cast<unsigned char>(pad_len));
    }

    // 3. CBC Mode Encryption
    std::vector<unsigned char> ciphertext(padded.size());
    unsigned char iv[16];
    std::memcpy(iv, FIXED_IV, 16);

    for (size_t block_offset = 0; block_offset < padded.size(); block_offset += 16) {
        unsigned char block[16];
        for (int i = 0; i < 16; i++) {
            block[i] = padded[block_offset + i] ^ iv[i];
        }

        aes_encrypt_block(block, &ciphertext[block_offset], round_keys);
        std::memcpy(iv, &ciphertext[block_offset], 16);
    }

    // 4. Base64 Encode
    return base64_encode(ciphertext.data(), ciphertext.size());
}

// AES-128 CBC Decryption
std::string decrypt_aes_128(const std::string& ciphertext_b64, const std::string& key) {
    // 1. Base64 Decode
    std::string ciphertext_str = base64_decode(ciphertext_b64);
    if (ciphertext_str.empty() || (ciphertext_str.length() % 16 != 0)) {
        return "";
    }

    const unsigned char* ciphertext = reinterpret_cast<const unsigned char*>(ciphertext_str.data());
    size_t len = ciphertext_str.length();

    // 2. Prepare key
    unsigned char key_bytes[16] = {0};
    std::memcpy(key_bytes, key.c_str(), std::min(key.length(), (size_t)16));

    // Expand key
    unsigned char round_keys[176];
    key_expansion(key_bytes, round_keys);

    // 3. CBC Mode Decryption
    std::vector<unsigned char> decrypted(len);
    unsigned char iv[16];
    std::memcpy(iv, FIXED_IV, 16);

    for (size_t block_offset = 0; block_offset < len; block_offset += 16) {
        unsigned char temp_block[16];
        aes_decrypt_block(&ciphertext[block_offset], temp_block, round_keys);

        for (int i = 0; i < 16; i++) {
            decrypted[block_offset + i] = temp_block[i] ^ iv[i];
        }

        std::memcpy(iv, &ciphertext[block_offset], 16);
    }

    // 4. PKCS#7 Unpadding
    if (decrypted.empty()) {
        return "";
    }

    unsigned char pad_len = decrypted.back();
    bool valid_padding = true;
    if (pad_len < 1 || pad_len > 16 || pad_len > decrypted.size()) {
        valid_padding = false;
    } else {
        for (size_t i = decrypted.size() - pad_len; i < decrypted.size(); ++i) {
            if (decrypted[i] != pad_len) {
                valid_padding = false;
                break;
            }
        }
    }

    if (valid_padding) {
        decrypted.resize(decrypted.size() - pad_len);
    } else {
        // Return empty or raw if padding was invalid
        return "";
    }

    return std::string(decrypted.begin(), decrypted.end());
}
