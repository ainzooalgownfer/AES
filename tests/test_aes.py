from aes.aes_core import encrypt_block, decrypt_block


def test_aes_128():
    # Test vector from FIPS 197

    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    plaintext = bytes.fromhex("3243f6a8885a308d313198a2e0370734")

    expected_cipher = "3925841d02dc09fbdc118597196a0b32"

    cipher = encrypt_block(plaintext, key)

    print("\n=== AES TEST ===")
    print("Plaintext :", plaintext.hex())
    print("Key       :", key.hex())
    print("Cipher    :", cipher.hex())
    print("Expected  :", expected_cipher)

    assert cipher.hex() == expected_cipher

    # Test decryption
    decrypted = decrypt_block(cipher, key)

    print("Decrypted :", decrypted.hex())

    assert decrypted == plaintext

    print("Test AES-128 PASSED")