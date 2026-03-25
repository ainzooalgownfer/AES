from aes.mode import encrypt_ecb, decrypt_ecb, cbc_mac


def test_ecb():
    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    data = b"Hello AES test!!"

    cipher = encrypt_ecb(data, key, pad=False)
    decrypted = decrypt_ecb(cipher, key, unpad=False)

    print("\n=== ECB TEST ===")
    print("Plaintext :", data)
    print("Cipher    :", cipher.hex())
    print("Decrypted :", decrypted)

    assert decrypted == data
    print("ECB test PASSED")


def test_cbc_mac():
    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    data = b"Hello AES project" #(suite d’octets)

    tag1 = cbc_mac(data, key)
    tag2 = cbc_mac(data, key)

    print("\n=== CBC-MAC TEST ===")
    print("Message :", data)
    print("MAC 1   :", tag1.hex())
    print("MAC 2   :", tag2.hex())

    # Same input → same MAC
    assert tag1 == tag2

    tag3 = cbc_mac(b"Hello AES project!!!!", key)

    print("MAC 3 (modified msg):", tag3.hex())

    # Change message → MAC changes
    assert tag1 != tag3

    print("CBC-MAC test PASSED")