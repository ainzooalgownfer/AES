# aes/modes.py

from aes.aes_core import encrypt_block, decrypt_block
from aes.utils import split_blocks, pkcs7_pad, pkcs7_unpad, xor_bytes, BLOCK_SIZE


def encrypt_ecb(data: bytes, key: bytes, pad: bool = True) -> bytes:
    
    if pad:
        data = pkcs7_pad(data, BLOCK_SIZE)
    elif len(data) % BLOCK_SIZE != 0:
        raise ValueError("Data length must be a multiple of 16 bytes when padding is disabled")

    blocks = split_blocks(data, BLOCK_SIZE)
    return b"".join(encrypt_block(block, key) for block in blocks)


def decrypt_ecb(data: bytes, key: bytes, unpad: bool = True) -> bytes:
    
    if len(data) % BLOCK_SIZE != 0:
        raise ValueError("Ciphertext length must be a multiple of 16 bytes")

    blocks = split_blocks(data, BLOCK_SIZE)
    plaintext = b"".join(decrypt_block(block, key) for block in blocks)

    if unpad:
        plaintext = pkcs7_unpad(plaintext, BLOCK_SIZE)

    return plaintext


def cbc_mac(data: bytes, key: bytes, pad: bool = True) -> bytes:

    
    if pad:
        data = pkcs7_pad(data, BLOCK_SIZE)
    elif len(data) % BLOCK_SIZE != 0:
        raise ValueError("Data length must be a multiple of 16 bytes when padding is disabled")

    blocks = split_blocks(data, BLOCK_SIZE)
    state = bytes(BLOCK_SIZE)  # 16 zero bytes = IV

    for block in blocks:
        state = encrypt_block(xor_bytes(state, block), key)

    return state