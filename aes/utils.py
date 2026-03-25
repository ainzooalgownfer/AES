

from typing import List

BLOCK_SIZE = 16  


def xor_bytes(a: bytes, b: bytes) -> bytes:
    if len(a) != len(b):
        raise ValueError("xor_bytes requires inputs of equal length")
    return bytes(x ^ y for x, y in zip(a, b))


def bytes_to_matrix(data: bytes) -> List[List[int]]:
    if len(data) != 16:
        raise ValueError("AES block must be exactly 16 bytes")
    return [list(data[i:i + 4]) for i in range(0, 16, 4)]


def matrix_to_bytes(matrix: List[List[int]]) -> bytes:

    #Convert a 4x4 AES state matrix back into 16 bytes.
    if len(matrix) != 4 or any(len(col) != 4 for col in matrix):
        raise ValueError("Matrix must be 4x4")
    return bytes(sum(matrix, []))


def split_blocks(data: bytes, block_size: int = BLOCK_SIZE) -> List[bytes]:
    
    #Split data into blocks of block_size bytes.
    #Requires length to be a multiple of block_size.
    if len(data) % block_size != 0:
        raise ValueError("Data length must be a multiple of block size")
    return [data[i:i + block_size] for i in range(0, len(data), block_size)]


def pkcs7_pad(data: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    
    #Apply PKCS#7 padding.
    
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len] * pad_len)


def pkcs7_unpad(data: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    
    #Remove PKCS#7 padding.
    
    if not data or len(data) % block_size != 0:
        raise ValueError("Invalid padded data length")

    pad_len = data[-1]
    if pad_len < 1 or pad_len > block_size:
        raise ValueError("Invalid padding")

    if data[-pad_len:] != bytes([pad_len] * pad_len):
        raise ValueError("Invalid PKCS#7 padding")

    return data[:-pad_len]


def hex_to_bytes(hex_string: str) -> bytes:
    #Convert hex string to bytes.
    #Accepts optional spaces.
    cleaned = hex_string.replace(" ", "").strip()
    if len(cleaned) % 2 != 0:
        raise ValueError("Hex string must have even length")
    return bytes.fromhex(cleaned)


def bytes_to_hex(data: bytes) -> str:
    #Convert bytes to lowercase hex string.
    return data.hex()