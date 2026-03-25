AES Crypto Project

This project implements AES-128 encryption, ECB mode, and CBC-MAC in Python.

-------------------------------------
SETUP
-------------------------------------

Create a virtual environment:
python3 -m venv venv

Activate it:
source venv/bin/activate

Install pytest:
pip install pytest

-------------------------------------
RUN TESTS
-------------------------------------

Run all tests:
pytest -v

Show prints:
pytest -s -v

-------------------------------------
CLI USAGE
-------------------------------------

Encrypt (ECB):
python main.py encrypt ecb --key <key_hex> --text "message"

Example:
python main.py encrypt ecb --key 2b7e151628aed2a6abf7158809cf4f3c --text "Hello"

-------------------------------------

Decrypt (ECB):
python main.py decrypt ecb --key <key_hex> --hex <cipher_hex>

Example:
python main.py decrypt ecb --key 2b7e151628aed2a6abf7158809cf4f3c --hex 3925841d02dc09fbdc118597196a0b32

-------------------------------------

CBC-MAC:
python main.py mac cbc-mac --key <key_hex> --text "message"

Example:
python main.py mac cbc-mac --key 2b7e151628aed2a6abf7158809cf4f3c --text "Hello AES"

-------------------------------------
NOTES
-------------------------------------

- Key must be 16, 24, or 32 bytes (hex format)
- Use either --text or --hex, not both
- Padding is enabled by default (disable with --no-pad)
- __init__.py files are used so Python recognizes packages

-------------------------------------
AUTHOR
-------------------------------------

Mohamed Ferrera
