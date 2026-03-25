
import argparse
import sys

from aes.mode import encrypt_ecb, decrypt_ecb, cbc_mac
from aes.utils import hex_to_bytes, bytes_to_hex


def parse_args():
    parser = argparse.ArgumentParser(
        description="AES project CLI: ECB encryption/decryption and CBC-MAC"
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    # encrypt
    encrypt_parser = subparsers.add_parser("encrypt", help="Encrypt data")
    encrypt_parser.add_argument(
        "mode",
        choices=["ecb"],
        help="Encryption mode"
    )
    encrypt_parser.add_argument(
        "--key",
        required=True,
        help="AES key in hex (16, 24, or 32 bytes)"
    )
    encrypt_parser.add_argument(
        "--text",
        help="Plaintext as UTF-8 string"
    )
    encrypt_parser.add_argument(
        "--hex",
        dest="hex_input",
        help="Plaintext as hex string"
    )
    encrypt_parser.add_argument(
        "--no-pad",
        action="store_true",
        help="Disable PKCS#7 padding"
    )

    # decrypt
    decrypt_parser = subparsers.add_parser("decrypt", help="Decrypt data")
    decrypt_parser.add_argument(
        "mode",
        choices=["ecb"],
        help="Decryption mode"
    )
    decrypt_parser.add_argument(
        "--key",
        required=True,
        help="AES key in hex (16, 24, or 32 bytes)"
    )
    decrypt_parser.add_argument(
        "--hex",
        dest="hex_input",
        required=True,
        help="Ciphertext as hex string"
    )
    decrypt_parser.add_argument(
        "--no-unpad",
        action="store_true",
        help="Disable PKCS#7 unpadding"
    )
    decrypt_parser.add_argument(
        "--output",
        choices=["utf8", "hex"],
        default="utf8",
        help="Output format for plaintext"
    )

    # mac
    mac_parser = subparsers.add_parser("mac", help="Compute a MAC")
    mac_parser.add_argument(
        "mode",
        choices=["cbc-mac"],
        help="MAC mode"
    )
    mac_parser.add_argument(
        "--key",
        required=True,
        help="AES key in hex (16, 24, or 32 bytes)"
    )
    mac_parser.add_argument(
        "--text",
        help="Message as UTF-8 string"
    )
    mac_parser.add_argument(
        "--hex",
        dest="hex_input",
        help="Message as hex string"
    )
    mac_parser.add_argument(
        "--no-pad",
        action="store_true",
        help="Disable PKCS#7 padding"
    )

    return parser.parse_args()


def parse_key(key_hex: str) -> bytes:
    key = hex_to_bytes(key_hex)

    if len(key) not in (16, 24, 32):
        raise ValueError("Key must be 16, 24, or 32 bytes long")

    return key


def parse_input(text_value: str, hex_value: str) -> bytes:
    # Exactly one of --text or --hex must be provided
    if (text_value is None and hex_value is None) or (text_value is not None and hex_value is not None):
        raise ValueError("Provide exactly one of --text or --hex")

    if text_value is not None:
        return text_value.encode("utf-8")

    return hex_to_bytes(hex_value)


def main():
    try:
        args = parse_args()
        key = parse_key(args.key)

        if args.command == "encrypt":
            data = parse_input(args.text, args.hex_input)

            if args.mode == "ecb":
                result = encrypt_ecb(data, key, pad=not args.no_pad)
                print(bytes_to_hex(result))
                return

        elif args.command == "decrypt":
            data = hex_to_bytes(args.hex_input)

            if args.mode == "ecb":
                result = decrypt_ecb(data, key, unpad=not args.no_unpad)

                if args.output == "hex":
                    print(bytes_to_hex(result))
                else:
                    try:
                        print(result.decode("utf-8"))
                    except UnicodeDecodeError:
                        print("Decrypted data is not valid UTF-8. Use --output hex.", file=sys.stderr)
                        sys.exit(1)
                return

        elif args.command == "mac":
            data = parse_input(args.text, args.hex_input)

            if args.mode == "cbc-mac":
                tag = cbc_mac(data, key, pad=not args.no_pad)
                print(bytes_to_hex(tag))
                return

        raise ValueError("Unsupported command or mode")

    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()