"""
Generator kluczy prywatnych protokołu Bitcoin.

Klucz prywatny Bitcoina to 256-bitowa liczba losowa z zakresu [1, n-1],
gdzie n to rząd krzywej eliptycznej secp256k1.
Opcjonalnie konwertowany do formatu WIF (Wallet Import Format).
"""

import os
import hashlib
import base58  # pip install base58


# Rząd krzywej secp256k1 - górna granica dla klucza prywatnego
SECP256K1_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def generate_private_key() -> bytes:
    """Generuje bezpieczny kryptograficznie klucz prywatny (32 bajty)."""
    while True:
        key = os.urandom(32)
        key_int = int.from_bytes(key, "big")
        if 1 <= key_int < SECP256K1_ORDER:
            return key


def private_key_to_wif(private_key: bytes, compressed: bool = True) -> str:
    """
    Konwertuje klucz prywatny do formatu WIF (Wallet Import Format).

    Args:
        private_key: 32-bajtowy klucz prywatny.
        compressed: Czy klucz publiczny będzie skompresowany (zalecane).

    Returns:
        Klucz w formacie WIF jako string Base58Check.
    """
    # 1. Dodaj prefiks sieci (0x80 = mainnet)
    prefix = b"\x80"
    payload = prefix + private_key

    # 2. Dodaj sufiks kompresji (jeśli klucz publiczny będzie skompresowany)
    if compressed:
        payload += b"\x01"

    # 3. Podwójny SHA-256 jako suma kontrolna
    checksum = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]

    # 4. Kodowanie Base58Check
    return base58.b58encode(payload + checksum).decode("ascii")


def private_key_to_hex(private_key: bytes) -> str:
    """Zwraca klucz prywatny jako 64-znakowy ciąg heksadecymalny."""
    return private_key.hex()


def main():
    print("=== Generator kluczy prywatnych Bitcoin ===\n")

    private_key = generate_private_key()

    print(f"Klucz prywatny (hex):           {private_key_to_hex(private_key)}")
    print(f"Klucz prywatny (WIF skompresowany): {private_key_to_wif(private_key, compressed=True)}")
    print(f"Klucz prywatny (WIF nieskompresowany): {private_key_to_wif(private_key, compressed=False)}")

    print("\nUWAGA: Nigdy nie udostępniaj klucza prywatnego nikomu!")


if __name__ == "__main__":
    main()
