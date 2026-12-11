"""
================================================================================
INFORMATION SECURITY COURSE PROJECT: OPTION 1
Implementation of Cryptographic Algorithms
1. Caesar Cipher (Shift Cipher)
2. Playfair Cipher (5x5 Key Matrix Digraphic Substitution)
3. Affine Cipher (Monoalphabetic Multiplicative + Additive Substitution)
4. Autokey Cipher (Polyalphabetic Stream Substitution)
Bonus: Vigenere Cipher

Features:
- Encryption & Decryption for all algorithms.
- Full validation for inputs and keys.
- Interactive User Interface (Console CLI).
- Automated test suite covering the 5 required test cases per algorithm.
================================================================================
"""

import math
import sys
import re

# ==========================================
# 1. CAESAR CIPHER IMPLEMENTATION
# ==========================================

class CaesarCipher:
    @staticmethod
    def validate_key(key):
        """Validates that key is an integer (shift value)."""
        if key is None or str(key).strip() == "":
            raise ValueError("Key cannot be empty! Please provide an integer shift value.")
        try:
            int_key = int(str(key).strip())
            return int_key
        except ValueError:
            raise ValueError(f"Invalid key '{key}'! Caesar key must be a valid integer.")

    @classmethod
    def encrypt(cls, plaintext, key):
        """Encrypts plaintext using Caesar Cipher."""
        shift = cls.validate_key(key) % 26
        if not plaintext or plaintext.strip() == "":
            raise ValueError("Input plaintext cannot be empty!")

        ciphertext = []
        for char in plaintext:
            if 'A' <= char <= 'Z':
                ciphertext.append(chr((ord(char) - ord('A') + shift) % 26 + ord('A')))
            elif 'a' <= char <= 'z':
                ciphertext.append(chr((ord(char) - ord('a') + shift) % 26 + ord('a')))
            else:
                ciphertext.append(char)
        return "".join(ciphertext)

    @classmethod
    def decrypt(cls, ciphertext, key):
        """Decrypts ciphertext using Caesar Cipher."""
        shift = cls.validate_key(key) % 26
        return cls.encrypt(ciphertext, -shift)


# ==========================================
# 2. PLAYFAIR CIPHER IMPLEMENTATION
# ==========================================

class PlayfairCipher:
    @staticmethod
    def validate_and_clean_key(key):
        """Validates that key contains alphabetic characters and prepares it."""
        if not key or str(key).strip() == "":
            raise ValueError("Key cannot be empty! Please provide an alphabetic keyword.")
        
        # Keep letters only, convert to uppercase, replace J with I
        cleaned = re.sub(r'[^A-Za-z]', '', str(key)).upper().replace('J', 'I')
        if not cleaned:
            raise ValueError(f"Invalid key '{key}'! Playfair key must contain at least one alphabetic letter.")
        return cleaned

    @classmethod
    def generate_matrix(cls, key):
        """Generates 5x5 Playfair key matrix without duplicates, omitting 'J'."""
        cleaned_key = cls.validate_and_clean_key(key)
        matrix = []
        seen = set()

        for ch in cleaned_key:
            if ch not in seen:
                seen.add(ch)
                matrix.append(ch)

        alphabet = "ABCDEFGHIKLMNOPQRSTUVWXYZ"
        for ch in alphabet:
            if ch not in seen:
                seen.add(ch)
                matrix.append(ch)

        return matrix  # 25 characters

    @classmethod
    def prepare_digraphs(cls, text):
        """Prepares text into digraph pairs, inserting 'X' between duplicates."""
        cleaned = re.sub(r'[^A-Za-z]', '', text).upper().replace('J', 'I')
        if not cleaned:
            raise ValueError("Input text must contain at least one alphabetic letter.")

        digraphs = []
        i = 0
        while i < len(cleaned):
            a = cleaned[i]
            if i + 1 < len(cleaned):
                b = cleaned[i + 1]
                if a == b:
                    digraphs.append((a, 'X'))
                    i += 1
                else:
                    digraphs.append((a, b))
                    i += 2
            else:
                filler = 'Z' if a == 'X' else 'X'
                digraphs.append((a, filler))
                i += 1
        return digraphs

    @classmethod
    def encrypt(cls, plaintext, key):
        """Encrypts plaintext using Playfair Cipher."""
        matrix = cls.generate_matrix(key)
        digraphs = cls.prepare_digraphs(plaintext)

        # Mapping char -> (row, col)
        pos = {matrix[r * 5 + c]: (r, c) for r in range(5) for c in range(5)}

        ciphertext = []
        for a, b in digraphs:
            r1, c1 = pos[a]
            r2, c2 = pos[b]

            if r1 == r2:
                # Same row -> shift right
                c_a = matrix[r1 * 5 + (c1 + 1) % 5]
                c_b = matrix[r2 * 5 + (c2 + 1) % 5]
            elif c1 == c2:
                # Same column -> shift down
                c_a = matrix[((r1 + 1) % 5) * 5 + c1]
                c_b = matrix[((r2 + 1) % 5) * 5 + c2]
            else:
                # Rectangle -> swap columns
                c_a = matrix[r1 * 5 + c2]
                c_b = matrix[r2 * 5 + c1]

            ciphertext.append(c_a + c_b)

        return "".join(ciphertext)

    @classmethod
    def decrypt(cls, ciphertext, key):
        """Decrypts ciphertext using Playfair Cipher."""
        cls.validate_and_clean_key(key)
        cleaned = re.sub(r'[^A-Za-z]', '', ciphertext).upper().replace('J', 'I')

        if not cleaned:
            raise ValueError("Ciphertext must contain alphabetic characters.")
        if len(cleaned) % 2 != 0:
            raise ValueError("Invalid Playfair ciphertext: length must be even!")

        matrix = cls.generate_matrix(key)
        pos = {matrix[r * 5 + c]: (r, c) for r in range(5) for c in range(5)}

        plaintext = []
        for i in range(0, len(cleaned), 2):
            a, b = cleaned[i], cleaned[i + 1]
            r1, c1 = pos[a]
            r2, c2 = pos[b]

            if r1 == r2:
                # Same row -> shift left
                p_a = matrix[r1 * 5 + (c1 - 1) % 5]
                p_b = matrix[r2 * 5 + (c2 - 1) % 5]
            elif c1 == c2:
                # Same column -> shift up
                p_a = matrix[((r1 - 1) % 5) * 5 + c1]
                p_b = matrix[((r2 - 1) % 5) * 5 + c2]
            else:
                # Rectangle -> swap columns
                p_a = matrix[r1 * 5 + c2]
                p_b = matrix[r2 * 5 + c1]

            plaintext.append(p_a + p_b)

        return "".join(plaintext)


# ==========================================
# 3. AFFINE CIPHER IMPLEMENTATION
# ==========================================

class AffineCipher:
    VALID_K1 = (1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25)

    @staticmethod
    def _parse_int(value, label):
        if value is None or str(value).strip() == "":
            raise ValueError(f"{label} cannot be empty! Please provide an integer.")
        try:
            return int(str(value).strip())
        except ValueError:
            raise ValueError(f"Invalid {label} '{value}'! {label} must be a valid integer.")

    @classmethod
    def mod_inverse(cls, k1, mod=26):
        """Returns the modular multiplicative inverse of k1 modulo 26."""
        k1_mod = k1 % mod
        for x in range(1, mod):
            if (k1_mod * x) % mod == 1:
                return x
        raise ValueError(
            f"Invalid multiplicative key k1={k1}! k1 must be in Z26* "
            f"(coprime with 26): {cls.VALID_K1}."
        )

    @classmethod
    def validate_keys(cls, k1, k2=None):
        """
        Validates the Affine key pair (k1, k2).
        Accepts either two arguments (k1, k2) or a single tuple/list/comma-separated string.
        """
        if k2 is None:
            if isinstance(k1, (tuple, list)) and len(k1) == 2:
                k1, k2 = k1[0], k1[1]
            elif isinstance(k1, str) and ("," in k1 or " " in k1.strip()):
                parts = [p for p in re.split(r'[\s,]+', k1.strip()) if p]
                if len(parts) != 2:
                    raise ValueError("Affine cipher requires two integer keys: (k1, k2).")
                k1, k2 = parts[0], parts[1]
            else:
                raise ValueError("Affine cipher requires two integer keys: (k1, k2).")

        int_k1 = cls._parse_int(k1, "Multiplicative key (k1)")
        int_k2 = cls._parse_int(k2, "Additive key (k2)")

        if math.gcd(int_k1, 26) != 1:
            raise ValueError(
                f"Invalid multiplicative key k1={int_k1}! k1 must be in Z26* "
                f"(coprime with 26): {cls.VALID_K1}."
            )

        return int_k1 % 26, int_k2 % 26

    @classmethod
    def encrypt(cls, plaintext, k1, k2=None):
        """Encrypts plaintext using Affine Cipher: C = (P * k1 + k2) mod 26."""
        a, b = cls.validate_keys(k1, k2)
        if not plaintext or plaintext.strip() == "":
            raise ValueError("Input plaintext cannot be empty!")

        ciphertext = []
        for char in plaintext:
            if 'A' <= char <= 'Z':
                p = ord(char) - ord('A')
                ciphertext.append(chr((p * a + b) % 26 + ord('A')))
            elif 'a' <= char <= 'z':
                p = ord(char) - ord('a')
                ciphertext.append(chr((p * a + b) % 26 + ord('a')))
            else:
                ciphertext.append(char)
        return "".join(ciphertext)

    @classmethod
    def decrypt(cls, ciphertext, k1, k2=None):
        """Decrypts ciphertext using Affine Cipher: P = ((C - k2) * k1^-1) mod 26."""
        a, b = cls.validate_keys(k1, k2)
        if not ciphertext or ciphertext.strip() == "":
            raise ValueError("Input ciphertext cannot be empty!")

        a_inv = cls.mod_inverse(a, 26)
        plaintext = []
        for char in ciphertext:
            if 'A' <= char <= 'Z':
                c = ord(char) - ord('A')
                plaintext.append(chr(((c - b) * a_inv) % 26 + ord('A')))
            elif 'a' <= char <= 'z':
                c = ord(char) - ord('a')
                plaintext.append(chr(((c - b) * a_inv) % 26 + ord('a')))
            else:
                plaintext.append(char)
        return "".join(plaintext)


# ==========================================
# 4. AUTOKEY CIPHER IMPLEMENTATION
# ==========================================

class AutokeyCipher:
    @staticmethod
    def validate_key(key):
        """Validates that the initial key k1 is an integer in Z26."""
        if key is None or str(key).strip() == "":
            raise ValueError("Initial key k1 cannot be empty! Please provide an integer value.")
        try:
            return int(str(key).strip()) % 26
        except ValueError:
            raise ValueError(f"Invalid key '{key}'! Autokey initial key k1 must be a valid integer.")

    @classmethod
    def encrypt(cls, plaintext, key):
        """Encrypts plaintext using Autokey Cipher: Ci = (Pi + ki) mod 26, k = (k1, P1, P2, ...)."""
        current_key = cls.validate_key(key)
        if not plaintext or plaintext.strip() == "":
            raise ValueError("Input plaintext cannot be empty!")

        ciphertext = []
        for char in plaintext:
            if 'A' <= char <= 'Z':
                p = ord(char) - ord('A')
                c = (p + current_key) % 26
                ciphertext.append(chr(c + ord('A')))
                current_key = p
            elif 'a' <= char <= 'z':
                p = ord(char) - ord('a')
                c = (p + current_key) % 26
                ciphertext.append(chr(c + ord('a')))
                current_key = p
            else:
                ciphertext.append(char)
        return "".join(ciphertext)

    @classmethod
    def decrypt(cls, ciphertext, key):
        """Decrypts ciphertext using Autokey Cipher: Pi = (Ci - ki) mod 26."""
        current_key = cls.validate_key(key)
        if not ciphertext or ciphertext.strip() == "":
            raise ValueError("Input ciphertext cannot be empty!")

        plaintext = []
        for char in ciphertext:
            if 'A' <= char <= 'Z':
                c = ord(char) - ord('A')
                p = (c - current_key) % 26
                plaintext.append(chr(p + ord('A')))
                current_key = p
            elif 'a' <= char <= 'z':
                c = ord(char) - ord('a')
                p = (c - current_key) % 26
                plaintext.append(chr(p + ord('a')))
                current_key = p
            else:
                plaintext.append(char)
        return "".join(plaintext)


# ==========================================
# 3. AUTOMATED TEST SUITE (SECTION C)
# ==========================================

def run_test_suite():
    print("\n" + "=" * 70)
    print("RUNNING AUTOMATED TEST SUITE (Section C Requirements)")
    print("=" * 70)

    # --- Algorithm 1: Caesar Cipher Tests ---
    print("\n--- Testing Algorithm 1: Caesar Cipher ---")
    caesar_tests = [
        ("Test 1: Normal text encryption",
         lambda: CaesarCipher.encrypt("INFORMATION SECURITY", 3) == "LQIRUPDWLRQ VHFXULWB",
         "INFORMATION SECURITY", 3, "LQIRUPDWLRQ VHFXULWB"),

        ("Test 2: Decryption & message recovery",
         lambda: CaesarCipher.decrypt("LQIRUPDWLRQ VHFXULWB", 3) == "INFORMATION SECURITY",
         "LQIRUPDWLRQ VHFXULWB", 3, "INFORMATION SECURITY"),

        ("Test 3: Testing different keys (e.g. shift 13 ROT13)",
         lambda: CaesarCipher.encrypt("Hello World", 13) == "Uryyb Jbeyq",
         "Hello World", 13, "Uryyb Jbeyq"),

        ("Test 4: Handling empty inputs",
         lambda: _expect_error(lambda: CaesarCipher.encrypt("", 3), "cannot be empty"),
         "''", 3, "Error Caught: cannot be empty"),

        ("Test 5: Handling invalid key (non-integer)",
         lambda: _expect_error(lambda: CaesarCipher.encrypt("TEST", "INVALID_KEY"), "must be a valid integer"),
         "TEST", "INVALID_KEY", "Error Caught: must be a valid integer")
    ]

    for title, fn, inp, k, expected in caesar_tests:
        ok = fn()
        status = "[PASSED]" if ok else "[FAILED]"
        print(f"{status:8} | {title} (Input: '{inp}', Key: '{k}') -> Expected: {expected}")

    # --- Algorithm 2: Playfair Cipher Tests ---
    print("\n--- Testing Algorithm 2: Playfair Cipher ---")
    playfair_tests = [
        ("Test 1: Normal text encryption",
         lambda: PlayfairCipher.encrypt("INSTRUMENTS", "MONARCHY") == "GATLMZCLRQXA",
         "INSTRUMENTS", "MONARCHY", "GATLMZCLRQXA"),

        ("Test 2: Decryption & recovery",
         lambda: PlayfairCipher.decrypt("GATLMZCLRQXA", "MONARCHY") == "INSTRUMENTSX",
         "GATLMZCLRQXA", "MONARCHY", "INSTRUMENTSX"),

        ("Test 3: Testing different keys (Key: CIPHER)",
         lambda: PlayfairCipher.decrypt(PlayfairCipher.encrypt("HELLO", "CIPHER"), "CIPHER") == "HELXLO",
         "HELLO", "CIPHER", "Recovers: HELXLO"),

        ("Test 4: Handling empty inputs",
         lambda: _expect_error(lambda: PlayfairCipher.encrypt("", "MONARCHY"), "cannot be empty"),
         "''", "MONARCHY", "Error Caught: cannot be empty"),

        ("Test 5: Handling invalid key (symbols/digits only)",
         lambda: _expect_error(lambda: PlayfairCipher.encrypt("HELLO", "12345!@#"), "alphabetic letter"),
         "HELLO", "12345!@#", "Error Caught: must contain alphabetic letter")
    ]

    for title, fn, inp, k, expected in playfair_tests:
        ok = fn()
        status = "[PASSED]" if ok else "[FAILED]"
        print(f"{status:8} | {title} (Input: '{inp}', Key: '{k}') -> Expected: {expected}")

    # --- Algorithm 3: Affine Cipher Tests ---
    print("\n--- Testing Algorithm 3: Affine Cipher ---")
    affine_tests = [
        ("Test 1: Normal text encryption (PDF Example)",
         lambda: AffineCipher.encrypt("hello", 7, 2) == "zebbw"
                 and AffineCipher.encrypt("HELLO", 7, 2) == "ZEBBW",
         "hello", "(7, 2)", "zebbw / ZEBBW"),

        ("Test 2: Decryption & recovery (PDF Problem)",
         lambda: AffineCipher.decrypt("ZRCV KRCV", 7, 3) == "SCLK BCLK",
         "ZRCV KRCV", "(7, 3)", "SCLK BCLK"),

        ("Test 3: Multi-word encryption with different keys (PDF Problem)",
         lambda: AffineCipher.encrypt(
             "NETWORK SECURITY PROTECTS INFORMATION AND COMMUNICATION", 5, 8
         ) == "VCZOAPG UCSEPWZY FPAZCSZU WVHAPQIZWAV IVX SAQQEVWSIZWAV",
         "NETWORK SECURITY...", "(5, 8)", "VCZOAPG UCSEPWZY ..."),

        ("Test 4: Handling empty inputs",
         lambda: _expect_error(lambda: AffineCipher.encrypt("", 7, 2), "cannot be empty"),
         "''", "(7, 2)", "Error Caught: cannot be empty"),

        ("Test 5: Handling invalid k1 (not in Z26*, e.g. k1=4)",
         lambda: _expect_error(lambda: AffineCipher.encrypt("HELLO", 4, 2), "coprime with 26"),
         "HELLO", "(4, 2)", "Error Caught: k1 must be in Z26*")
    ]

    for title, fn, inp, k, expected in affine_tests:
        ok = fn()
        status = "[PASSED]" if ok else "[FAILED]"
        print(f"{status:8} | {title} (Input: '{inp}', Key: '{k}') -> Expected: {expected}")

    # --- Algorithm 4: Autokey Cipher Tests ---
    print("\n--- Testing Algorithm 4: Autokey Cipher ---")
    autokey_tests = [
        ("Test 1: Normal text encryption (PDF Example)",
         lambda: AutokeyCipher.encrypt("Attack is today", 12) == "Mtmtcm sa lhrdy",
         "Attack is today", 12, "Mtmtcm sa lhrdy"),

        ("Test 2: Decryption & recovery (PDF Example)",
         lambda: AutokeyCipher.decrypt("Mtmtcm sa lhrdy", 12) == "Attack is today",
         "Mtmtcm sa lhrdy", 12, "Attack is today"),

        ("Test 3: Testing different initial key (k1=5)",
         lambda: AutokeyCipher.encrypt("HELLO", 5) == "MLPWZ"
                 and AutokeyCipher.decrypt("MLPWZ", 5) == "HELLO",
         "HELLO", 5, "MLPWZ -> HELLO"),

        ("Test 4: Handling empty inputs",
         lambda: _expect_error(lambda: AutokeyCipher.encrypt("", 12), "cannot be empty"),
         "''", 12, "Error Caught: cannot be empty"),

        ("Test 5: Handling invalid key (non-integer)",
         lambda: _expect_error(lambda: AutokeyCipher.encrypt("ATTACK", "ABC"), "valid integer"),
         "ATTACK", "ABC", "Error Caught: must be a valid integer")
    ]

    for title, fn, inp, k, expected in autokey_tests:
        ok = fn()
        status = "[PASSED]" if ok else "[FAILED]"
        print(f"{status:8} | {title} (Input: '{inp}', Key: '{k}') -> Expected: {expected}")

    print("\n" + "=" * 70)
    print("ALL TEST CASES EXECUTED.")
    print("=" * 70 + "\n")


def _expect_error(callable_fn, expected_msg_part):
    try:
        callable_fn()
        return False
    except ValueError as e:
        return expected_msg_part in str(e)


# ==========================================
# 5. INTERACTIVE CLI
# ==========================================

def interactive_cli():
    while True:
        print("\n" + "=" * 50)
        print("    INFORMATION SECURITY - CIPHER SYSTEM")
        print("=" * 50)
        print("1. Caesar Cipher")
        print("2. Playfair Cipher")
        print("3. Affine Cipher")
        print("4. Autokey Cipher")
        print("5. Run Automated Test Suite (Section C)")
        print("6. Exit")
        choice = input("Select an option (1-6): ").strip()

        if choice == "6":
            print("Exiting application. Goodbye!")
            break
        elif choice == "5":
            run_test_suite()
            continue
        elif choice == "1":
            algo_name = "Caesar Cipher"
        elif choice == "2":
            algo_name = "Playfair Cipher"
        elif choice == "3":
            algo_name = "Affine Cipher"
        elif choice == "4":
            algo_name = "Autokey Cipher"
        else:
            print("Invalid choice, please select between 1 and 6.")
            continue

        print(f"\n--- {algo_name} ---")
        mode = input("Select Operation (1 for Encrypt, 2 for Decrypt): ").strip()
        if mode not in ["1", "2"]:
            print("Invalid operation choice!")
            continue

        text = input("Enter text: ")

        try:
            if choice == "1":
                key = input("Enter key: ")
                if mode == "1":
                    res = CaesarCipher.encrypt(text, key)
                    print(f"\n[+] Encrypted Ciphertext: {res}")
                else:
                    res = CaesarCipher.decrypt(text, key)
                    print(f"\n[+] Decrypted Plaintext: {res}")
            elif choice == "2":
                key = input("Enter key: ")
                if mode == "1":
                    res = PlayfairCipher.encrypt(text, key)
                    print(f"\n[+] Encrypted Ciphertext: {res}")
                else:
                    res = PlayfairCipher.decrypt(text, key)
                    print(f"\n[+] Decrypted Plaintext: {res}")
            elif choice == "3":
                k1 = input("Enter multiplicative key k1 (a in Z26*): ")
                k2 = input("Enter additive key k2 (b in Z26): ")
                if mode == "1":
                    res = AffineCipher.encrypt(text, k1, k2)
                    print(f"\n[+] Encrypted Ciphertext: {res}")
                else:
                    res = AffineCipher.decrypt(text, k1, k2)
                    print(f"\n[+] Decrypted Plaintext: {res}")
            elif choice == "4":
                key = input("Enter initial key k1 (integer in Z26): ")
                if mode == "1":
                    res = AutokeyCipher.encrypt(text, key)
                    print(f"\n[+] Encrypted Ciphertext: {res}")
                else:
                    res = AutokeyCipher.decrypt(text, key)
                    print(f"\n[+] Decrypted Plaintext: {res}")
        except ValueError as err:
            print(f"\n[-] Validation Error: {err}")

if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--test":
        run_test_suite()
    else:
        interactive_cli()
