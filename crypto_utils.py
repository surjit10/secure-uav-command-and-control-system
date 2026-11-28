"""
Cryptographic Utilities for Secure UAV Command and Control System
Manual implementation of ElGamal cryptosystem and supporting primitives.

NO HIGH-LEVEL CRYPTO LIBRARIES ALLOWED:
- No OpenSSL wrappers
- No Crypto.PublicKey.ElGamal
- No pre-built asymmetric crypto modules

ALLOWED:
- hashlib (SHA-256)
- hmac (HMAC-SHA256)
- secrets/os.urandom (random number generation)
- cryptography.hazmat or pycryptodome (AES-256-CBC only, Phase 3)
"""

import hashlib
import hmac
import secrets
import os
from typing import Tuple, Optional


# Modular Arithmetic Primitives

def mod_exp(base: int, exp: int, mod: int) -> int:
    """
    Modular exponentiation using square-and-multiply algorithm.
    Computes (base^exp) mod mod efficiently in O(log exp) time.
    """
    if mod == 1:
        return 0
    
    result = 1
    base = base % mod
    
    while exp > 0:
        if exp % 2 == 1:
            result = (result * base) % mod
        exp = exp >> 1
        base = (base * base) % mod
    
    return result


def mod_inverse(a: int, mod: int) -> int:
    """
    Compute modular multiplicative inverse using Extended Euclidean Algorithm.
    Finds x such that (a * x) ≡ 1 (mod mod).
    Raises ValueError if gcd(a, mod) ≠ 1.
    """
    if mod == 1:
        return 0
    
    original_mod = mod
    old_r, r = a % mod, mod
    old_s, s = 1, 0
    
    while r != 0:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_s, s = s, old_s - quotient * s
    
    if old_r > 1:
        raise ValueError(f"Modular inverse does not exist: gcd({a}, {original_mod}) = {old_r} ≠ 1")
    
    if old_s < 0:
        old_s += original_mod
    
    return old_s


# Prime Generation and Testing

def is_prime(n: int, k: int = 40) -> bool:
    """
    Miller-Rabin probabilistic primality test.
    With k=40 rounds, error probability < 2^(-80).
    """
    if n < 2:
        return False
    if n == 2 or n == 3:
        return True
    if n % 2 == 0:
        return False
    
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2
    
    for _ in range(k):
        a = secrets.randbelow(n - 3) + 2
        x = mod_exp(a, d, n)
        
        if x == 1 or x == n - 1:
            continue
        
        composite = True
        for _ in range(r - 1):
            x = mod_exp(x, 2, n)
            if x == n - 1:
                composite = False
                break
        
        if composite:
            return False
    
    return True


def generate_large_prime(bits: int) -> int:
    """
    Generate a random prime of specified bit length.
    Uses Miller-Rabin test with k=40 rounds.
    """
    if bits < 16:
        raise ValueError("Bit length too small for secure prime generation")
    
    while True:
        candidate = secrets.randbits(bits)
        candidate |= (1 << (bits - 1))
        candidate |= 1
        
        if is_prime(candidate):
            return candidate


def generate_safe_prime(bits: int) -> int:
    """
    Generate a safe prime p = 2q + 1 where both p and q are prime.
    Safe primes simplify generator finding and provide better security properties.
    """
    if bits < 16:
        raise ValueError("Bit length too small for secure prime generation")
    
    while True:
        q = secrets.randbits(bits - 1)
        q |= (1 << (bits - 2))
        q |= 1
        
        if not is_prime(q):
            continue
        
        p = 2 * q + 1
        
        if is_prime(p):
            return p


def find_generator(p: int) -> int:
    """
    Find a generator (primitive root) modulo prime p.
    
    For safe primes p = 2q+1, only checks g^2 and g^q to verify generator.
    For general primes, factors p-1 and tests g^((p-1)/pi) for prime factors pi.
    
    Note: Factoring p-1 is acceptable for parameter generation in controlled environments.
    ElGamal security relies on discrete log hardness, not on keeping p-1's factors secret.
    """
    
    q = (p - 1) // 2
    is_safe_prime = (p % 2 == 1) and ((p - 1) % 2 == 0) and is_prime(q)
    phi = p - 1
    
    if is_safe_prime:
        for candidate in range(2, min(100, p)):
            if mod_exp(candidate, 2, p) == 1:
                continue
            if mod_exp(candidate, q, p) == 1:
                continue
            return candidate
        
        while True:
            candidate = secrets.randbelow(p - 2) + 2
            if mod_exp(candidate, 2, p) != 1 and mod_exp(candidate, q, p) != 1:
                return candidate
    
    else:
        def prime_factors(n):
            factors = []
            d = 2
            while d * d <= n:
                while n % d == 0:
                    if not factors or factors[-1] != d:
                        factors.append(d)
                    n //= d
                d += 1
            if n > 1:
                factors.append(n)
            return factors
        
        def prime_factors_limited(n, limit=1000000):
            factors = []
            d = 2
            while d * d <= n and d <= limit:
                while n % d == 0:
                    if not factors or factors[-1] != d:
                        factors.append(d)
                    n //= d
                d += 1
            if n > 1:
                factors.append(n)
            return factors
        
        prime_factors_phi = prime_factors_limited(phi)
        
        for candidate in range(2, min(100, p)):
            is_generator = True
            
            for factor in prime_factors_phi:
                if mod_exp(candidate, phi // factor, p) == 1:
                    is_generator = False
                    break
            
            if is_generator:
                return candidate
        
        while True:
            candidate = secrets.randbelow(p - 2) + 2
            is_generator = True
            
            for factor in prime_factors_phi:
                if mod_exp(candidate, phi // factor, p) == 1:
                    is_generator = False
                    break
            
            if is_generator:
                return candidate


# ElGamal Key Generation

def elgamal_keygen(p: int, g: int) -> Tuple[Tuple[int, int, int], int]:
    """
    Generate ElGamal key pair.
    Returns: (public_key=(p, g, y), private_key=x) where y = g^x mod p
    """
    private_key = secrets.randbelow(p - 2) + 1
    public_key_y = mod_exp(g, private_key, p)
    public_key = (p, g, public_key_y)
    return public_key, private_key


# ElGamal Encryption and Decryption

def elgamal_encrypt(message: int, public_key: Tuple[int, int, int]) -> Tuple[int, int]:
    """
    Encrypt message using ElGamal.
    Generates random k, returns (c1, c2) where c1 = g^k mod p, c2 = m * y^k mod p.
    """
    p, g, y = public_key
    
    if message >= p:
        raise ValueError(f"Message {message} must be less than prime {p}")
    
    k = secrets.randbelow(p - 2) + 1
    c1 = mod_exp(g, k, p)
    c2 = (message * mod_exp(y, k, p)) % p
    
    return (c1, c2)


def elgamal_decrypt(ciphertext: Tuple[int, int], private_key: int, p: int) -> int:
    """
    Decrypt ElGamal ciphertext.
    Computes shared secret s = c1^x mod p, then m = c2 * s^(-1) mod p.
    """
    c1, c2 = ciphertext
    shared_secret = mod_exp(c1, private_key, p)
    shared_secret_inv = mod_inverse(shared_secret, p)
    message = (c2 * shared_secret_inv) % p
    return message


# ElGamal Digital Signatures

def elgamal_sign(message_hash: int, private_key: int, p: int, g: int) -> Tuple[int, int]:
    """
    Create ElGamal digital signature.
    
    Critical: Hash is reduced mod (p-1) for correct exponent arithmetic.
    Computes r = g^k mod p, s = (h - x*r) * k^(-1) mod (p-1).
    Returns (r, s).
    """
    while True:
        k = secrets.randbelow(p - 2) + 1
        try:
            k_inv = mod_inverse(k, p - 1)
            break
        except ValueError:
            continue
    
    r = mod_exp(g, k, p)
    
    if r == 0:
        return elgamal_sign(message_hash, private_key, p, g)
    
    h_reduced = message_hash % (p - 1)
    s = ((h_reduced - private_key * r) * k_inv) % (p - 1)
    
    return (r, s)


def elgamal_verify(message_hash: int, signature: Tuple[int, int], 
                   public_key: Tuple[int, int, int]) -> bool:
    """
    Verify ElGamal digital signature.
    
    Critical: Hash is reduced mod (p-1) for correct exponent arithmetic.
    Checks if g^h ≡ y^r * r^s (mod p).
    """
    r, s = signature
    p, g, y = public_key
    
    if not (0 < r < p):
        return False
    if not (0 < s < p - 1):
        return False
    
    h_reduced = message_hash % (p - 1)
    lhs = mod_exp(g, h_reduced, p)
    term1 = mod_exp(y, r, p)
    term2 = mod_exp(r, s, p)
    rhs = (term1 * term2) % p
    
    return lhs == rhs


# Utility Functions (Bytes ↔ Int Conversion)

def bytes_to_int(data: bytes) -> int:
    """Convert bytes to integer (big-endian)."""
    return int.from_bytes(data, byteorder='big')


def int_to_bytes(num: int, length: int) -> bytes:
    """Convert integer to bytes with specified length (big-endian, zero-padded)."""
    return num.to_bytes(length, byteorder='big')


def hash_to_int(data: bytes) -> int:
    """Hash data with SHA-256 and convert to integer."""
    digest = hashlib.sha256(data).digest()
    return bytes_to_int(digest)


# HMAC and AES Wrappers

def compute_hmac(key: bytes, data: bytes) -> bytes:
    """Compute HMAC-SHA256 for authentication and integrity."""
    return hmac.new(key, data, hashlib.sha256).digest()


def verify_hmac(key: bytes, data: bytes, tag: bytes) -> bool:
    """Verify HMAC-SHA256 tag using constant-time comparison."""
    expected = compute_hmac(key, data)
    return hmac.compare_digest(expected, tag)


def aes_encrypt(key: bytes, plaintext: bytes) -> Tuple[bytes, bytes]:
    """Encrypt using AES-256-CBC with random IV and PKCS7 padding (Phase 3 only)."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives import padding
    
    if len(key) != 32:
        raise ValueError("AES-256 requires 32-byte key")
    
    # Generate random IV
    iv = os.urandom(16)  # AES block size is 16 bytes
    
    # Apply PKCS7 padding
    padder = padding.PKCS7(128).padder()  # 128 bits = 16 bytes
    padded_plaintext = padder.update(plaintext) + padder.finalize()
    
    # Encrypt
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded_plaintext) + encryptor.finalize()
    
    return iv, ciphertext


def aes_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    """Decrypt AES-256-CBC and remove PKCS7 padding (Phase 3 only)."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives import padding
    
    if len(key) != 32:
        raise ValueError("AES-256 requires 32-byte key")
    
    # Decrypt
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    padded_plaintext = decryptor.update(ciphertext) + decryptor.finalize()
    
    # Remove PKCS7 padding
    unpadder = padding.PKCS7(128).unpadder()
    plaintext = unpadder.update(padded_plaintext) + unpadder.finalize()
    
    return plaintext


# High-Level Protocol Helpers

def derive_session_key(K: bytes, ts_i: bytes, ts_mcc: bytes, 
                       rn_i: bytes, rn_mcc: bytes) -> bytes:
    """
    Derive session key for Phase 2.
    SK = SHA256(K || TS_i || TS_MCC || RN_i || RN_MCC)
    """
    combined = K + ts_i + ts_mcc + rn_i + rn_mcc
    return hashlib.sha256(combined).digest()


def derive_group_key(session_keys: list, mcc_private_key: int) -> bytes:
    """
    Derive group key for Phase 3.
    GK = SHA256(SK_D1 || SK_D2 || ... || SK_Dn || KR_MCC)
    """
    combined = b''.join(session_keys)
    # Convert MCC private key to bytes and append
    mcc_key_bytes = int_to_bytes(mcc_private_key, 256)  # 2048 bits = 256 bytes
    combined += mcc_key_bytes
    return hashlib.sha256(combined).digest()


# Performance Testing

def benchmark_modexp(bits: int, iterations: int = 100) -> float:
    """Benchmark modular exponentiation performance. Returns average time in ms."""
    import time
    
    # Generate test prime and generator
    p = generate_large_prime(bits)
    g = find_generator(p)
    exp = secrets.randbelow(p - 2) + 1
    
    start = time.time()
    for _ in range(iterations):
        _ = mod_exp(g, exp, p)
    end = time.time()
    
    avg_time_ms = ((end - start) / iterations) * 1000
    return avg_time_ms


if __name__ == "__main__":
    print("=" * 70)
    print("CRYPTOGRAPHIC UTILITIES - SELF-VERIFICATION TESTS")
    print("=" * 70)
    
    # Test 1: Modular Exponentiation
    print("\n[TEST 1] Modular Exponentiation")
    print("-" * 70)
    result = mod_exp(3, 13, 7)
    print(f"3^13 mod 7 = {result}")
    print(f"Expected: 3, Got: {result}, {'✓ PASS' if result == 3 else '✗ FAIL'}")
    
    # Test 2: Modular Inverse
    print("\n[TEST 2] Modular Inverse")
    print("-" * 70)
    inv = mod_inverse(3, 11)
    print(f"Inverse of 3 mod 11 = {inv}")
    verification = (3 * inv) % 11
    print(f"Verification: (3 * {inv}) mod 11 = {verification}")
    print(f"Expected: 1, Got: {verification}, {'✓ PASS' if verification == 1 else '✗ FAIL'}")
    
    # Test 3: Safe Prime Generation
    print("\n[TEST 3] Safe Prime Generation (512-bit for demo speed)")
    print("-" * 70)
    print("Generating safe prime p = 2q + 1 (this may take a moment)...")
    p = generate_safe_prime(512)
    q = (p - 1) // 2
    print(f"Generated safe prime p: {p}")
    print(f"Sophie Germain prime q: {q}")
    print(f"Bit length of p: {p.bit_length()}")
    print(f"Is p prime: {is_prime(p)}")
    print(f"Is q prime: {is_prime(q)}")
    print(f"Verification p = 2q + 1: {p == 2*q + 1}")
    is_safe = is_prime(p) and is_prime(q) and p == 2*q + 1
    print(f"{'✓ PASS - Valid safe prime!' if is_safe else '✗ FAIL'}")
    
    # Test 3b: For production, use 2048-bit (commented out for speed)
    # print("\n[TEST 3b] Safe Prime Generation (2048-bit for production)")
    # print("-" * 70)
    # p_production = generate_safe_prime(2048)
    # print(f"Generated 2048-bit safe prime: {p_production}")
    # print(f"Bit length: {p_production.bit_length()}")


    
    


    
    
    # Test 4: Generator Finding (optimized for safe primes)
    print("\n[TEST 4] Generator Finding (optimized for safe primes)")
    print("-" * 70)
    print("Finding generator for safe prime (only 2 checks needed!)...")
    g = find_generator(p)
    print(f"Generator g for p: {g}")
    # Verify it's actually a generator by checking the two conditions for safe primes
    q = (p - 1) // 2
    check1 = mod_exp(g, 2, p) != 1
    check2 = mod_exp(g, q, p) != 1
    print(f"g^2 mod p ≠ 1: {check1}")
    print(f"g^q mod p ≠ 1: {check2}")
    print(f"{'✓ PASS - Valid generator!' if check1 and check2 else '✗ FAIL'}")
    
    # Test 5: ElGamal Key Generation
    print("\n[TEST 5] ElGamal Key Generation")
    print("-" * 70)
    pub_key, priv_key = elgamal_keygen(p, g)
    print(f"Public key y: {pub_key[2]}")
    print(f"Private key x: {priv_key}")
    verification = mod_exp(g, priv_key, p)
    print(f"Verification: g^x mod p = {verification}")
    print(f"{'✓ PASS' if verification == pub_key[2] else '✗ FAIL'}")
    
    # Test 6: ElGamal Encryption/Decryption
    print("\n[TEST 6] ElGamal Encryption/Decryption")
    print("-" * 70)
    message = 42
    print(f"Original message: {message}")
    ciphertext = elgamal_encrypt(message, pub_key)
    print(f"Ciphertext: (c1={ciphertext[0]}, c2={ciphertext[1]})")
    decrypted = elgamal_decrypt(ciphertext, priv_key, p)
    print(f"Decrypted message: {decrypted}")
    print(f"{'✓ PASS' if decrypted == message else '✗ FAIL'}")
    
    # Test 7: ElGamal Signature/Verification
    print("\n[TEST 7] ElGamal Signature/Verification")
    print("-" * 70)
    message_data = b"Secure UAV Command"
    msg_hash = hash_to_int(message_data)
    print(f"Message: {message_data.decode()}")
    print(f"Hash (int): {msg_hash}")
    signature = elgamal_sign(msg_hash, priv_key, p, g)
    print(f"Signature: (r={signature[0]}, s={signature[1]})")
    is_valid = elgamal_verify(msg_hash, signature, pub_key)
    print(f"Verification: {is_valid}")
    print(f"{'✓ PASS' if is_valid else '✗ FAIL'}")
    
    # Test 8: Signature Forgery Attempt
    print("\n[TEST 8] Signature Forgery Detection")
    print("-" * 70)
    tampered_hash = msg_hash + 1
    is_valid_tampered = elgamal_verify(tampered_hash, signature, pub_key)
    print(f"Tampered message verification: {is_valid_tampered}")
    print(f"{'✓ PASS' if not is_valid_tampered else '✗ FAIL'} (should be False)")
    
    # Test 9: HMAC
    print("\n[TEST 9] HMAC-SHA256")
    print("-" * 70)
    key = b"session_key_12345"
    data = b"drone_auth_data"
    tag = compute_hmac(key, data)
    print(f"HMAC tag (hex): {tag.hex()[:32]}...")
    is_valid_hmac = verify_hmac(key, data, tag)
    print(f"Verification: {is_valid_hmac}")
    print(f"{'✓ PASS' if is_valid_hmac else '✗ FAIL'}")
    
    # Test 10: AES Encryption/Decryption
    print("\n[TEST 10] AES-256-CBC")
    print("-" * 70)
    aes_key = secrets.token_bytes(32)
    plaintext = b"Group Key Distribution Test"
    print(f"Plaintext: {plaintext.decode()}")
    iv, ciphertext = aes_encrypt(aes_key, plaintext)
    print(f"Ciphertext (hex): {ciphertext.hex()[:32]}...")
    decrypted_aes = aes_decrypt(aes_key, iv, ciphertext)
    print(f"Decrypted: {decrypted_aes.decode()}")
    print(f"{'✓ PASS' if decrypted_aes == plaintext else '✗ FAIL'}")
    
    print("\n" + "=" * 70)
    print("ALL TESTS COMPLETED")
    print("=" * 70)
