#!/usr/bin/env python3
"""
07_crypto_tool.py
Encryption/Decryption Tool — AES-256-GCM & RSA-2048/4096.
Demonstrates symmetric and asymmetric cryptographic operations.

AES-256-GCM provides authenticated encryption (AEAD):
  - 256-bit key derived from password using PBKDF2-HMAC-SHA256
  - 96-bit random IV per message
  - 128-bit authentication tag (tamper detection)

RSA-OAEP provides asymmetric encryption:
  - Public key encryption, private key decryption
  - Hybrid mode: AES session key wrapped with RSA

Usage:
  python3 07_crypto_tool.py aes encrypt --input secret.txt --output secret.enc
  python3 07_crypto_tool.py aes decrypt --input secret.enc --output secret.txt
  python3 07_crypto_tool.py rsa keygen --keysize 2048 --out-dir ./keys
  python3 07_crypto_tool.py rsa encrypt --pubkey public.pem --input file.txt
  python3 07_crypto_tool.py hash --algorithm sha256 --input myfile.txt
"""

import os
import sys
import struct
import hashlib
import hmac
import base64
import argparse
import getpass
from datetime import datetime

# ─── Check for cryptography library ──────────────────────────────────────────

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.asymmetric import rsa, padding
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.backends import default_backend
    HAS_CRYPTOGRAPHY = True
except ImportError:
    HAS_CRYPTOGRAPHY = False


# ─── AES-256-GCM (password-based) ────────────────────────────────────────────

PBKDF2_ITERATIONS = 600_000
SALT_LEN          = 32
IV_LEN            = 12      # 96 bits — GCM standard
TAG_LEN           = 16      # 128-bit auth tag (included by AESGCM)
MAGIC             = b"AESCRYPT\x01"   # file header identifier + version


def derive_key(password: str, salt: bytes) -> bytes:
    """Derive a 256-bit key from password using PBKDF2-HMAC-SHA256."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
        backend=default_backend(),
    )
    return kdf.derive(password.encode("utf-8"))


def aes_encrypt(plaintext: bytes, password: str) -> bytes:
    """Encrypt bytes with AES-256-GCM. Returns binary ciphertext blob."""
    salt = os.urandom(SALT_LEN)
    iv   = os.urandom(IV_LEN)
    key  = derive_key(password, salt)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(iv, plaintext, None)   # includes GCM tag
    # Layout: MAGIC | SALT(32) | IV(12) | CIPHERTEXT+TAG
    return MAGIC + salt + iv + ciphertext


def aes_decrypt(blob: bytes, password: str) -> bytes:
    """Decrypt AES-256-GCM blob. Raises ValueError on wrong password/tampering."""
    if not blob.startswith(MAGIC):
        raise ValueError("Invalid file format or not an AES-encrypted blob")
    offset = len(MAGIC)
    salt       = blob[offset:offset + SALT_LEN];  offset += SALT_LEN
    iv         = blob[offset:offset + IV_LEN];    offset += IV_LEN
    ciphertext = blob[offset:]
    key = derive_key(password, salt)
    aesgcm = AESGCM(key)
    try:
        return aesgcm.decrypt(iv, ciphertext, None)
    except Exception:
        raise ValueError("Decryption failed — wrong password or data tampered")


# ─── RSA Asymmetric ───────────────────────────────────────────────────────────

def rsa_keygen(key_size: int = 2048, out_dir: str = ".") -> tuple[str, str]:
    """Generate RSA keypair, save as PEM. Returns (private_path, public_path)."""
    priv = rsa.generate_private_key(
        public_exponent=65537, key_size=key_size, backend=default_backend()
    )
    pub = priv.public_key()

    priv_pem = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    pub_pem = pub.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    os.makedirs(out_dir, exist_ok=True)
    priv_path = os.path.join(out_dir, "private.pem")
    pub_path  = os.path.join(out_dir, "public.pem")
    with open(priv_path, "wb") as f: f.write(priv_pem)
    with open(pub_path,  "wb") as f: f.write(pub_pem)
    os.chmod(priv_path, 0o600)
    return priv_path, pub_path


def rsa_encrypt(plaintext: bytes, pub_key_path: str) -> bytes:
    """Hybrid encrypt: generate AES key, encrypt data with AES, wrap key with RSA."""
    with open(pub_key_path, "rb") as f:
        pub = serialization.load_pem_public_key(f.read(), backend=default_backend())
    session_key = os.urandom(32)
    iv          = os.urandom(IV_LEN)
    aesgcm      = AESGCM(session_key)
    data_enc    = aesgcm.encrypt(iv, plaintext, None)
    wrapped_key = pub.encrypt(
        session_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(), label=None,
        ),
    )
    # Layout: wrapped_key_len(2B) | wrapped_key | iv | data
    wklen = struct.pack("!H", len(wrapped_key))
    return wklen + wrapped_key + iv + data_enc


def rsa_decrypt(blob: bytes, priv_key_path: str) -> bytes:
    with open(priv_key_path, "rb") as f:
        priv = serialization.load_pem_private_key(f.read(), password=None,
                                                   backend=default_backend())
    wklen       = struct.unpack("!H", blob[:2])[0]
    wrapped_key = blob[2:2 + wklen]
    iv          = blob[2 + wklen:2 + wklen + IV_LEN]
    data_enc    = blob[2 + wklen + IV_LEN:]
    session_key = priv.decrypt(
        wrapped_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(), label=None,
        ),
    )
    aesgcm = AESGCM(session_key)
    return aesgcm.decrypt(iv, data_enc, None)


# ─── Hash Utilities ───────────────────────────────────────────────────────────

HASH_ALGOS = {
    "md5":    hashlib.md5,
    "sha1":   hashlib.sha1,
    "sha256": hashlib.sha256,
    "sha512": hashlib.sha512,
}


def hash_file(path: str, algorithm: str = "sha256") -> str:
    fn = HASH_ALGOS.get(algorithm.lower())
    if not fn:
        raise ValueError(f"Unknown algorithm: {algorithm}")
    h = fn()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def hash_text(text: str, algorithm: str = "sha256") -> str:
    fn = HASH_ALGOS.get(algorithm.lower())
    if not fn:
        raise ValueError(f"Unknown algorithm: {algorithm}")
    return fn(text.encode()).hexdigest()


# ─── Demo ─────────────────────────────────────────────────────────────────────

def demo() -> None:
    print("\n=== CRYPTOGRAPHY TOOL DEMO ===\n")
    msg = b"Sensitive corporate data: Q3 revenue = $4.2M"
    pwd = "StrongP@ssw0rd!2024"

    print("[AES-256-GCM Demo]")
    print(f"  Plaintext  : {msg.decode()}")
    blob = aes_encrypt(msg, pwd)
    print(f"  Ciphertext : {base64.b64encode(blob[:40]).decode()}... ({len(blob)} bytes)")
    recovered = aes_decrypt(blob, pwd)
    print(f"  Decrypted  : {recovered.decode()}")
    print(f"  Auth Match : {msg == recovered}\n")

    print("[SHA-256 Hash Demo]")
    h = hash_text("password123")
    print(f"  'password123' SHA-256 : {h}")
    h2 = hash_text("password123!")
    print(f"  'password123!'SHA-256 : {h2}")
    print(f"  Avalanche effect: {sum(a!=b for a,b in zip(h,h2))}/64 hex chars differ\n")

    print("[RSA-2048 Demo]  (key generation takes a moment...)")
    priv_path, pub_path = rsa_keygen(2048, "/tmp/demo_rsa_keys")
    print(f"  Private key: {priv_path}  (600 permissions)")
    print(f"  Public  key: {pub_path}")
    blob2 = rsa_encrypt(msg, pub_path)
    recovered2 = rsa_decrypt(blob2, priv_path)
    print(f"  RSA-encrypt → decrypt match: {msg == recovered2}\n")


# ─── CLI ──────────────────────────────────────────────────────────────────────

def main():
    if not HAS_CRYPTOGRAPHY:
        print("[!] 'cryptography' library required: pip install cryptography")
        sys.exit(1)

    parser = argparse.ArgumentParser(description="AES/RSA Encryption Tool")
    sub    = parser.add_subparsers(dest="mode")

    # AES
    aes_p  = sub.add_parser("aes", help="AES-256-GCM encrypt/decrypt")
    aes_p.add_argument("action", choices=["encrypt", "decrypt"])
    aes_p.add_argument("--input",  required=True)
    aes_p.add_argument("--output", required=True)

    # RSA
    rsa_p  = sub.add_parser("rsa", help="RSA-2048 operations")
    rsa_p.add_argument("action", choices=["keygen", "encrypt", "decrypt"])
    rsa_p.add_argument("--keysize", type=int, default=2048)
    rsa_p.add_argument("--out-dir", default=".")
    rsa_p.add_argument("--pubkey")
    rsa_p.add_argument("--privkey")
    rsa_p.add_argument("--input")
    rsa_p.add_argument("--output")

    # Hash
    hash_p = sub.add_parser("hash", help="Hash a file or string")
    hash_p.add_argument("--algorithm", default="sha256",
                        choices=["md5","sha1","sha256","sha512"])
    hash_p.add_argument("--input", help="File path")
    hash_p.add_argument("--text",  help="Text string to hash")

    # Demo
    sub.add_parser("demo", help="Run built-in demo")

    args = parser.parse_args()

    if args.mode == "demo" or args.mode is None:
        demo(); return

    if args.mode == "aes":
        pwd = getpass.getpass("Password: ")
        with open(args.input, "rb") as f: data = f.read()
        if args.action == "encrypt":
            out = aes_encrypt(data, pwd)
            print(f"[+] Encrypted {len(data)}B → {len(out)}B")
        else:
            out = aes_decrypt(data, pwd)
            print(f"[+] Decrypted {len(data)}B → {len(out)}B")
        with open(args.output, "wb") as f: f.write(out)

    elif args.mode == "rsa":
        if args.action == "keygen":
            p, q = rsa_keygen(args.keysize, args.out_dir)
            print(f"[+] Keys saved: {p}, {q}")
        elif args.action == "encrypt":
            with open(args.input, "rb") as f: data = f.read()
            out = rsa_encrypt(data, args.pubkey)
            with open(args.output, "wb") as f: f.write(out)
            print(f"[+] Encrypted to {args.output}")
        elif args.action == "decrypt":
            with open(args.input, "rb") as f: data = f.read()
            out = rsa_decrypt(data, args.privkey)
            with open(args.output, "wb") as f: f.write(out)
            print(f"[+] Decrypted to {args.output}")

    elif args.mode == "hash":
        if args.text:
            print(f"  {args.algorithm.upper()}: {hash_text(args.text, args.algorithm)}")
        elif args.input:
            print(f"  {args.algorithm.upper()}: {hash_file(args.input, args.algorithm)}")


if __name__ == "__main__":
    main()
