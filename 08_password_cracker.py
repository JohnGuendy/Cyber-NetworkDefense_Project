#!/usr/bin/env python3
"""
08_password_cracker.py
Password Hashing & Cracking Tool — Dictionary + Brute-Force Attacks.
Demonstrates why weak passwords and unsalted hashes are dangerous.

Supported algorithms: MD5, SHA-1, SHA-256, SHA-512, bcrypt (if available)

Usage:
  python3 08_password_cracker.py hash   --password "letmein" --algorithm sha256
  python3 08_password_cracker.py crack  --hash <hexhash> --algorithm sha256 --mode dict
  python3 08_password_cracker.py crack  --hash <hexhash> --algorithm md5    --mode brute --max-len 5
  python3 08_password_cracker.py demo
"""

import hashlib
import itertools
import string
import time
import argparse
import sys
from datetime import datetime

# ─── Hashing ──────────────────────────────────────────────────────────────────

ALGORITHMS = {
    "md5":    lambda p: hashlib.md5(p.encode()).hexdigest(),
    "sha1":   lambda p: hashlib.sha1(p.encode()).hexdigest(),
    "sha256": lambda p: hashlib.sha256(p.encode()).hexdigest(),
    "sha512": lambda p: hashlib.sha512(p.encode()).hexdigest(),
}


def hash_password(password: str, algorithm: str) -> str:
    fn = ALGORITHMS.get(algorithm.lower())
    if not fn:
        raise ValueError(f"Unknown algorithm: {algorithm}. Choose from {list(ALGORITHMS)}")
    return fn(password)


# ─── Built-in Wordlist (rockyou top-50 subset) ───────────────────────────────

BUILTIN_WORDLIST = [
    "123456", "password", "123456789", "12345678", "12345",
    "1234567", "1234567890", "qwerty", "abc123", "111111",
    "password1", "iloveyou", "adobe123", "123123", "sunshine",
    "1234", "princess", "letmein", "dragon", "passw0rd",
    "master", "hello", "freedom", "whatever", "qazwsx",
    "trustno1", "654321", "jordan23", "harley", "password2",
    "ranger", "shadow", "superman", "michael", "batman",
    "zxcvbn", "monkey", "mustang", "access", "service",
    "hockey", "computer", "hunter2", "secret", "pass",
    "admin", "root", "test", "guest", "login",
    # Leet variants
    "p@ssw0rd", "P@ssword1", "P@$$w0rd", "passw0rd!",
    "letmein1", "welcome1", "qwerty123", "abc1234",
]


# ─── Dictionary Attack ────────────────────────────────────────────────────────

def dictionary_attack(target_hash: str, algorithm: str,
                      wordlist: list[str] | None = None,
                      wordlist_file: str | None = None) -> tuple[str | None, int, float]:
    """
    Try each word in the wordlist against the target hash.
    Returns (cracked_password or None, attempts, elapsed_seconds).
    """
    if not wordlist:
        wordlist = BUILTIN_WORDLIST
    if wordlist_file:
        try:
            with open(wordlist_file, "r", errors="replace") as f:
                wordlist = [line.strip() for line in f if line.strip()]
        except FileNotFoundError:
            print(f"[!] Wordlist file not found: {wordlist_file}")

    hash_fn = ALGORITHMS.get(algorithm.lower())
    if not hash_fn:
        raise ValueError(f"Unknown algorithm: {algorithm}")

    target = target_hash.lower().strip()
    attempts = 0
    start = time.perf_counter()

    print(f"[*] Dictionary attack — {len(wordlist)} words, algorithm: {algorithm.upper()}")

    for word in wordlist:
        attempts += 1
        if hash_fn(word) == target:
            elapsed = time.perf_counter() - start
            return word, attempts, elapsed
        # Try common transformations
        for variant in [word.capitalize(), word.upper(),
                        word + "1", word + "123", word + "!",
                        word + "2024", "1" + word]:
            attempts += 1
            if hash_fn(variant) == target:
                elapsed = time.perf_counter() - start
                return variant, attempts, elapsed

    elapsed = time.perf_counter() - start
    return None, attempts, elapsed


# ─── Brute-Force Attack ───────────────────────────────────────────────────────

def brute_force_attack(target_hash: str, algorithm: str,
                       charset: str = None, max_len: int = 6,
                       max_attempts: int = 5_000_000) -> tuple[str | None, int, float]:
    """
    Exhaustively try all character combinations up to max_len.
    Returns (cracked or None, attempts, elapsed_seconds).
    """
    if not charset:
        charset = string.ascii_lowercase + string.digits
    hash_fn = ALGORITHMS.get(algorithm.lower())
    target  = target_hash.lower().strip()
    attempts = 0
    start    = time.perf_counter()

    print(f"[*] Brute-force attack — charset size: {len(charset)}, "
          f"max length: {max_len}, max attempts: {max_attempts:,}")

    for length in range(1, max_len + 1):
        total_this_length = len(charset) ** length
        print(f"  [*] Trying length {length} ({total_this_length:,} combinations)...")
        for combo in itertools.product(charset, repeat=length):
            candidate = "".join(combo)
            attempts += 1
            if hash_fn(candidate) == target:
                elapsed = time.perf_counter() - start
                return candidate, attempts, elapsed
            if attempts >= max_attempts:
                elapsed = time.perf_counter() - start
                return None, attempts, elapsed

    elapsed = time.perf_counter() - start
    return None, attempts, elapsed


# ─── Reporting ────────────────────────────────────────────────────────────────

def print_result(password: str | None, attempts: int, elapsed: float,
                 mode: str) -> None:
    rate = attempts / max(elapsed, 0.0001)
    print(f"\n{'='*55}")
    if password:
        print(f"  ✓ PASSWORD CRACKED!")
        print(f"  Password : {password}")
    else:
        print(f"  ✗ Password not found in search space")
    print(f"  Mode     : {mode}")
    print(f"  Attempts : {attempts:,}")
    print(f"  Time     : {elapsed:.3f}s")
    print(f"  Rate     : {rate:,.0f} hashes/sec")
    print(f"{'='*55}\n")


# ─── Demo ─────────────────────────────────────────────────────────────────────

def demo() -> None:
    print("\n" + "="*60)
    print("  PASSWORD HASHING & CRACKING DEMO")
    print("="*60 + "\n")

    test_cases = [
        ("letmein",  "md5"),
        ("shadow",   "sha256"),
        ("abc",      "sha1"),   # Short enough for brute-force
    ]

    for password, algo in test_cases:
        h = hash_password(password, algo)
        print(f"[+] Target password : '{password}'")
        print(f"    Algorithm       : {algo.upper()}")
        print(f"    Hash            : {h}")

        # Dictionary attack
        cracked, attempts, elapsed = dictionary_attack(h, algo)
        if cracked:
            print(f"    Dict Attack     : CRACKED in {attempts:,} attempts ({elapsed:.4f}s)")
        else:
            # Brute force as fallback
            cracked, attempts, elapsed = brute_force_attack(
                h, algo, max_len=4, max_attempts=500_000)
            if cracked:
                print(f"    Brute Force     : CRACKED in {attempts:,} attempts ({elapsed:.4f}s)")
            else:
                print(f"    Result          : Not found in search space")
        print()

    print("[!] LESSON: Weak/common passwords are cracked in milliseconds.")
    print("[!] Use bcrypt/scrypt/Argon2 with salts for password storage.\n")


# ─── CLI ──────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="Password Hashing & Cracking Tool")
    sub = parser.add_subparsers(dest="cmd")

    # Hash command
    h_p = sub.add_parser("hash", help="Hash a password")
    h_p.add_argument("--password", required=True)
    h_p.add_argument("--algorithm", default="sha256",
                     choices=list(ALGORITHMS))

    # Crack command
    c_p = sub.add_parser("crack", help="Attempt to crack a hash")
    c_p.add_argument("--hash", required=True, dest="target_hash")
    c_p.add_argument("--algorithm", default="sha256", choices=list(ALGORITHMS))
    c_p.add_argument("--mode", choices=["dict", "brute", "both"], default="dict")
    c_p.add_argument("--wordlist", help="Path to wordlist file")
    c_p.add_argument("--max-len", type=int, default=6, help="Max brute-force length")
    c_p.add_argument("--charset", default="loweralpha+digits",
                     choices=["loweralpha", "loweralpha+digits", "all"],
                     help="Brute-force character set")

    sub.add_parser("demo", help="Run built-in demo")

    args = parser.parse_args()

    if args.cmd == "demo" or args.cmd is None:
        demo(); return

    if args.cmd == "hash":
        h = hash_password(args.password, args.algorithm)
        print(f"{args.algorithm.upper()}({args.password}) = {h}")

    elif args.cmd == "crack":
        charset_map = {
            "loweralpha":       string.ascii_lowercase,
            "loweralpha+digits": string.ascii_lowercase + string.digits,
            "all": string.ascii_letters + string.digits + string.punctuation,
        }
        charset = charset_map.get(args.charset, string.ascii_lowercase + string.digits)

        if args.mode in ("dict", "both"):
            cracked, attempts, elapsed = dictionary_attack(
                args.target_hash, args.algorithm, wordlist_file=args.wordlist)
            print_result(cracked, attempts, elapsed, "Dictionary")
            if cracked:
                sys.exit(0)

        if args.mode in ("brute", "both"):
            cracked, attempts, elapsed = brute_force_attack(
                args.target_hash, args.algorithm, charset=charset, max_len=args.max_len)
            print_result(cracked, attempts, elapsed, "Brute-Force")


if __name__ == "__main__":
    main()
