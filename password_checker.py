"""Password strength checker and random password generator (command line).

Usage:
    python password_checker.py check            # asks for a password (hidden input)
    python password_checker.py generate [LEN]   # prints a random password, default 16 characters
    python password_checker.py selftest         # runs the built-in tests

Nothing is stored, logged or sent anywhere.
"""
import getpass
import math
import secrets
import string
import sys

COMMON = {"password", "123456", "12345678", "qwerty", "abc123", "letmein", "welcome",
          "admin", "iloveyou", "monkey", "dragon", "111111", "password1", "123456789"}


def pool_size(password):
    """Number of possible characters implied by the kinds of characters used."""
    size = 0
    if any(c.islower() for c in password):
        size += 26
    if any(c.isupper() for c in password):
        size += 26
    if any(c.isdigit() for c in password):
        size += 10
    if any(c in string.punctuation for c in password):
        size += len(string.punctuation)
    return size


def entropy_bits(password):
    """Rough entropy estimate: length * log2(pool size)."""
    size = pool_size(password)
    return len(password) * math.log2(size) if size else 0.0


def check(password):
    """Return (label, score, advice) for a password. Score is 0-4."""
    advice = []
    if password.lower() in COMMON:
        return "Very weak", 0, ["This is one of the most common passwords. Choose something else."]
    if len(password) < 12:
        advice.append("Use at least 12 characters.")
    if not any(c.islower() for c in password):
        advice.append("Add lowercase letters.")
    if not any(c.isupper() for c in password):
        advice.append("Add uppercase letters.")
    if not any(c.isdigit() for c in password):
        advice.append("Add digits.")
    if not any(c in string.punctuation for c in password):
        advice.append("Add symbols such as ! or #.")
    if len(set(password)) <= len(password) // 2:
        advice.append("Avoid repeating the same characters.")
    bits = entropy_bits(password)
    score = 0 if bits < 28 else 1 if bits < 40 else 2 if bits < 60 else 3 if bits < 80 else 4
    if advice and score == 4:
        score = 3
    labels = ["Very weak", "Weak", "Fair", "Strong", "Very strong"]
    return labels[score], score, advice


def generate(length=16):
    """Random password using the secrets module, with at least one of each kind."""
    if length < 8:
        raise ValueError("Length must be at least 8")
    kinds = [string.ascii_lowercase, string.ascii_uppercase, string.digits, string.punctuation]
    chars = [secrets.choice(k) for k in kinds]
    everything = "".join(kinds)
    chars += [secrets.choice(everything) for _ in range(length - len(chars))]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def selftest():
    assert check("password")[1] == 0
    assert check("abc")[1] <= 1
    assert check("Tr0ub4dor&3-horse-Battery")[1] >= 3
    for _ in range(100):
        p = generate(12)
        assert len(p) == 12
        assert any(c.islower() for c in p) and any(c.isupper() for c in p)
        assert any(c.isdigit() for c in p) and any(c in string.punctuation for c in p)
    try:
        generate(4)
    except ValueError:
        pass
    else:
        raise AssertionError("short length should fail")
    print("All password checker tests passed.")


def main(argv):
    command = argv[1] if len(argv) > 1 else "check"
    if command == "check":
        label, score, advice = check(getpass.getpass("Password to check: "))
        print(f"Strength: {label} ({score}/4)")
        for tip in advice:
            print(" -", tip)
    elif command == "generate":
        print(generate(int(argv[2]) if len(argv) > 2 else 16))
    elif command == "selftest":
        selftest()
    else:
        print(__doc__)


if __name__ == "__main__":
    main(sys.argv)
