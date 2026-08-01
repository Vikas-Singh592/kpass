"""Cryptographically secure password and passphrase generation."""

import secrets
import string

AMBIGUOUS_CHARS = "0O1lI|`'\""

LOWER = string.ascii_lowercase
UPPER = string.ascii_uppercase
DIGITS = string.digits
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.<>?/~"


def build_charset(use_lower=True, use_upper=True, use_digits=True,
                   use_symbols=True, exclude_ambiguous=False,
                   custom_chars=None) -> str:
    if custom_chars:
        charset = custom_chars
    else:
        charset = ""
        if use_lower:
            charset += LOWER
        if use_upper:
            charset += UPPER
        if use_digits:
            charset += DIGITS
        if use_symbols:
            charset += SYMBOLS

    if exclude_ambiguous:
        charset = "".join(c for c in charset if c not in AMBIGUOUS_CHARS)

    if not charset:
        raise ValueError("Character set is empty — enable at least one character class.")

    return charset


def generate_password(length=16, use_lower=True, use_upper=True,
                       use_digits=True, use_symbols=True,
                       exclude_ambiguous=False, custom_chars=None) -> str:
    """Generate a single password using a CSPRNG (secrets module).

    Guarantees at least one character from each *enabled* class when
    possible, then fills the rest randomly and shuffles.
    """
    if length < 1:
        raise ValueError("Length must be at least 1.")

    charset = build_charset(use_lower, use_upper, use_digits, use_symbols,
                             exclude_ambiguous, custom_chars)

    required = []
    if not custom_chars:
        classes = []
        if use_lower:
            classes.append([c for c in LOWER if not exclude_ambiguous or c not in AMBIGUOUS_CHARS])
        if use_upper:
            classes.append([c for c in UPPER if not exclude_ambiguous or c not in AMBIGUOUS_CHARS])
        if use_digits:
            classes.append([c for c in DIGITS if not exclude_ambiguous or c not in AMBIGUOUS_CHARS])
        if use_symbols:
            classes.append([c for c in SYMBOLS if not exclude_ambiguous or c not in AMBIGUOUS_CHARS])

        for cls in classes:
            if cls and len(required) < length:
                required.append(secrets.choice(cls))

    remaining = length - len(required)
    body = [secrets.choice(charset) for _ in range(remaining)]

    result = required + body
    for i in range(len(result) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        result[i], result[j] = result[j], result[i]

    return "".join(result)


def generate_passwords(count=1, **kwargs):
    return [generate_password(**kwargs) for _ in range(count)]


def generate_passphrase(word_count=5, separator="-", capitalize_random=True,
                         add_digit=True, add_symbol=False) -> str:
    """Generate a diceware-style passphrase from the built-in word list."""
    from kpass.wordlist import WORDLIST

    if word_count < 2:
        raise ValueError("word_count must be at least 2 for adequate entropy.")

    words = [secrets.choice(WORDLIST) for _ in range(word_count)]

    if capitalize_random:
        idx = secrets.randbelow(len(words))
        words[idx] = words[idx].capitalize()

    phrase = separator.join(words)

    if add_digit:
        phrase += str(secrets.randbelow(100))

    if add_symbol:
        phrase += secrets.choice(SYMBOLS)

    return phrase


def generate_until_strong(min_label="Strong", **gen_kwargs):
    """Repeatedly generate passwords until the analyzer rates it at or
    above min_label. Safety-capped at 200 attempts."""
    from kpass.analyzer import analyze_password, STRENGTH_ORDER

    target_rank = STRENGTH_ORDER.index(min_label)

    pwd = None
    result = None
    for _ in range(200):
        pwd = generate_password(**gen_kwargs)
        result = analyze_password(pwd)
        if STRENGTH_ORDER.index(result["strength"]) >= target_rank:
            return pwd, result

    return pwd, result