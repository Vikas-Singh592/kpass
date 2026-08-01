"""Password strength analysis: entropy estimation, pattern detection,
common-password / rockyou.txt matching, stage-based scoring, and
crack-time estimates."""

import hashlib
import math
import os
import re
import subprocess
import urllib.request
import urllib.error

from kpass.common_passwords import COMMON_PASSWORDS
from kpass.dictionary_words import DICTIONARY_WORDS

STRENGTH_ORDER = ["Very Weak", "Weak", "Moderate", "Strong", "Very Strong"]

DEFAULT_ROCKYOU_PATH = "/usr/share/wordlists/rockyou.txt"

KEYBOARD_ROWS = [
    "1234567890",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
]

# Common calendar-year range people tuck into passwords (birth years,
# graduation years, "this year" passwords, etc.)
YEAR_PATTERN = re.compile(r"(19\d{2}|20\d{2})")

# DDMMYYYY / MMDDYYYY / DD-MM-YYYY style full date patterns.
DATE_PATTERN = re.compile(
    r"(?:\d{1,2}[/\-.]?\d{1,2}[/\-.]?(?:19|20)\d{2})"
    r"|(?:(?:19|20)\d{2}[/\-.]?\d{1,2}[/\-.]?\d{1,2})"
)

LEET_MAP = {
    "4": "a", "@": "a",
    "3": "e",
    "1": "i", "!": "i",
    "0": "o",
    "5": "s", "$": "s",
    "7": "t",
    "8": "b",
    "9": "g",
}

ATTACK_PROFILES = {
    "Online (throttled, 100 guesses/sec)": 100,
    "Offline, slow hash e.g. bcrypt (10k guesses/sec)": 10_000,
    "Offline, fast hash / GPU farm (10B guesses/sec)": 10_000_000_000,
    "Offline, ASIC/state-level cluster (1T guesses/sec)": 1_000_000_000_000,
}


def _normalize_leet(password: str) -> str:
    normalized = password.lower()
    for leet, letter in LEET_MAP.items():
        normalized = normalized.replace(leet, letter)
    return normalized


def _has_sequential_chars(password: str, min_run=4) -> bool:
    lower = password.lower()
    for i in range(len(lower) - min_run + 1):
        chunk = lower[i:i + min_run]
        codes = [ord(c) for c in chunk]
        ascending = all(codes[j] + 1 == codes[j + 1] for j in range(len(codes) - 1))
        descending = all(codes[j] - 1 == codes[j + 1] for j in range(len(codes) - 1))
        if ascending or descending:
            return True
    return False


def _has_repeated_chars(password: str, min_run=4) -> bool:
    return bool(re.search(r"(.)\1{" + str(min_run - 1) + ",}", password))


def _has_keyboard_walk(password: str, min_run=4) -> bool:
    lower = password.lower()
    for row in KEYBOARD_ROWS:
        for i in range(len(row) - min_run + 1):
            chunk = row[i:i + min_run]
            if chunk in lower or chunk[::-1] in lower:
                return True
    return False


def _matches_common_password(password: str) -> bool:
    normalized = _normalize_leet(password)
    stripped = re.sub(r"[^a-z]", "", normalized)
    return normalized in COMMON_PASSWORDS or stripped in COMMON_PASSWORDS


def _contains_dictionary_word(password: str, min_len: int = 4):
    """Check whether the password is basically a plain English word with
    a few digits/symbols tacked on (e.g. 'Summer2024!'). Returns the
    matched word, or None."""
    normalized = _normalize_leet(password)
    letters_only = re.sub(r"[^a-z]", "", normalized)
    if len(letters_only) < min_len:
        return None
    for word in DICTIONARY_WORDS:
        if len(word) >= min_len and word in letters_only:
            return word
    return None


def _has_date_pattern(password: str) -> bool:
    """Detect embedded full dates (DDMMYYYY etc.) or bare 19xx/20xx years,
    both extremely common (and guessable) password ingredients."""
    return bool(DATE_PATTERN.search(password)) or bool(YEAR_PATTERN.search(password))


def check_rockyou(password: str, wordlist_path: str = DEFAULT_ROCKYOU_PATH) -> dict:
    """Check for an exact match in rockyou.txt (or any wordlist) using grep,
    fast enough to handle a 14M-line file without loading it into Python."""
    if not os.path.isfile(wordlist_path):
        return {"checked": False, "found": False,
                "error": f"Wordlist not found at {wordlist_path}"}

    try:
        result = subprocess.run(
            ["grep", "-xFq", "--", password, wordlist_path],
            capture_output=True,
            timeout=15,
        )
        found = result.returncode == 0
        return {"checked": True, "found": found, "error": None}
    except subprocess.TimeoutExpired:
        return {"checked": False, "found": False, "error": "grep timed out"}
    except FileNotFoundError:
        return {"checked": False, "found": False,
                "error": "grep not available on this system"}


def _detect_char_classes(password: str):
    return {
        "lower": bool(re.search(r"[a-z]", password)),
        "upper": bool(re.search(r"[A-Z]", password)),
        "digits": bool(re.search(r"\d", password)),
        "symbols": bool(re.search(r"[^a-zA-Z0-9]", password)),
    }


def _pool_size(classes: dict) -> int:
    size = 0
    if classes["lower"]:
        size += 26
    if classes["upper"]:
        size += 26
    if classes["digits"]:
        size += 10
    if classes["symbols"]:
        size += 33
    return max(size, 1)


def calculate_entropy(password: str) -> float:
    classes = _detect_char_classes(password)
    pool = _pool_size(classes)
    return len(password) * math.log2(pool)


def _strength_label(effective_bits: float) -> str:
    if effective_bits < 28:
        return "Very Weak"
    if effective_bits < 36:
        return "Weak"
    if effective_bits < 60:
        return "Moderate"
    if effective_bits < 100:
        return "Strong"
    return "Very Strong"


def estimate_crack_times(effective_bits: float) -> dict:
    guesses = 2 ** effective_bits
    avg_guesses = guesses / 2
    return {profile: avg_guesses / speed for profile, speed in ATTACK_PROFILES.items()}


def check_pwned(password: str) -> dict:
    """k-anonymity breach check via HaveIBeenPwned. Only the first 5 chars
    of the SHA-1 hash are sent — the password itself never leaves the machine."""
    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    url = f"https://api.pwnedpasswords.com/range/{prefix}"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "kpass-cli"})
        with urllib.request.urlopen(req, timeout=8) as resp:
            body = resp.read().decode("utf-8")
    except (urllib.error.URLError, TimeoutError) as e:
        return {"checked": False, "error": str(e)}

    for line in body.splitlines():
        hash_suffix, count = line.split(":")
        if hash_suffix == suffix:
            return {"checked": True, "pwned": True, "count": int(count)}
    return {"checked": True, "pwned": False, "count": 0}


def analyze_password(password: str, check_pwned_db=False,
                      check_rockyou_db=False,
                      rockyou_path: str = DEFAULT_ROCKYOU_PATH) -> dict:
    if not password:
        raise ValueError("Password cannot be empty.")

    classes = _detect_char_classes(password)
    base_bits = calculate_entropy(password)

    findings = []
    penalty_factor = 1.0

    is_common = _matches_common_password(password)
    if is_common:
        findings.append("Matches a known common password (even after leetspeak normalization).")
        penalty_factor *= 0.15

    rockyou_result = None
    if check_rockyou_db:
        rockyou_result = check_rockyou(password, rockyou_path)
        if rockyou_result.get("found"):
            findings.append("Found in rockyou.txt — this password has leaked before.")
            penalty_factor *= 0.1

    # Run the pwned check BEFORE computing the final strength label, so a
    # real-world breach actually tanks the score instead of just being a
    # side-note warning under an otherwise "Strong" rating.
    pwned_result = None
    if check_pwned_db:
        pwned_result = check_pwned(password)
        if pwned_result.get("pwned"):
            findings.append(
                f"Found in {pwned_result['count']:,} real-world breaches (HaveIBeenPwned) "
                "— treat as compromised regardless of entropy."
            )
            penalty_factor *= 0.05

    if _has_sequential_chars(password):
        findings.append("Contains a sequential character run (e.g. 'abcd', '4321').")
        penalty_factor *= 0.7
    if _has_keyboard_walk(password):
        findings.append("Contains a keyboard-walk pattern (e.g. 'qwerty', 'asdf').")
        penalty_factor *= 0.7
    if _has_repeated_chars(password):
        findings.append("Contains a long run of a repeated character (e.g. 'aaaa').")
        penalty_factor *= 0.75
    if len(password) < 8:
        findings.append("Shorter than 8 characters — vulnerable to brute force.")
        penalty_factor *= 0.6

    dict_word = None if is_common else _contains_dictionary_word(password)
    if dict_word:
        findings.append(
            f"Built around a plain dictionary word ('{dict_word}') with extra "
            "characters — easier to guess than random text."
        )
        penalty_factor *= 0.65

    has_date = _has_date_pattern(password)
    if has_date:
        findings.append(
            "Contains what looks like a date or year (e.g. a birth year) — "
            "a very common and guessable pattern."
        )
        penalty_factor *= 0.8

    missing_classes = [name for name, present in classes.items() if not present]
    if missing_classes:
        findings.append(f"Missing character classes: {', '.join(missing_classes)}.")

    effective_bits = base_bits * penalty_factor
    label = _strength_label(effective_bits)
    crack_times = estimate_crack_times(effective_bits)

    result = {
        "password_length": len(password),
        "char_classes": classes,
        "base_entropy_bits": round(base_bits, 1),
        "effective_entropy_bits": round(effective_bits, 1),
        "strength": label,
        "strength_rank": STRENGTH_ORDER.index(label),
        "findings": findings,
        "crack_times": crack_times,
        "is_common_password": is_common,
        "has_dictionary_word": bool(dict_word),
        "has_date_pattern": has_date,
    }

    if rockyou_result is not None:
        result["rockyou_check"] = rockyou_result

    if pwned_result is not None:
        result["pwned_check"] = pwned_result

    return result

def get_security_stages(password: str, result: dict) -> dict:
    """Build a list of pass/fail 'stages', game-style, plus an overall
    percentage score. Optional stages (rockyou/pwned) only appear if
    those checks were actually run."""
    classes = result["char_classes"]
    stages = [
        {"name": "Length >= 8 characters", "cleared": result["password_length"] >= 8},
        {"name": "Length >= 12 characters (recommended)", "cleared": result["password_length"] >= 12},
        {"name": "Length >= 16 characters (excellent)", "cleared": result["password_length"] >= 16},
        {"name": "Length >= 20 characters (outstanding)", "cleared": result["password_length"] >= 20},
        {"name": "Contains lowercase letters", "cleared": classes["lower"]},
        {"name": "Contains uppercase letters", "cleared": classes["upper"]},
        {"name": "Contains digits", "cleared": classes["digits"]},
        {"name": "Contains symbols", "cleared": classes["symbols"]},
        {"name": "No sequential characters (abcd, 1234)", "cleared": not _has_sequential_chars(password)},
        {"name": "No keyboard-walk patterns (qwerty, asdf)", "cleared": not _has_keyboard_walk(password)},
        {"name": "No repeated character runs (aaaa)", "cleared": not _has_repeated_chars(password)},
        {"name": "Not a common/leetspeak password", "cleared": not result["is_common_password"]},
        {"name": "Not built around a plain dictionary word", "cleared": not result.get("has_dictionary_word")},
        {"name": "No embedded date or year (e.g. birth year)", "cleared": not result.get("has_date_pattern")},
        {"name": "Entropy >= 60 bits (resists offline attacks)", "cleared": result["effective_entropy_bits"] >= 60},
        {"name": "Entropy >= 100 bits (resists GPU/cluster attacks)", "cleared": result["effective_entropy_bits"] >= 100},
        {"name": "Entropy >= 128 bits (resists nation-state clusters)", "cleared": result["effective_entropy_bits"] >= 128},
    ]

    if "rockyou_check" in result:
        rc = result["rockyou_check"]
        if rc.get("checked"):
            stages.append({"name": "Not found in rockyou.txt leak database",
                            "cleared": not rc.get("found")})

    if "pwned_check" in result:
        pc = result["pwned_check"]
        if pc.get("checked"):
            stages.append({"name": "Not found in HaveIBeenPwned breach database",
                            "cleared": not pc.get("pwned")})

    total = len(stages)
    cleared_count = sum(1 for s in stages if s["cleared"])
    percentage = round((cleared_count / total) * 100, 1) if total else 0.0

    return {
        "stages": stages,
        "cleared_count": cleared_count,
        "total_stages": total,
        "percentage": percentage,
    }