"""Easy Mode: a plain-English, question-and-answer wizard for kpass.

No flags, no jargon like '--no-ambiguous' or '-l 16' - just short
questions in everyday language, with sensible defaults for anyone who
just presses Enter. This sits on top of the exact same engine used by
the flag-based CLI (generator.py / analyzer.py), so results are
identical - only the way you get there is friendlier.
"""

import getpass
import sys

from kpass.generator import (
    generate_passwords,
    generate_passphrase,
    generate_until_strong,
)
from kpass.analyzer import analyze_password, get_security_stages
from kpass.utils import colorize, human_time, strength_bar

DIVIDER = "-" * 60


def _ask(prompt: str, default: str = "") -> str:
    """Ask a free-text question. Pressing Enter keeps the default."""
    suffix = f" [{default}]" if default != "" else ""
    answer = input(f"{prompt}{suffix}: ").strip()
    return answer if answer else default


def _ask_yes_no(prompt: str, default: bool = True) -> bool:
    """Ask a yes/no question in plain English."""
    hint = "Y/n" if default else "y/N"
    while True:
        answer = input(f"{prompt} ({hint}): ").strip().lower()
        if not answer:
            return default
        if answer in ("y", "yes"):
            return True
        if answer in ("n", "no"):
            return False
        print("  Please answer 'y' or 'n'.")


def _ask_number(prompt: str, default: int, minimum: int = 1, maximum: int = 1000) -> int:
    while True:
        raw = input(f"{prompt} [{default}]: ").strip()
        if not raw:
            return default
        if raw.isdigit() and minimum <= int(raw) <= maximum:
            return int(raw)
        print(f"  Please enter a whole number between {minimum} and {maximum}.")


def _ask_choice(prompt: str, options, default_index: int = 0) -> str:
    print(prompt)
    for i, opt in enumerate(options, start=1):
        marker = " (default)" if i - 1 == default_index else ""
        print(f"  {i}) {opt}{marker}")
    while True:
        raw = input(f"Enter a number [1-{len(options)}], or press Enter for the default: ").strip()
        if not raw:
            return options[default_index]
        if raw.isdigit() and 1 <= int(raw) <= len(options):
            return options[int(raw) - 1]
        print(f"  Please enter a number between 1 and {len(options)}.")


def _friendly_strength_report(password: str, result: dict, stage_info: dict, reveal: bool):
    label = result["strength"]
    bar = strength_bar(result["strength_rank"])
    pct = stage_info["percentage"]

    print()
    print(DIVIDER)
    if reveal:
        print(f"Password checked : {password}")
    print(f"Overall rating   : {colorize(label, label)}  {bar}")
    print(f"Security score   : {colorize(f'{pct}% SECURE', label)} "
          f"({stage_info['cleared_count']}/{stage_info['total_stages']} checks passed)")
    print(f"Length           : {result['password_length']} characters")

    if result["findings"]:
        print("\nThings that make it weaker:")
        for f in result["findings"]:
            print(f"  - {f}")
    else:
        print("\nNo weaknesses found - nice and clean!")

    crack_items = list(result["crack_times"].items())
    slowest_attack = crack_items[0]
    fastest_attack = crack_items[-1]
    print("\nHow long would it take to guess?")
    print(f"  A patient online attacker : {human_time(slowest_attack[1])}")
    print(f"  A powerful offline attack : {human_time(fastest_attack[1])}")

    if "rockyou_check" in result:
        rc = result["rockyou_check"]
        if rc.get("checked"):
            if rc.get("found"):
                print(colorize(
                    "\nThis exact password has appeared in a real password-leak list. "
                    "Do not use it.", "Very Weak"))
            else:
                print(colorize(
                    "\nGood news: not found in the offline leak list checked.", "Strong"))
        else:
            print(f"\n(Leak-list check skipped: {rc.get('error')})")

    if "pwned_check" in result:
        pc = result["pwned_check"]
        if pc.get("checked"):
            if pc.get("pwned"):
                print(colorize(
                    f"\nThis password showed up in {pc['count']:,} real-world data "
                    "breaches online. Treat it as compromised and change it "
                    "anywhere you use it.", "Very Weak"))
            else:
                print(colorize(
                    "\nGood news: not found in any known online breach.", "Strong"))
        else:
            print(f"\n(Online breach check skipped: {pc.get('error')})")

    print(DIVIDER)


def _wizard_generate_password():
    print("\nLet's build you a strong, random password.\n")

    length = _ask_number("How many characters should it have? (16 or more is great)", default=16, minimum=4, maximum=128)
    use_symbols = _ask_yes_no("Include special symbols like @ # $ % ?", default=True)
    use_digits = _ask_yes_no("Include numbers?", default=True)
    exclude_ambiguous = _ask_yes_no(
        "Avoid confusing look-alike characters, like 0 (zero) vs O, or 1 vs l?",
        default=True,
    )
    count = _ask_number("How many different passwords do you want?", default=1, minimum=1, maximum=50)
    require_strong = _ask_yes_no("Should I guarantee it comes out rated 'Strong' or better?", default=True)
    show_analysis = _ask_yes_no("Show a full strength breakdown for each one?", default=True)

    gen_kwargs = dict(
        length=length,
        use_lower=True,
        use_upper=True,
        use_digits=use_digits,
        use_symbols=use_symbols,
        exclude_ambiguous=exclude_ambiguous,
    )

    print("\nHere you go:\n")
    for _ in range(count):
        if require_strong:
            pwd, result = generate_until_strong(min_label="Strong", **gen_kwargs)
        else:
            pwd = generate_passwords(count=1, **gen_kwargs)[0]
            result = analyze_password(pwd)
        print(f"  {pwd}")
        if show_analysis:
            stage_info = get_security_stages(pwd, result)
            _friendly_strength_report(pwd, result, stage_info, reveal=True)

    print("\nTip: store this somewhere safe, like a password manager - "
          "not in a plain text file or sticky note.")


def _wizard_generate_passphrase():
    print("\nLet's build you a passphrase - a string of random real words, "
          "which is often easier to remember and type than random characters.\n")

    words = _ask_number("How many words should it have? (5+ is recommended)", default=5, minimum=3, maximum=12)
    separator = _ask("What should separate the words? (a dash, a dot, a space...)", default="-")
    add_digit = _ask_yes_no("Add a random number at the end for extra strength?", default=True)
    count = _ask_number("How many passphrases do you want?", default=1, minimum=1, maximum=20)

    print("\nHere you go:\n")
    for _ in range(count):
        phrase = generate_passphrase(word_count=words, separator=separator, add_digit=add_digit)
        print(f"  {phrase}")

    print("\nTip: a passphrase like this is strong AND easier to remember than "
          "a random jumble of characters - great for a master password.")


def _wizard_check_password():
    print("\nLet's check how strong a password is.\n")
    print("Your password will not be shown on screen while you type it.")

    password = getpass.getpass("Type or paste the password to check: ")
    if not password:
        print("You didn't enter anything, so there's nothing to check.")
        return

    check_leaked_offline = _ask_yes_no(
        "\nCheck it against a big offline list of previously leaked passwords "
        "(rockyou.txt, no internet needed)?",
        default=True,
    )
    check_leaked_online = _ask_yes_no(
        "Also check it against real-world data breaches online (uses the internet, "
        "but your password itself is never sent anywhere)?",
        default=False,
    )
    reveal = _ask_yes_no("Show the password itself in the results (instead of hiding it)?", default=False)

    result = analyze_password(
        password,
        check_pwned_db=check_leaked_online,
        check_rockyou_db=check_leaked_offline,
    )
    stage_info = get_security_stages(password, result)
    _friendly_strength_report(password, result, stage_info, reveal=reveal)

    if _ask_yes_no("\nSave these results as a PDF report you can keep?", default=False):
        from kpass.report import generate_pdf_report
        filename = _ask("What should the PDF be called?", default="kpass_report.pdf")
        if not filename.lower().endswith(".pdf"):
            filename += ".pdf"
        out_path = generate_pdf_report(
            password, result, stage_info,
            output_path=filename,
            mask_password=not reveal,
        )
        print(f"Saved to: {out_path}")


def run_wizard():
    """Entry point for Easy Mode - a friendly menu loop."""
    print("\nWelcome to kpass Easy Mode!")
    print("Answer a few simple questions - no commands to remember.\n")

    while True:
        choice = _ask_choice(
            "What would you like to do?",
            [
                "Generate a strong random password",
                "Generate a memorable passphrase (random real words)",
                "Check how strong an existing password is",
                "Exit",
            ],
        )

        if choice.startswith("Generate a strong"):
            _wizard_generate_password()
        elif choice.startswith("Generate a memorable"):
            _wizard_generate_passphrase()
        elif choice.startswith("Check how strong"):
            _wizard_check_password()
        else:
            print("\nStay safe out there. Goodbye!")
            return

        if not _ask_yes_no("\nWould you like to do something else?", default=True):
            print("\nStay safe out there. Goodbye!")
            return
        print()


def maybe_launch_wizard():
    """Called when kpass is run with no arguments at all: show the guide,
    then offer to walk the user through Easy Mode interactively."""
    if not sys.stdin.isatty():
        # Being piped/scripted with no args - nothing sensible to prompt for.
        return
    try:
        if _ask_yes_no("Would you like a guided walkthrough instead (Easy Mode)?", default=True):
            run_wizard()
    except (EOFError, KeyboardInterrupt):
        print()
