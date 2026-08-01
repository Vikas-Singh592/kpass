"""kpass command-line interface."""

import argparse
import getpass
import json
import sys

from kpass import __version__
from kpass.generator import (
    generate_password,
    generate_passwords,
    generate_passphrase,
    generate_until_strong,
)
from kpass.analyzer import (
    analyze_password,
    get_security_stages,
    STRENGTH_ORDER,
    DEFAULT_ROCKYOU_PATH,
)
from kpass.utils import colorize, human_time, strength_bar


def _print_stages(stage_info: dict):
    print("\nSecurity Stages:")
    for i, stage in enumerate(stage_info["stages"], start=1):
        if stage["cleared"]:
            tag = colorize("[CLEARED]", "Strong")
        else:
            tag = colorize("[FAILED] ", "Very Weak")
        print(f"  {tag} Stage {i}: {stage['name']}")

    pct = stage_info["percentage"]
    if pct >= 90:
        pct_label = "Very Strong"
    elif pct >= 70:
        pct_label = "Strong"
    elif pct >= 45:
        pct_label = "Moderate"
    elif pct >= 25:
        pct_label = "Weak"
    else:
        pct_label = "Very Weak"

    print(f"\nOverall Security Score: "
          f"{colorize(f'{pct}% SECURE', pct_label)} "
          f"({stage_info['cleared_count']}/{stage_info['total_stages']} stages cleared)")


def _print_analysis(password: str, result: dict, stage_info: dict, show_password=True):
    label = result["strength"]
    bar = strength_bar(result["strength_rank"])

    print()
    if show_password:
        print(f"Password : {password}")
    print(f"Length   : {result['password_length']}")
    print(f"Strength : {colorize(label, label)} {bar}")
    print(f"Entropy  : {result['base_entropy_bits']} bits (raw) "
          f"-> {result['effective_entropy_bits']} bits (after pattern penalties)")

    classes = result["char_classes"]
    present = [name for name, ok in classes.items() if ok]
    print(f"Classes  : {', '.join(present) if present else 'none'}")

    if result["findings"]:
        print("\nFindings:")
        for f in result["findings"]:
            print(f"  - {f}")
    else:
        print("\nFindings: none detected. Looks clean.")

    print("\nEstimated crack time:")
    for profile, seconds in result["crack_times"].items():
        print(f"  {profile:<48} {human_time(seconds)}")

    if "rockyou_check" in result:
        rc = result["rockyou_check"]
        print()
        if not rc.get("checked"):
            print(f"rockyou.txt check: skipped ({rc.get('error')})")
        elif rc.get("found"):
            print(colorize("rockyou.txt check: FOUND — this password has leaked before.", "Very Weak"))
        else:
            print(colorize("rockyou.txt check: not found.", "Strong"))

    if "pwned_check" in result:
        pc = result["pwned_check"]
        print()
        if not pc.get("checked"):
            print(f"Pwned check: could not reach API ({pc.get('error')})")
        elif pc.get("pwned"):
            print(colorize(
                f"Pwned check: FOUND in {pc['count']:,} known breaches. Do not use this password.",
                "Very Weak"))
        else:
            print(colorize("Pwned check: not found in known breaches.", "Strong"))

    _print_stages(stage_info)
    print()


def cmd_generate(args):
    if args.passphrase:
        results = [
            generate_passphrase(word_count=args.words, separator=args.separator)
            for _ in range(args.count)
        ]
        for pwd in results:
            print(pwd)
        return

    gen_kwargs = dict(
        length=args.length,
        use_lower=not args.no_lower,
        use_upper=not args.no_upper,
        use_digits=not args.no_digits,
        use_symbols=not args.no_symbols,
        exclude_ambiguous=args.no_ambiguous,
        custom_chars=args.charset,
    )

    if args.min_strength:
        for _ in range(args.count):
            pwd, result = generate_until_strong(min_label=args.min_strength, **gen_kwargs)
            print(pwd)
            if args.show_analysis:
                stage_info = get_security_stages(pwd, result)
                _print_analysis(pwd, result, stage_info)
        return

    passwords = generate_passwords(count=args.count, **gen_kwargs)
    for pwd in passwords:
        print(pwd)
        if args.show_analysis:
            result = analyze_password(pwd)
            stage_info = get_security_stages(pwd, result)
            _print_analysis(pwd, result, stage_info)


def cmd_analyze(args):
    if args.password:
        password = args.password
    elif not sys.stdin.isatty():
        password = sys.stdin.readline().rstrip("\n")
    else:
        password = getpass.getpass("Enter password to analyze (hidden): ")

    if not password:
        print("No password provided.", file=sys.stderr)
        sys.exit(1)

    result = analyze_password(
        password,
        check_pwned_db=args.pwned,
        check_rockyou_db=args.rockyou,
        rockyou_path=args.wordlist,
    )
    stage_info = get_security_stages(password, result)

    if args.json:
        output = dict(result)
        output["security_stages"] = stage_info
        print(json.dumps(output, indent=2))
    else:
        _print_analysis(password, result, stage_info, show_password=args.show_password)

    if args.pdf:
        from kpass.report import generate_pdf_report
        out_path = generate_pdf_report(
            password, result, stage_info,
            output_path=args.pdf,
            mask_password=not args.show_password,
        )
        print(f"PDF report saved to: {out_path}")


def build_parser():
    parser = argparse.ArgumentParser(
        prog="kpass",
        description="Advanced password generator and strength analyzer.",
    )
    parser.add_argument("-v", "--version", action="version", version=f"kpass {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)

    g = sub.add_parser("generate", help="Generate strong passwords or passphrases.")
    g.add_argument("-l", "--length", type=int, default=16, help="Password length (default: 16)")
    g.add_argument("-n", "--count", type=int, default=1, help="Number of passwords to generate")
    g.add_argument("--no-lower", action="store_true", help="Exclude lowercase letters")
    g.add_argument("--no-upper", action="store_true", help="Exclude uppercase letters")
    g.add_argument("--no-digits", action="store_true", help="Exclude digits")
    g.add_argument("--no-symbols", action="store_true", help="Exclude symbols")
    g.add_argument("--no-ambiguous", action="store_true",
                   help="Exclude ambiguous characters (0,O,1,l,I, etc.)")
    g.add_argument("--charset", type=str, default=None,
                   help="Use a fully custom character set instead of the built-in classes")
    g.add_argument("--passphrase", action="store_true", help="Generate a passphrase instead")
    g.add_argument("-w", "--words", type=int, default=5, help="Words in passphrase (default: 5)")
    g.add_argument("--separator", type=str, default="-", help="Passphrase word separator")
    g.add_argument("--min-strength", choices=STRENGTH_ORDER, default=None,
                   help="Regenerate until the analyzer rates the password at or above this level")
    g.add_argument("--show-analysis", action="store_true",
                   help="Print a full strength analysis + stages under each generated password")
    g.set_defaults(func=cmd_generate)

    a = sub.add_parser("analyze", help="Analyze password strength.")
    a.add_argument("password", nargs="?", default=None,
                   help="Password to analyze (omit to be prompted securely)")
    a.add_argument("--json", action="store_true", help="Output results as JSON")
    a.add_argument("--pwned", action="store_true",
                   help="Check password against known breaches via k-anonymity API (needs internet)")
    a.add_argument("--rockyou", action="store_true",
                   help="Check password against rockyou.txt (or --wordlist path)")
    a.add_argument("--wordlist", type=str, default=DEFAULT_ROCKYOU_PATH,
                   help=f"Path to wordlist for --rockyou (default: {DEFAULT_ROCKYOU_PATH})")
    a.add_argument("--show-password", action="store_true", default=False,
                   help="Echo the analyzed password back in output/PDF (off by default for safety)")
    a.add_argument("--pdf", type=str, nargs="?", const="kpass_report.pdf", default=None,
                   help="Save a full PDF report (default filename: kpass_report.pdf)")
    a.set_defaults(func=cmd_analyze)

    e = sub.add_parser(
        "easy",
        help="Guided plain-English mode — answer simple questions, no flags needed.",
    )
    e.set_defaults(func=cmd_easy)

    return parser


def cmd_easy(args):
    from kpass.interactive import run_wizard
    try:
        run_wizard()
    except (KeyboardInterrupt, EOFError):
        print("\nGoodbye — stay secure!")


def main():
    import sys
    from kpass.banner import print_banner, print_guide

    # No arguments at all -> show logo + guide, then offer the guided wizard
    if len(sys.argv) == 1:
        print_guide()
        try:
            answer = input("New here? Type 'y' to start the guided Easy Mode "
                            "(plain-English questions, no flags needed) [y/N]: ").strip().lower()
        except (KeyboardInterrupt, EOFError):
            print()
            sys.exit(0)
        if answer in ("y", "yes"):
            from kpass.interactive import run_wizard
            try:
                run_wizard()
            except (KeyboardInterrupt, EOFError):
                print("\nGoodbye — stay secure!")
        sys.exit(0)

    # kpass --help / -h -> show logo first, then argparse's own help
    if sys.argv[1] in ("-h", "--help"):
        print_banner()

    parser = build_parser()
    args = parser.parse_args()

    # Show a small banner before normal command output too (skip for --json,
    # so scripted/automated output stays clean and parseable)
    if not getattr(args, "json", False):
        print_banner()

    args.func(args)


if __name__ == "__main__":
    main()