"""ASCII banner and rich help guide shown when kpass is run standalone
or with --help / no arguments."""

from kpass import __version__
from kpass.utils import colorize

LOGO = r"""
   _              
  | | ____ __ ____ ___ 
  | |/ /  '_ \ / _` / __|
  |   <| |_) | (_| \__ \
  |_|\_\ .__/ \__,_|___/
       |_|              
"""

TAGLINE = "Advanced Password Generator & Strength Analyzer"


def print_banner():
    print(colorize(LOGO, "Strong"))
    print(f"  {TAGLINE}")
    print(f"  v{__version__}  |  Kali Linux Security Toolkit\n")


def print_guide():
    print_banner()
    guide = """
NEW: Don't want to remember commands? Just run:
  kpass easy

That starts a guided, plain-English wizard that asks simple questions
(no flags, no jargon) and walks you through generating or checking a
password step by step.

USAGE:
  kpass <command> [options]

COMMANDS:
  easy         Guided plain-English mode (recommended if you're new)
  generate     Generate strong passwords or passphrases
  analyze      Analyze password strength (entropy, patterns, leaks)

QUICK EXAMPLES:

  Generate a strong 16-char password:
    kpass generate -l 16

  Generate 5 passwords, no symbols:
    kpass generate -l 16 -n 5 --no-symbols

  Generate a 6-word passphrase:
    kpass generate --passphrase -w 6

  Keep generating until rated "Strong" or better, with full analysis:
    kpass generate -l 14 --min-strength strong --show-analysis

  Analyze a password (hidden prompt, not echoed):
    kpass analyze

  Full analysis: rockyou.txt + breach check + PDF report:
    kpass analyze --rockyou --pwned --pdf report.pdf "MyPassword123!"

  JSON output for scripting:
    kpass analyze --json "MyPassword123!"

MORE HELP:
  kpass generate --help
  kpass analyze --help

  Full docs: README.md in the project repo.
"""
    print(guide)