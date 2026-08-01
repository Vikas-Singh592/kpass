# kpass — Advanced Password Generator & Strength Analyzer
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
`kpass` is a CLI security tool for generating cryptographically strong
passwords/passphrases and analyzing password strength using entropy
calculation, pattern detection, rockyou.txt leak checking, a gamified
"security stages" breakdown, and PDF reporting.

## New: Easy Mode

Don't want to remember flags like `-l`, `-n`, `--no-symbols`? Just run:

```bash
kpass easy
```

This starts a guided, plain-English wizard. It asks simple questions
("Include symbols?", "How many characters?") one at a time, with sensible
defaults you can accept just by pressing Enter, and explains results in
everyday language instead of jargon. Running `kpass` with no arguments at
all will also offer to launch it.

## Features

- **Easy Mode wizard** — plain-English, guided prompts for people who don't
  want to learn command-line flags. No functionality lost — everything the
  flag-based commands can do, Easy Mode can walk you through.
- **Secure generation** — uses Python's `secrets` module (CSPRNG), not `random`.
- **Custom character sets** — toggle upper/lower/digits/symbols, exclude ambiguous chars (`0O1lI|`).
- **Passphrase mode** — diceware-style multi-word passphrases, now drawing
  from an ~900-word built-in list (up from ~225) for meaningfully higher
  entropy per word.
- **Strength analyzer** — entropy scoring + pattern detection: sequences,
  keyboard walks, repeated runs, common/leetspeak password matches, plain
  dictionary words with digits tacked on (e.g. `Summer2024!`), and embedded
  dates/years (e.g. birth years).
- **Bigger built-in common-password list** — several hundred curated,
  widely-leaked passwords checked instantly, no external file needed.
- **rockyou.txt check** — exact-match check against Kali's built-in leaked
  password list.
- **HaveIBeenPwned check** — k-anonymity breach check (only 5 hash chars sent,
  password never leaves your machine).
- **Gamified "Security Stages"** — now 17 checks (added 20+ length, 128-bit
  entropy tier, dictionary-word, and date-pattern stages), shown as
  CLEARED/FAILED with an overall "X% SECURE" score.
- **PDF report export** — full analysis report you can save/share.
- **Crack-time estimates** across online/offline/GPU/ASIC-cluster attack scenarios.
- **min-strength enforcement** — generator can loop until output passes a strength bar.
- **JSON output** for scripting/automation.

## Install (Kali Linux)

```bash
git clone https://github.com/Vikas-Singh592/kpass.git
cd kpass
cd kpass-main
chmod +x install.sh
./install.sh
```

## Usage

```bash
# Guided, plain-English mode — no flags to remember
kpass easy

# Generate one 20-char password with all character classes
kpass generate -l 20

# Generate 5 passwords, no symbols, exclude ambiguous chars
kpass generate -l 16 -n 5 --no-symbols --no-ambiguous

# Generate a 6-word passphrase
kpass generate --passphrase -w 6

# Keep regenerating until the analyzer rates it "Strong" or better
kpass generate -l 14 --min-strength strong --show-analysis

# Analyze a password (prompted securely, hidden input)
kpass analyze

# Analyze with rockyou.txt + HaveIBeenPwned checks, and save a PDF report
kpass analyze --rockyou --pwned --pdf report.pdf "MyP@ssw0rd2026"

# JSON output for scripting
kpass analyze --json "MyP@ssw0rd"
```

## Enabling rockyou.txt on Kali

Kali ships rockyou.txt gzipped. Unzip it once:

```bash
sudo gunzip /usr/share/wordlists/rockyou.txt.gz
```

`kpass` looks for it at `/usr/share/wordlists/rockyou.txt` by default. Use
`--wordlist /path/to/list.txt` to point at a different file.

## How strength is scored

1. Effective entropy = `log2(pool_size ^ length)` based on detected character classes.
2. Penalties applied for sequences, keyboard walks, repeats, common-password
   matches, plain dictionary words, embedded dates/years, and rockyou.txt matches.
3. Final bits map to a rating: Very Weak / Weak / Moderate / Strong / Very Strong.
4. A separate "Security Stages" checklist (length, character classes,
   pattern absence, entropy thresholds up to 128 bits, breach checks) gives
   a 0–100% "X% SECURE" score independent of the bit-based rating.
5. Crack-time is estimated for 4 attacker profiles, from a throttled online
   guesser up to a 1-trillion-guess/sec ASIC cluster.

## Disclaimer

For educational use and improving personal password hygiene. The bundled
common-password sample is curated but still illustrative; use `--rockyou`
for a real-world leak check against a full breach corpus.

