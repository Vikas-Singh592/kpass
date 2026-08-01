#!/usr/bin/env bash
set -e

echo "============================================"
echo "   kpass installer for Kali Linux"
echo "============================================"

# Always run from the folder this script lives in (the one with setup.py),
# no matter where the user calls it from.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

if [ ! -f "setup.py" ]; then
    echo "[!] setup.py not found in $SCRIPT_DIR"
    echo "    This script must live in the kpass-main folder (the one"
    echo "    containing setup.py) - not inside the kpass/ subfolder."
    exit 1
fi

if [ -w / ] 2>/dev/null && [[ "$SCRIPT_DIR" == /mnt/* ]]; then
    echo "[i] Note: running from a Windows-mounted path ($SCRIPT_DIR)."
    echo "    If install has trouble, copying the folder to your Linux home"
    echo "    directory first (e.g. ~/kpass) usually avoids WSL/pip quirks:"
    echo "      cp -r \"$SCRIPT_DIR\" ~/kpass && cd ~/kpass && ./install.sh"
    echo ""
fi

# Check for python3
if ! command -v python3 &> /dev/null; then
    echo "[!] python3 not found. Installing..."
    sudo apt update && sudo apt install -y python3 python3-pip python3-venv
fi

# Check for pip
if ! python3 -m pip --version &> /dev/null; then
    echo "[!] pip not found. Installing..."
    sudo apt install -y python3-pip
fi

echo "[*] Installing kpass and dependencies..."
echo ""

INSTALL_OK=0

# Kali/Debian's system Python is "externally managed" (PEP 668). Try the
# normal way first, and only fall back if it genuinely isn't supported by
# this pip version - never silently swallow the real error.
if python3 -m pip install --user --break-system-packages -e . ; then
    INSTALL_OK=1
elif python3 -m pip install --user -e . ; then
    INSTALL_OK=1
fi

if [ "$INSTALL_OK" -ne 1 ]; then
    echo ""
    echo "[!] Direct pip install failed. Trying pipx instead (handles this"
    echo "    automatically and is the recommended way on modern Kali)..."
    if ! command -v pipx &> /dev/null; then
        sudo apt install -y pipx
        python3 -m pipx ensurepath
    fi
    pipx install --force .
    INSTALL_OK=1
fi

echo ""
echo "[+] kpass installed successfully!"
echo ""

# Handle rockyou.txt
if [ -f /usr/share/wordlists/rockyou.txt.gz ] && [ ! -f /usr/share/wordlists/rockyou.txt ]; then
    echo "[*] Unzipping rockyou.txt (one-time setup)..."
    sudo gunzip -k /usr/share/wordlists/rockyou.txt.gz 2>/dev/null || \
        echo "[!] Could not auto-unzip - run manually: sudo gunzip /usr/share/wordlists/rockyou.txt.gz"
fi

# Check PATH
if ! command -v kpass &> /dev/null; then
    echo ""
    echo "[!] 'kpass' command not found on PATH yet."
    echo "    Try opening a new terminal, or run: python3 -m kpass"
    echo "    If it still fails, add ~/.local/bin to your PATH:"
    echo "    echo 'export PATH=\"\$HOME/.local/bin:\$PATH\"' >> ~/.bashrc && source ~/.bashrc"
else
    INSTALLED_VERSION="$(kpass -v 2>/dev/null || echo unknown)"
    echo "[+] Installed: $INSTALLED_VERSION"
    echo "[+] Try it now: kpass easy"
fi
