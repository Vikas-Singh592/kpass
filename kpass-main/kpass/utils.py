"""Shared helpers: colored output and human-readable time formatting."""

from colorama import Fore, Style, init as colorama_init

colorama_init(autoreset=True)

STRENGTH_COLORS = {
    "Very Weak": Fore.RED,
    "Weak": Fore.LIGHTRED_EX,
    "Moderate": Fore.YELLOW,
    "Strong": Fore.LIGHTGREEN_EX,
    "Very Strong": Fore.GREEN,
}


def color_for_strength(label: str) -> str:
    return STRENGTH_COLORS.get(label, "")


def colorize(text: str, label: str) -> str:
    return f"{color_for_strength(label)}{text}{Style.RESET_ALL}"


def human_time(seconds: float) -> str:
    """Convert seconds into a readable string, scaling up to centuries."""
    if seconds < 1:
        return "instantly"

    units = [
        ("centuries", 60 * 60 * 24 * 365 * 100),
        ("years", 60 * 60 * 24 * 365),
        ("days", 60 * 60 * 24),
        ("hours", 60 * 60),
        ("minutes", 60),
        ("seconds", 1),
    ]

    for name, unit_seconds in units:
        value = seconds / unit_seconds
        if value >= 1:
            if value > 1_000_000:
                return f"{value:,.2e} {name}"
            return f"{value:,.1f} {name}"

    return "instantly"


def strength_bar(score_0_to_4: int, width: int = 20) -> str:
    """Render a [####------] style bar from a 0-4 strength score."""
    filled = int((score_0_to_4 + 1) / 5 * width)
    filled = max(0, min(width, filled))
    return "[" + "#" * filled + "-" * (width - filled) + "]"