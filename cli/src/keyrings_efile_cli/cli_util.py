"""Shared by command line modules"""
import os
import sys


def safe_text(text: str) -> str:
    """Escape control characters, so names chosen by other users can't affect terminal"""
    return ''.join(c if c.isprintable() else c.encode('unicode_escape').decode() for c in str(text))


def is_root() -> bool:
    """Print error message if not running as root"""
    if os.geteuid() == 0:
        return True
    print("This command must be run as root", file=sys.stderr)
    return False
