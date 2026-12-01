from __future__ import annotations

import os

# ════════════════════════════════════════════════════════════════════════════
#   ANSI COLOUR PALETTE
# ════════════════════════════════════════════════════════════════════════════

class C:
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    BOLD    = "\033[1m"
    RESET   = "\033[0m"
    MAGENTA = "\033[95m"
    BLUE    = "\033[94m"
    DIM     = "\033[2m"
    ORANGE  = "\033[38;5;214m"
    TEAL    = "\033[38;5;51m"
    PURPLE  = "\033[38;5;141m"
    GRAY    = "\033[38;5;245m"
    UNDER   = "\033[4m"

def c(text, *codes) -> str:
    return "".join(codes) + str(text) + C.RESET

def clr():
    os.system('cls' if os.name == 'nt' else 'clear')

def pause():
    input(c("\n  [↩] Press Enter to continue...", C.YELLOW))

def is_root() -> bool:
    if os.name == 'nt':
        try:
            import ctypes
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        except Exception:
            return False
    return os.geteuid() == 0

