from __future__ import annotations

from .menu import main_menu
from .palette import c, C


def main():
    try:
        main_menu()
    except KeyboardInterrupt:
        print(c("\n\n  [✔] OSpecter stopped by user. — owlsec.org\n", C.YELLOW))
    except Exception as e:
        print(c(f"\n  [✘] Fatal error: {e}", C.RED))
        raise
