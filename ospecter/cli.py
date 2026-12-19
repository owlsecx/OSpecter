from __future__ import annotations

import sys

from .menu import main_menu
from .palette import c, C
from .helptext import show_help
from .banner import VERSION


def _print_help():
    print("usage: OSpecter [-h | --help] [-v | --version]")
    print()
    print("OSpecter is menu-driven: run it without arguments and pick an action.")
    print()
    print("options:")
    print("  -h, --help     show this help message and exit")
    print("  -v, --version  show the version number and exit")
    show_help()


def main():
    args = sys.argv[1:]
    if args:
        if args[0] in ("-v", "--version"):
            print(f"OSpecter {VERSION.lstrip('v')} (owlsec.org)")
            return
        if args[0] in ("-h", "--help"):
            _print_help()
            return
        print(c(f"  [✘] Unknown option: {args[0]}", C.RED))
        print("  Try 'OSpecter --help' for usage.")
        sys.exit(2)
    try:
        main_menu()
    except (KeyboardInterrupt, EOFError):
        print(c("\n\n  [✔] OSpecter stopped. — owlsec.org\n", C.YELLOW))
    except Exception as e:
        print(c(f"\n  [✘] Fatal error: {e}", C.RED))
        raise
