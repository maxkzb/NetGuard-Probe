"""Portable application entry point (dashboard or --lab)."""

import sys

if __name__ == "__main__":
    if "--lab" in sys.argv:
        sys.argv.remove("--lab")
        from lab.run import main
    else:
        from triage.server import main
    if (
        getattr(sys, "frozen", False)
        and "--check" not in sys.argv
        and "--open-browser" not in sys.argv
    ):
        sys.argv.append("--open-browser")
    main()
