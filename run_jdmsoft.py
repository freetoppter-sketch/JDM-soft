"""Launcher used both in development and by PyInstaller."""
from jdmsoft.app import main

if __name__ == "__main__":
    raise SystemExit(main())
