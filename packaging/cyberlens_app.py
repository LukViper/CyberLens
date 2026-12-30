"""Launcher for the downloadable CyberLens desktop app."""
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def fail(message):
    print("CyberLens could not start.\n\n" + message, file=sys.stderr)
    return 1


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if sys.version_info < (3, 10):
        return fail("CyberLens needs Python 3.10 or newer. This is Python %d.%d." % sys.version_info[:2])
    try:
        import tkinter
    except ImportError:
        return fail(
            "The Tkinter window toolkit is missing. Install it, then start CyberLens again:\n"
            "  Fedora:         sudo dnf install python3-tkinter\n"
            "  Debian/Ubuntu:  sudo apt install python3-tk\n"
            "  Arch:           sudo pacman -S tk\n"
            "  openSUSE:       sudo zypper install python3-tk\n"
            "  Windows:        run the Python installer, choose Modify, and tick 'tcl/tk and IDLE'."
        )
    sys.path.insert(0, str(ROOT / "src"))
    from cyberlens.desktop_app import launch_desktop
    from cyberlens.utility.diagnose import load_solution_kb

    if not load_solution_kb().get("kinds"):
        return fail("The app files are incomplete. Download CyberLens again.")
    if "--check" in argv:
        print("CyberLens is ready.")
        return 0
    if sys.platform.startswith("linux") and not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return fail("No graphical desktop was found. Start CyberLens from a terminal inside your desktop session.")
    try:
        launch_desktop(auto_scan="--no-scan" not in argv)
    except tkinter.TclError as exc:
        return fail("The window could not be opened: %s" % exc)
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
