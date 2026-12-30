CyberLens device health {version}
=================================

CyberLens reads this computer's logs, lists the problems it finds, and
suggests what to check. It only reads. It never changes your system.

Requirements: Python 3.10 or newer with Tkinter. Nothing else to install.

Start on Linux
--------------
  sh start-cyberlens.sh

If Tkinter is missing:
  Fedora:         sudo dnf install python3-tkinter
  Debian/Ubuntu:  sudo apt install python3-tk
  Arch:           sudo pacman -S tk
  openSUSE:       sudo zypper install python3-tk

To see system-wide logs, your account usually needs to be in the
systemd-journal, wheel, or adm group.

Start on Windows (experimental)
-------------------------------
Extract the whole zip first, then double-click "Start CyberLens.bat".
Windows support has only been tested with sample logs.

Privacy
-------
Scans run offline. CyberLens goes online only if you tick
"Search the web too" or use the optional AI assistant. The assistant
sends details of the report to the AI provider you choose. Your API key
is stored in plain text in your user config folder.

Remove
------
Delete this folder. Your last report and settings are in
~/.config/cyberlens on Linux or %APPDATA%\cyberlens on Windows.

Source: https://github.com/LukViper/CyberLens
