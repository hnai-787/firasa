FiRasa: spot the copy
=====================

FiRasa scans the Wi-Fi networks around you through your computer's own Wi-Fi
service and points out access points that imitate one of your networks.
It only listens: it never connects, never transmits anything beyond the normal
scan, and keeps its data on this computer.

Start it
--------
Windows:  open the FiRasa folder and double-click FiRasa.exe.
Linux:    chmod +x FiRasa-*.AppImage, then run it.

Your browser opens at http://127.0.0.1:8765/. A small window stays open while
FiRasa runs: close it (or press Ctrl+C in it) to stop FiRasa. Background scans
and alerts only run while FiRasa is running.

First run
---------
Windows SmartScreen may say "Windows protected your PC" because this free
build is not code-signed. Check the download against SHA256SUMS.txt from the
release page, then choose "More info" > "Run anyway".

Windows 11: Wi-Fi scans need Location services allowed for desktop apps
(Settings > Privacy & security > Location). FiRasa tells you if Windows
refuses.

Linux: scanning uses NetworkManager (nmcli), which most desktops already have.

Where your data goes
--------------------
Windows: %LOCALAPPDATA%\FiRasa
Linux:   ~/.local/share/firasa
Portable mode: create an empty file named portable.txt next to FiRasa.exe (or
next to the AppImage), or start with --portable. Data is then kept in a
FiRasa-data folder beside the app, so you can carry everything on a USB stick.

Data about nearby networks is deleted after 90 days by default; change this on
the Fingerprints page. See PRIVACY.md in the project for details.

Command line
------------
The same program is the FiRasa command line, for example:
  FiRasa.exe scan --sweeps 3
  FiRasa.exe retention --days 30
  FiRasa.exe --help-commands
(On Linux, use ./FiRasa-*.AppImage in place of FiRasa.exe.)

Use FiRasa only on networks and equipment you own or are allowed to test.
MIT licence: see LICENSE.
