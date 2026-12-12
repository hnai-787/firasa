FiRasa spots access points that imitate your Wi-Fi networks. It only listens, through your computer's own Wi-Fi scan.

| Download | For |
|---|---|
| `FiRasa-*-windows-x64.zip` | Windows 10/11 (64-bit). Unzip, then double-click `FiRasa\FiRasa.exe`. |
| `FiRasa-*-x86_64.AppImage` | Linux x86-64 with glibc 2.31 or newer (Ubuntu 20.04+, Debian 11+, Fedora). `chmod +x`, then run. Scanning needs NetworkManager. |
| `firasa-*.whl` | Python 3.11+ on any system: `pipx install "./firasa-VERSION-py3-none-any.whl[web]"`, then run `firasa-app`. |
| `SHA256SUMS.txt` | Checksums for every file. |

The Windows build is not code-signed, so SmartScreen may warn on first launch: check the file against `SHA256SUMS.txt`, then choose More info > Run anyway. Every file also has a signed GitHub build provenance attestation; verify with `gh attestation verify FILE --repo OWNER/REPO`.

Read `README-FIRST.txt` inside the download for first-run steps, where data is stored, and portable mode. Use FiRasa only on networks you own or are allowed to test.
