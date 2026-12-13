# SecureWatch – Restricted Encrypted Communication (College Demo)

## Features
- Three seeded accounts: Admin Officer, Defence Officer, Substitute Officer.
- Only `admin` can send messages.
- AES-256-GCM encrypts message content; RSA-3072/OAEP/SHA-256 wraps the AES key separately for each of the three demo identities.
- First successful open starts a 60-second viewing period. At expiry, ciphertext, nonce and wrapped keys are cleared from the active SQLite message record.
- Login attempts, blocked sending attempts, message opens, IP address, timestamps and reported browser location are logged.
- Dashboard polls for unread messages and plays a browser notification sound.

## Demo credentials
| Role | Username | Password |
|---|---|---|
| Administrator / Admin Officer | `admin` | `Admin@123` |
| Defence Officer | `defence` | `Defence@123` |
| Substitute Officer | `substitute` | `Substitute@123` |

## Windows setup
1. Extract this ZIP.
2. Open the extracted folder in VS Code.
3. Open Terminal > New Terminal.
4. Run:
   ```powershell
   py -m venv .venv
   .\.venv\Scripts\Activate.ps1
   python -m pip install -r requirements.txt
   python app.py
   ```
5. Open http://127.0.0.1:5000

## Linux setup
```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python app.py
```

## Important demonstration limitations
- This is a local educational prototype, not a real military or classified communication system.
- Private RSA keys are stored as local PEM files without hardware-backed protection. Anyone with access to the project folder/server can potentially access them.
- Browser geolocation is optional and requires user permission. IP address is recorded, but an IP address does not reliably reveal an exact physical location.
- A one-minute expiry clears active database ciphertext and key envelopes. It cannot erase screenshots, copied text, browser memory, backups or external recordings.
- The browser timer is user-interface assistance; the server also checks expiry when requests arrive. Keep the server running for the demo.
- The included legacy login history page is retained. The existing SQLite file is reused; make a backup before replacing your original project.
- For a production system, add HTTPS, CSRF protection, rate limiting, secure key storage, independent security review, and stronger audit-log integrity controls.
