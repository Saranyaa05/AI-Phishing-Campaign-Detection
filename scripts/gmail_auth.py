"""
scripts/gmail_auth.py
------------------------
Run this ONCE from the project root to connect your real Gmail account
(read-only) to the platform:

    python scripts/gmail_auth.py

What it does:
    1. Opens your default browser to a Google sign-in / consent screen
       asking for READ-ONLY access to your Gmail (gmail.readonly scope -
       this app can never send, delete, or modify anything).
    2. Saves the resulting access/refresh token to
       credentials/token.json (already in .gitignore - never commit it).

Prerequisites (see README section "Connecting Gmail" for screenshots/detail):
    - A Google Cloud project with the Gmail API enabled.
    - An OAuth 2.0 Client ID of type "Desktop app", downloaded as JSON and
      saved to credentials/credentials.json.

Re-run this script any time you want to re-authorize (e.g. a different
Google account, or if you revoked access in your Google account settings).
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from backend.gmail_client import CREDENTIALS_PATH, TOKEN_PATH, SCOPES  # noqa: E402


def main():
    if not os.path.exists(CREDENTIALS_PATH):
        print("ERROR: credentials/credentials.json not found.")
        print()
        print("To fix this:")
        print("  1. Go to https://console.cloud.google.com/")
        print("  2. Create a project (or pick an existing one)")
        print("  3. Enable the 'Gmail API' (APIs & Services -> Library)")
        print("  4. APIs & Services -> Credentials -> Create Credentials")
        print("     -> OAuth client ID -> Application type: Desktop app")
        print("  5. Download the JSON and save it exactly as:")
        print(f"     {CREDENTIALS_PATH}")
        print("  6. Re-run this script.")
        sys.exit(1)

    from google_auth_oauthlib.flow import InstalledAppFlow

    print("Opening your browser for Google sign-in (read-only Gmail access)...")
    flow = InstalledAppFlow.from_client_secrets_file(CREDENTIALS_PATH, SCOPES)
    creds = flow.run_local_server(port=0)

    with open(TOKEN_PATH, "w") as f:
        f.write(creds.to_json())

    print()
    print(f"Success! Token saved to {TOKEN_PATH}")
    print("You can now use the '📥 Gmail Inbox Scan' page in the Streamlit dashboard.")


if __name__ == "__main__":
    main()
