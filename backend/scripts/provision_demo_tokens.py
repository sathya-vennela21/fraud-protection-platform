"""Generate operator-issued demo credentials. Never commit output or token files."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
from uuid import uuid4

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("token_file", type=Path, help="New private digest file outside repository")
parser.add_argument("--owners", type=int, choices=range(1,11), default=1)
args = parser.parse_args()
credentials = [(str(uuid4()), secrets.token_urlsafe(32)) for _ in range(args.owners)]
fd = os.open(args.token_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, "w") as output:
    json.dump({hashlib.sha256(token.encode("ascii")).hexdigest(): owner for owner, token in credentials}, output, indent=2)
    output.write("\n")
print("Store these fictional-access credentials privately; plaintext is not saved in the digest file.")
for owner, token in credentials:
    print(f"Owner {owner}: {token}")
