"""Print an approval.password_hash value. The password is read without echo."""
from __future__ import annotations

import getpass
import sys

from proxmox_mcp.services.approvals import hash_password


def main() -> None:
    password = getpass.getpass("Approval password: ")
    if getpass.getpass("Repeat: ") != password:
        sys.exit("Passwords do not match")
    try:
        print(hash_password(password))
    except ValueError as exc:
        sys.exit(str(exc))
