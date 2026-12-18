"""Validate plain OpenSSH public keys for privileged container key management."""

from __future__ import annotations

import base64
import binascii

import paramiko

_ALLOWED_KEY_TYPES = frozenset({
    "ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
})


def validate_container_ssh_keys(public_keys: str, mode: str, confirm_replace: bool) -> list[str]:
    """Return canonical, option-free keys; reject invalid input before any write."""
    if mode not in {"append", "replace"}:
        raise ValueError("mode must be append or replace")
    if mode == "replace" and confirm_replace is not True:
        raise ValueError("Replacing SSH keys requires confirm_replace=true")
    if not isinstance(public_keys, str) or len(public_keys) > 65536:
        raise ValueError("public_keys must be text of at most 65536 characters")
    keys = []
    for line in public_keys.replace("\r\n", "\n").split("\n"):
        if not line.strip():
            continue
        if any(not char.isprintable() and char != "\t" for char in line):
            raise ValueError("SSH public keys must not contain control characters")
        fields = line.split(None, 2)
        if len(fields) < 2 or fields[0] not in _ALLOWED_KEY_TYPES:
            raise ValueError("Expected a plain OpenSSH public key without authorized_keys options")
        key_type, encoded = fields[:2]
        try:
            blob = base64.b64decode(encoded, validate=True)
            key = paramiko.PKey.from_type_string(key_type, blob)
            if key.get_name() != key_type or key.asbytes() != blob:
                raise ValueError("Noncanonical SSH key")
        except (ValueError, TypeError, binascii.Error, paramiko.SSHException, AssertionError) as exc:
            raise ValueError("Invalid or unsupported SSH public key") from exc
        # Comments are not needed for authentication; omit them to avoid ambiguity.
        keys.append(f"{key_type} {base64.b64encode(blob).decode('ascii')}")
    if not keys:
        raise ValueError("public_keys must contain at least one key")
    return keys
