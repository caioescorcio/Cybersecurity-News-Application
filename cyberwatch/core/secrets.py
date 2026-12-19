"""API keys, kept in the credential store of the operating system."""

from __future__ import annotations

import logging
import os
from enum import StrEnum

import keyring
from keyring.errors import KeyringError, PasswordDeleteError

log = logging.getLogger(__name__)

_SERVICE = "CyberWatch"


class SecretError(Exception):
    """The credential store refused. Common on Linux without a desktop session."""


class ApiKey(StrEnum):
    """Both services also work without a key, only more slowly."""

    NVD = "nvd"
    GITHUB = "github"

    @property
    def variable(self) -> str:
        """The environment variable that takes precedence over the stored key."""
        return {ApiKey.NVD: "NVD_API_KEY", ApiKey.GITHUB: "GITHUB_TOKEN"}[self]


def get_key(name: ApiKey) -> str | None:
    """The key to use, if there is one. Never fails."""
    if value := os.environ.get(name.variable):
        return value
    try:
        return keyring.get_password(_SERVICE, name) or None
    except KeyringError as exc:
        log.info("No credential store: %s", exc)
        return None


def set_key(name: ApiKey, value: str) -> None:
    """Store a key, or delete it if empty. Raises :class:`SecretError`."""
    try:
        if value:
            keyring.set_password(_SERVICE, name, value)
        else:
            try:
                keyring.delete_password(_SERVICE, name)
            except PasswordDeleteError:
                pass  # There was none.
    except KeyringError as exc:
        raise SecretError(f"The credential store refused: {exc}") from exc
