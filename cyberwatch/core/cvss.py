"""Explains CVSS vectors in words."""

from __future__ import annotations

_LEVELS = {"N": "None", "L": "Low", "H": "High"}
_NETWORK = {"N": "Network", "A": "Adjacent network", "L": "Local", "P": "Physical"}

_VERSION_3 = {
    "AV": ("Attack vector", _NETWORK),
    "AC": ("Attack complexity", _LEVELS),
    "PR": ("Privileges required", _LEVELS),
    "UI": ("User interaction", {"N": "None", "R": "Required"}),
    "S": ("Scope", {"U": "Unchanged", "C": "Changed"}),
    "C": ("Confidentiality", _LEVELS),
    "I": ("Integrity", _LEVELS),
    "A": ("Availability", _LEVELS),
}
_VERSION_4 = {
    "AV": ("Attack vector", _NETWORK),
    "AC": ("Attack complexity", _LEVELS),
    "AT": ("Attack requirements", {"N": "None", "P": "Present"}),
    "PR": ("Privileges required", _LEVELS),
    "UI": ("User interaction", {"N": "None", "P": "Passive", "A": "Active"}),
    "VC": ("Confidentiality", _LEVELS),
    "VI": ("Integrity", _LEVELS),
    "VA": ("Availability", _LEVELS),
    "SC": ("Confidentiality of other systems", _LEVELS),
    "SI": ("Integrity of other systems", _LEVELS),
    "SA": ("Availability of other systems", _LEVELS),
}


def explain_vector(vector: str) -> list[tuple[str, str]]:
    """(metric, value) pairs of a v3 or v4 vector. Unknown metrics are left out."""
    parts = vector.split("/")
    metrics = _VERSION_4 if parts[0] == "CVSS:4.0" else _VERSION_3
    explained = []
    for part in parts:
        key, _, value = part.partition(":")
        if key in metrics:
            name, values = metrics[key]
            explained.append((name, values.get(value, value)))
    return explained
