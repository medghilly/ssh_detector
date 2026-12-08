"""Intégrité des preuves : empreinte SHA-256 du fichier analysé (étape 3)."""

import hashlib
from pathlib import Path

CHUNK_SIZE = 65_536  # 64 Kio : le fichier est lu par blocs, jamais chargé en entier


def sha256_file(path: str | Path, chunk_size: int = CHUNK_SIZE) -> str:
    """Renvoie l'empreinte SHA-256 du fichier en hexadécimal (64 caractères).

    Le rapport l'inclut : l'équipe de sécurité peut recalculer l'empreinte
    (sha256sum sous Linux, Get-FileHash sous Windows) et vérifier que le journal
    analysé n'a pas été modifié depuis.
    """
    digest = hashlib.sha256()
    with Path(path).open("rb") as file:  # mode binaire : on hache les octets exacts
        while chunk := file.read(chunk_size):
            digest.update(chunk)
    return digest.hexdigest()
