"""Lecture et parsing d'un fichier de logs SSH (étape 1).

Choix de l'année (exigé par l'énoncé)
-------------------------------------
Les lignes ne contiennent pas l'année (« Dec 10 06:55:46 »). Choix retenu :
- l'année de départ est un paramètre du parseur, DEFAULT_YEAR par défaut ;
- si le mois recule d'une ligne à l'autre (décembre puis janvier), on passe à
  l'année suivante, pour que les dates restent dans l'ordre chronologique.
"""

import re
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path

from sshdetect.models import EventType, LogEntry

# Année attribuée aux dates du fichier : arbitraire, mais fixe et documentée, pour
# des résultats reproductibles. 2024 est bissextile : un « Feb 29 » resterait valide.
DEFAULT_YEAR = 2024

# Mois en toutes lettres -> numéro. Plus sûr que strptime("%b") : celui-ci dépend de
# la langue du système et émet un avertissement quand l'année manque (Python >= 3.13).
MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}

# En-tête syslog : « Dec 10 06:55:46 LabSZ sshd[24200]: <message> ».
# Le nom du serveur (\S+) n'est pas codé en dur (LabSZ, LabSZ-server...).
# Le « + » après le mois accepte « Jan  1 » : syslog complète les jours avec un espace.
HEADER_RE = re.compile(
    r"(?P<month>[A-Z][a-z]{2}) +(?P<day>\d{1,2}) "
    r"(?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2}) "
    r"\S+ sshd\[\d+\]: (?P<message>.*)"
)

# « message repeated 5 times: [ Failed password ... ] » : syslog résume en une seule
# ligne 5 répétitions de la ligne précédente, c'est-à-dire 5 échecs supplémentaires.
REPEATED_RE = re.compile(r"message repeated (?P<times>\d+) times: \[ (?P<message>.*)\]")

# Fin commune des messages : « <utilisateur> from <adresse IPv4> ».
# .*? (non gourmand) accepte les noms inhabituels : vides ou contenant des espaces.
USER_FROM_IP = r"(?P<username>.*?) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"

# Motifs testés dans l'ordre : le premier qui correspond l'emporte.
# « invalid user » doit passer AVANT le motif générique, sinon le nom
# d'utilisateur extrait serait « invalid user webmaster ».
MESSAGE_PATTERNS = [
    (EventType.FAILED_PASSWORD_INVALID_USER,
     re.compile(r"Failed password for invalid user " + USER_FROM_IP + r" port \d+ ssh2")),
    (EventType.FAILED_PASSWORD,
     re.compile(r"Failed password for " + USER_FROM_IP + r" port \d+ ssh2")),
    (EventType.ACCEPTED,
     re.compile(r"Accepted \S+ for " + USER_FROM_IP + r" port \d+ ssh2")),
    (EventType.INVALID_USER,
     re.compile(r"Invalid user " + USER_FROM_IP)),
]


class LogParser:
    """Transforme un fichier de logs SSH en une suite de LogEntry.

    Les compteurs sont consultables après le parcours complet :
    lines_read == lines_matched + lines_ignored.
    """

    def __init__(self, path: str | Path, year: int = DEFAULT_YEAR) -> None:
        self.path = Path(path)
        self.year = year
        self.lines_read = 0
        self.lines_matched = 0
        self.lines_ignored = 0
        self._current_year = year
        self._last_month: int | None = None

    def parse(self) -> Iterator[LogEntry]:
        """Parcourt le fichier et renvoie les événements un par un (générateur)."""
        self.lines_read = self.lines_matched = self.lines_ignored = 0
        self._current_year, self._last_month = self.year, None
        for line in self._read_lines():
            self.lines_read += 1
            entries = self.parse_line(line)
            if entries:
                self.lines_matched += 1
                yield from entries
            else:
                self.lines_ignored += 1

    def _read_lines(self) -> Iterator[str]:
        """Lit le fichier ligne par ligne : il n'est jamais chargé en entier en mémoire."""
        # errors="replace" : un octet invalide ne doit pas interrompre le programme.
        with self.path.open(encoding="utf-8", errors="replace") as file:
            for line in file:
                yield line.rstrip()

    def parse_line(self, line: str) -> list[LogEntry]:
        """Renvoie les événements contenus dans une ligne.

        - liste vide : ligne mal formée ou non pertinente (elle sera ignorée) ;
        - un élément : cas général ;
        - N éléments : ligne « message repeated N times: [ ... ] ».
        """
        header = HEADER_RE.fullmatch(line)
        if header is None:
            return []
        timestamp = self._build_timestamp(header)
        if timestamp is None:
            return []

        message, repetitions = header["message"], 1
        repeated = REPEATED_RE.fullmatch(message)
        if repeated:
            message, repetitions = repeated["message"], int(repeated["times"])

        for event_type, pattern in MESSAGE_PATTERNS:
            match = pattern.fullmatch(message)
            if match:
                entry = LogEntry(timestamp, match["ip"], match["username"], event_type)
                return [entry] * repetitions
        return []

    def _build_timestamp(self, header: re.Match[str]) -> datetime | None:
        """Construit la date complète en ajoutant l'année (voir le choix en tête de module)."""
        month = MONTHS.get(header["month"])
        if month is None:
            return None
        year = self._current_year
        if self._last_month is not None and month < self._last_month:
            year += 1  # passage de décembre à janvier
        try:
            timestamp = datetime(
                year, month, int(header["day"]),
                int(header["hour"]), int(header["minute"]), int(header["second"]),
            )
        except ValueError:  # date impossible, par exemple un 30 février
            return None
        self._current_year, self._last_month = year, month
        return timestamp
