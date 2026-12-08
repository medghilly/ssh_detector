"""Moteur de détection : règles de détection et orchestration (étape 2).

Valeurs par défaut des seuils
-----------------------------
- N = 5 échecs (--threshold) en T = 10 minutes (--window) : ce sont les valeurs par
  défaut de fail2ban (maxretry = 5, findtime = 10m), l'outil de référence sous Linux
  pour bloquer les attaques par force brute contre SSH.
- K = 5 noms d'utilisateur distincts (--users) : un utilisateur légitime peut se
  tromper une ou deux fois de nom de compte ; cinq noms différents depuis une même
  IP révèlent l'usage d'une liste de comptes.

Conventions communes
--------------------
- Un échec d'authentification est un FAILED_PASSWORD ou un FAILED_PASSWORD_INVALID_USER.
  INVALID_USER n'en est pas un : cette ligne précède en général le « Failed password
  for invalid user » de la même tentative, qui serait alors comptée deux fois.
- Fenêtre glissante : deux événements sont dans la même fenêtre si leur écart est
  inférieur ou égal à T (borne incluse).
"""

from abc import ABC, abstractmethod
from collections import defaultdict, deque
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta

from sshdetect.models import Alert, EventType, LogEntry, Severity

DEFAULT_THRESHOLD = 5  # N
DEFAULT_WINDOW_MINUTES = 10  # T
DEFAULT_USERS = 5  # K

FAILURE_TYPES = frozenset({EventType.FAILED_PASSWORD, EventType.FAILED_PASSWORD_INVALID_USER})

# Tentatives sur un nom d'utilisateur : les échecs, plus INVALID_USER, qui trace aussi
# les tentatives abandonnées avant l'envoi d'un mot de passe.
ENUMERATION_TYPES = FAILURE_TYPES | {EventType.INVALID_USER}


def _chronological(entries: Iterable[LogEntry]) -> list[LogEntry]:
    """Trie les événements par date : une fenêtre glissante exige l'ordre chronologique.

    Le journal est déjà dans l'ordre : le tri de Python (Timsort) le constate en un
    seul passage, O(n). Le tri protège des entrées fournies dans le désordre.
    """
    return sorted(entries, key=lambda entry: entry.timestamp)


def _slide(window: deque[datetime], now: datetime, span: timedelta) -> None:
    """Fait glisser la fenêtre jusqu'à `now` : retire les dates de plus de `span` avant.

    popleft() coûte O(1) sur une deque, contre O(n) pour list.pop(0). Chaque date
    entre une fois dans la fenêtre et en sort au plus une fois : sur tout le journal,
    le coût est proportionnel au nombre d'événements, O(n), et non O(n²).
    """
    while window and now - window[0] > span:
        window.popleft()


class Detector(ABC):
    """Règle de détection. Ajouter une règle = écrire une sous-classe de Detector."""

    rule: str  # type de règle inscrit dans les alertes, défini par chaque sous-classe

    @abstractmethod
    def detect(self, entries: Iterable[LogEntry]) -> list[Alert]:
        """Analyse les événements et renvoie les alertes levées (liste vide si aucune)."""


@dataclass(slots=True)
class _Burst:
    """Rafale d'échecs en cours de construction (mutable, interne à ce module)."""

    start: datetime
    end: datetime
    count: int


class BruteForceDetector(Detector):
    """Au moins N échecs d'authentification depuis une même IP en T minutes.

    Une alerte par rafale, et non une alerte par échec au-delà du seuil : sinon une IP
    qui enchaîne 286 échecs produirait des centaines d'alertes quasi identiques.
    - La rafale s'ouvre quand la fenêtre glissante atteint N échecs ; elle commence
      au plus ancien échec de cette fenêtre.
    - Chaque échec arrivé au plus T minutes après le précédent la prolonge.
    - Un silence de plus de T minutes la clôt.

    Sévérité : MEDIUM, ou HIGH à partir de HIGH_FACTOR × N échecs dans la rafale.
    """

    rule = "BRUTE_FORCE"
    HIGH_FACTOR = 5

    def __init__(self, threshold: int = DEFAULT_THRESHOLD,
                 window_minutes: int = DEFAULT_WINDOW_MINUTES) -> None:
        self.threshold = threshold
        self.window_minutes = window_minutes
        self.window = timedelta(minutes=window_minutes)

    def detect(self, entries: Iterable[LogEntry]) -> list[Alert]:
        windows: defaultdict[str, deque[datetime]] = defaultdict(deque)  # IP -> échecs récents
        bursts: dict[str, _Burst] = {}  # IP -> rafale en cours
        alerts: list[Alert] = []

        for entry in _chronological(entries):
            if entry.event_type not in FAILURE_TYPES:
                continue
            ip, now = entry.ip, entry.timestamp

            burst = bursts.get(ip)
            if burst is not None:
                if now - burst.end <= self.window:  # la rafale continue
                    burst.end = now
                    burst.count += 1
                    continue
                alerts.append(self._alert(ip, bursts.pop(ip)))  # silence de plus de T : rafale close

            window = windows[ip]
            window.append(now)
            _slide(window, now, self.window)
            if len(window) >= self.threshold:  # seuil atteint : une rafale s'ouvre
                bursts[ip] = _Burst(start=window[0], end=now, count=len(window))
                window.clear()  # ces échecs appartiennent désormais à la rafale

        # Rafales encore ouvertes à la fin du journal.
        alerts.extend(self._alert(ip, burst) for ip, burst in bursts.items())
        return alerts

    def _alert(self, ip: str, burst: _Burst) -> Alert:
        severity = (Severity.HIGH if burst.count >= self.HIGH_FACTOR * self.threshold
                    else Severity.MEDIUM)
        return Alert(
            severity, self.rule, ip, burst.count, burst.start, burst.end,
            f"{burst.count} échecs d'authentification "
            f"(seuil : {self.threshold} en {self.window_minutes} min)",
        )


class UserEnumerationDetector(Detector):
    """Une même IP essaie au moins K noms d'utilisateur distincts.

    - Tentatives prises en compte : ENUMERATION_TYPES. Les connexions réussies sont
      exclues : une passerelle NAT derrière laquelle cinq employés se connectent
      normalement ne doit pas passer pour une énumération.
    - L'énoncé ne fixe pas de fenêtre pour cette règle : elle porte sur tout le journal.
    - Nombre d'événements de l'alerte : toutes les tentatives de l'IP. Une même
      tentative peut en produire deux (INVALID_USER puis l'échec du mot de passe).

    Sévérité : LOW, ou MEDIUM à partir de MEDIUM_FACTOR × K noms distincts.
    """

    rule = "USER_ENUMERATION"
    MEDIUM_FACTOR = 2

    def __init__(self, min_users: int = DEFAULT_USERS) -> None:
        self.min_users = min_users

    def detect(self, entries: Iterable[LogEntry]) -> list[Alert]:
        usernames: defaultdict[str, set[str]] = defaultdict(set)  # IP -> noms essayés
        times: defaultdict[str, list[datetime]] = defaultdict(list)  # IP -> dates des tentatives
        for entry in entries:
            if entry.event_type in ENUMERATION_TYPES:
                usernames[entry.ip].add(entry.username)
                times[entry.ip].append(entry.timestamp)

        alerts: list[Alert] = []
        for ip, names in usernames.items():
            if len(names) < self.min_users:
                continue
            severity = (Severity.MEDIUM if len(names) >= self.MEDIUM_FACTOR * self.min_users
                        else Severity.LOW)
            alerts.append(Alert(
                severity, self.rule, ip, len(times[ip]), min(times[ip]), max(times[ip]),
                f"{len(names)} noms d'utilisateur distincts essayés (seuil : {self.min_users})",
            ))
        return alerts


class CompromiseDetector(Detector):
    """Connexion réussie depuis une IP qui vient d'enchaîner au moins N échecs en T minutes.

    - Mêmes paramètres N et T que la force brute : la règle repère une force brute
      qui a abouti. Sévérité maximale (CRITICAL) : le compte est peut-être compromis.
    - Une connexion réussie remet à zéro la série d'échecs de l'IP : une série ne
      déclenche qu'une alerte, et les fautes de frappe d'un utilisateur légitime ne
      s'additionnent pas d'une connexion à l'autre.
    """

    rule = "COMPROMISE"

    def __init__(self, threshold: int = DEFAULT_THRESHOLD,
                 window_minutes: int = DEFAULT_WINDOW_MINUTES) -> None:
        self.threshold = threshold
        self.window_minutes = window_minutes
        self.window = timedelta(minutes=window_minutes)

    def detect(self, entries: Iterable[LogEntry]) -> list[Alert]:
        failures: defaultdict[str, deque[datetime]] = defaultdict(deque)  # IP -> échecs récents
        alerts: list[Alert] = []

        for entry in _chronological(entries):
            if entry.event_type in FAILURE_TYPES:
                window = failures[entry.ip]
                window.append(entry.timestamp)
                _slide(window, entry.timestamp, self.window)
            elif entry.event_type is EventType.ACCEPTED:
                window = failures[entry.ip]
                _slide(window, entry.timestamp, self.window)
                if len(window) >= self.threshold:
                    alerts.append(Alert(
                        Severity.CRITICAL, self.rule, entry.ip, len(window) + 1,
                        window[0], entry.timestamp,
                        f"connexion réussie au compte « {entry.username} » après "
                        f"{len(window)} échecs en {self.window_minutes} min",
                    ))
                window.clear()

        return alerts


class DetectionEngine:
    """Exécute une liste de détecteurs et regroupe leurs alertes.

    Le moteur ne connaît que la classe abstraite Detector (polymorphisme) : une
    nouvelle règle s'ajoute sans modifier le moteur.
    """

    def __init__(self, detectors: list[Detector]) -> None:
        self.detectors = detectors

    def run(self, entries: Iterable[LogEntry]) -> list[Alert]:
        """Renvoie toutes les alertes : les plus graves d'abord, puis par date de début."""
        # Un générateur ne se parcourt qu'une fois : sans cette copie, seul le premier
        # détecteur verrait les événements.
        entries = list(entries)
        alerts = [alert for detector in self.detectors for alert in detector.detect(entries)]
        return sorted(alerts, key=lambda alert: (-alert.severity, alert.start))
