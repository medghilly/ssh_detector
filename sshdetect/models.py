"""Modèle de données : événements du journal (étape 1) et alertes (étape 2)."""

from dataclasses import dataclass
from datetime import datetime
from enum import Enum, IntEnum


class EventType(Enum):
    """Types d'événements d'authentification extraits des logs SSH."""

    # Les trois types imposés par l'énoncé.
    # « nosec B105 » : faux positif de bandit, qui prend ces libellés pour des mots de
    # passe à cause du mot « password ». Ce ne sont pas des secrets (docs/audit_bandit.md).
    FAILED_PASSWORD = "failed_password"  # nosec B105 # échec, utilisateur existant
    FAILED_PASSWORD_INVALID_USER = "failed_password_invalid_user"  # nosec B105 # échec, utilisateur invalide
    ACCEPTED = "accepted"  # connexion réussie

    # Type supplémentaire identifié dans les données. Justification :
    # sshd écrit « Invalid user <nom> from <ip> » dès qu'un client propose un compte
    # qui n'existe pas, même s'il abandonne avant d'envoyer un mot de passe
    # (plus d'une centaine de lignes dans SSH_2k.log). C'est la trace directe
    # d'une énumération de comptes, que l'étape 2 doit détecter.
    INVALID_USER = "invalid_user"


@dataclass(frozen=True, slots=True)
class LogEntry:
    """Un événement d'authentification extrait d'une ligne de log.

    frozen=True : l'objet est immuable (une preuve ne doit pas être modifiée).
    slots=True  : chaque objet occupe moins de mémoire (pas de __dict__).
    """

    timestamp: datetime
    ip: str
    username: str
    event_type: EventType


class Severity(IntEnum):
    """Gravité d'une alerte.

    IntEnum : chaque niveau est aussi un entier, donc les niveaux se comparent
    (LOW < CRITICAL) et le tri des alertes par gravité est immédiat.
    """

    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


@dataclass(frozen=True, slots=True)
class Alert:
    """Alerte levée par un détecteur. Immuable, comme LogEntry."""

    severity: Severity
    rule: str  # type de règle, par exemple "BRUTE_FORCE"
    ip: str
    event_count: int  # nombre d'événements du journal à l'origine de l'alerte
    start: datetime  # période concernée : date du premier événement...
    end: datetime  # ... et date du dernier
    description: str
