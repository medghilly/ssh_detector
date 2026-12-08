"""Analyse statistique (pandas) et graphiques (matplotlib) des événements (étape 3).

Définitions retenues, cohérentes avec les détecteurs :
- échec d'authentification : FAILED_PASSWORD ou FAILED_PASSWORD_INVALID_USER ;
- tentative de connexion : un échec ou une connexion réussie (ACCEPTED).
INVALID_USER n'entre dans aucun calcul : la même tentative est déjà comptée par
son « Failed password for invalid user ».
"""

from collections.abc import Iterable
from pathlib import Path

import pandas as pd
from matplotlib.axes import Axes
from matplotlib.figure import Figure

from sshdetect.detectors import FAILURE_TYPES
from sshdetect.models import EventType, LogEntry

FAILURE_NAMES = sorted(event_type.name for event_type in FAILURE_TYPES)
ATTEMPT_NAMES = [*FAILURE_NAMES, EventType.ACCEPTED.name]

# Couleurs des graphiques : une seule série, donc une seule teinte et pas de légende ;
# texte gris neutre et grille discrète pour que les barres restent l'élément principal.
BAR_COLOR = "#257de0"
TEXT_COLOR = "#191919"
SECONDARY_TEXT_COLOR = "#666666"
GRID_COLOR = "#e7e7e7"
AXIS_COLOR = "#c2c2c2"


def to_dataframe(entries: Iterable[LogEntry]) -> pd.DataFrame:
    """Une ligne par événement : timestamp, ip, username, event_type (nom du type)."""
    df = pd.DataFrame(
        [(e.timestamp, e.ip, e.username, e.event_type.name) for e in entries],
        columns=["timestamp", "ip", "username", "event_type"],
    )
    # Garantit une colonne de dates même sans aucun événement (sinon .dt échoue).
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    return df


def failures(df: pd.DataFrame) -> pd.DataFrame:
    """Sous-tableau des échecs d'authentification."""
    return df[df["event_type"].isin(FAILURE_NAMES)]


def top_failed_ips(df: pd.DataFrame, n: int = 10) -> pd.Series:
    """Les n adresses IP qui cumulent le plus d'échecs (IP -> nombre d'échecs)."""
    return failures(df)["ip"].value_counts().head(n)


def hourly_distribution(df: pd.DataFrame) -> pd.Series:
    """Nombre de tentatives de connexion pour chaque heure de 0 à 23 (heures vides : 0)."""
    attempts = df[df["event_type"].isin(ATTEMPT_NAMES)]
    counts = attempts["timestamp"].dt.hour.value_counts()
    return counts.reindex(range(24), fill_value=0).rename_axis("heure")


def top_usernames(df: pd.DataFrame, n: int = 10) -> pd.Series:
    """Les n noms d'utilisateur les plus visés par des échecs (nom -> nombre d'échecs)."""
    return failures(df)["username"].value_counts().head(n)


def invalid_user_ratio(df: pd.DataFrame) -> float:
    """Part des échecs qui visent un utilisateur inexistant, entre 0 et 1."""
    failed = failures(df)
    if failed.empty:
        return 0.0
    return float((failed["event_type"] == EventType.FAILED_PASSWORD_INVALID_USER.name).mean())


def _new_figure() -> tuple[Figure, Axes]:
    """Figure sans pyplot : aucun état global ni fenêtre, seulement un fichier image."""
    figure = Figure(figsize=(9, 5), layout="constrained")
    axes = figure.subplots()
    for side in ("top", "right"):
        axes.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        axes.spines[side].set_color(AXIS_COLOR)
    axes.tick_params(colors=SECONDARY_TEXT_COLOR)
    axes.set_axisbelow(True)  # la grille passe derrière les barres
    return figure, axes


def _label(axes: Axes, title: str, xlabel: str, ylabel: str) -> None:
    axes.set_title(title, color=TEXT_COLOR, loc="left", fontsize=13, pad=12)
    axes.set_xlabel(xlabel, color=SECONDARY_TEXT_COLOR)
    axes.set_ylabel(ylabel, color=SECONDARY_TEXT_COLOR)


def plot_top_ips(top_ips: pd.Series, path: Path) -> Path:
    """Barres horizontales : la plus active en haut, valeur au bout de chaque barre."""
    figure, axes = _new_figure()
    ips, counts = list(top_ips.index[::-1]), list(top_ips.to_numpy()[::-1])
    bars = axes.barh(ips, counts, height=0.6, color=BAR_COLOR)
    axes.bar_label(bars, padding=4, color=TEXT_COLOR)
    axes.grid(axis="x", color=GRID_COLOR, linewidth=1)
    _label(axes, "Top 10 des adresses IP par nombre d'échecs d'authentification",
           "Nombre d'échecs d'authentification (échecs)", "Adresse IP source")
    figure.savefig(path, dpi=150)
    return path


def plot_hourly(hourly: pd.Series, path: Path) -> Path:
    """Colonnes : une par heure de la journée, de 0 h à 23 h."""
    figure, axes = _new_figure()
    axes.bar(hourly.index, hourly.to_numpy(), width=0.7, color=BAR_COLOR)
    axes.set_xticks(range(24))
    axes.set_xlim(-0.6, 23.6)
    axes.grid(axis="y", color=GRID_COLOR, linewidth=1)
    _label(axes, "Répartition horaire des tentatives de connexion SSH",
           "Heure de la journée (h, heure du serveur)", "Nombre de tentatives (échecs et succès)")
    figure.savefig(path, dpi=150)
    return path
