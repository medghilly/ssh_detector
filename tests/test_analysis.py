"""Tests de l'étape 3 : statistiques pandas, graphiques et empreinte SHA-256."""

import hashlib
from datetime import datetime

import pytest

from sshdetect import analysis
from sshdetect.integrity import sha256_file
from sshdetect.models import EventType, LogEntry


def entry(hour: int, ip: str, user: str, kind: EventType) -> LogEntry:
    return LogEntry(datetime(2024, 12, 10, hour, 0, 0), ip, user, kind)


@pytest.fixture
def df():
    return analysis.to_dataframe([
        entry(7, "1.1.1.1", "root", EventType.FAILED_PASSWORD),
        entry(7, "1.1.1.1", "root", EventType.FAILED_PASSWORD),
        entry(8, "1.1.1.1", "oracle", EventType.FAILED_PASSWORD_INVALID_USER),
        entry(8, "2.2.2.2", "admin", EventType.FAILED_PASSWORD),
        entry(9, "2.2.2.2", "oracle", EventType.INVALID_USER),  # n'entre dans aucun calcul
        entry(9, "3.3.3.3", "alice", EventType.ACCEPTED),
    ])


def test_top_des_ip_en_echecs(df):
    assert analysis.top_failed_ips(df).to_dict() == {"1.1.1.1": 3, "2.2.2.2": 1}
    assert list(analysis.top_failed_ips(df, n=1).index) == ["1.1.1.1"]


def test_repartition_horaire(df):
    hourly = analysis.hourly_distribution(df)

    assert list(hourly.index) == list(range(24))  # les 24 heures, même vides
    assert (hourly[7], hourly[8], hourly[9]) == (2, 2, 1)  # à 9 h : le seul succès
    assert hourly.sum() == 5


def test_noms_d_utilisateur_les_plus_cibles(df):
    assert analysis.top_usernames(df).to_dict() == {"root": 2, "oracle": 1, "admin": 1}


def test_proportion_d_echecs_sur_utilisateurs_invalides(df):
    assert analysis.invalid_user_ratio(df) == pytest.approx(1 / 4)


def test_journal_sans_evenement():
    df = analysis.to_dataframe([])

    assert analysis.top_failed_ips(df).empty
    assert analysis.hourly_distribution(df).sum() == 0
    assert analysis.invalid_user_ratio(df) == 0.0


def test_graphiques_enregistres_en_png(df, tmp_path):
    paths = [
        analysis.plot_top_ips(analysis.top_failed_ips(df), tmp_path / "ips.png"),
        analysis.plot_hourly(analysis.hourly_distribution(df), tmp_path / "heures.png"),
    ]

    for path in paths:
        assert path.read_bytes().startswith(b"\x89PNG")  # signature d'un fichier PNG


def test_sha256_valeur_de_reference(tmp_path):
    fichier = tmp_path / "abc.txt"
    fichier.write_bytes(b"abc")

    # Vecteur de test officiel de SHA-256 (FIPS 180-2) pour le message « abc ».
    assert sha256_file(fichier) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_sha256_lecture_par_blocs(tmp_path):
    donnees = bytes(range(256)) * 1000  # 256 000 octets, soit 256 blocs de 1 000
    fichier = tmp_path / "gros.log"
    fichier.write_bytes(donnees)

    assert sha256_file(fichier, chunk_size=1000) == hashlib.sha256(donnees).hexdigest()
