"""Tests de l'étape 1 : parsing et modélisation."""

import dataclasses
import types
from datetime import datetime

import pytest

from sshdetect.models import EventType, LogEntry
from sshdetect.parser import DEFAULT_YEAR, LogParser


@pytest.fixture
def parser(tmp_path):
    """Parseur utilisé ligne par ligne avec parse_line (le fichier n'est pas lu)."""
    return LogParser(tmp_path / "non_lu.log")


# Un test par type d'événement. Lignes réelles de SSH_2k.log (serveur « LabSZ »)
# et exemples de l'énoncé (serveur « LabSZ-server ») : le nom du serveur ne compte pas.
@pytest.mark.parametrize(
    ("line", "expected"),
    [
        pytest.param(
            "Dec 10 07:13:43 LabSZ sshd[24227]: Failed password for root "
            "from 5.36.59.76 port 42393 ssh2",
            LogEntry(datetime(DEFAULT_YEAR, 12, 10, 7, 13, 43), "5.36.59.76", "root",
                     EventType.FAILED_PASSWORD),
            id="echec-utilisateur-existant",
        ),
        pytest.param(
            "Dec 10 06:55:46 LabSZ-server sshd[24200]: Failed password for invalid user webmaster "
            "from 173.234.31.186 port 38926 ssh2",
            LogEntry(datetime(DEFAULT_YEAR, 12, 10, 6, 55, 46), "173.234.31.186", "webmaster",
                     EventType.FAILED_PASSWORD_INVALID_USER),
            id="echec-utilisateur-invalide",
        ),
        pytest.param(
            "Dec 10 07:08:28 LabSZ-server sshd[24208]: Accepted password for fztu "
            "from 119.137.62.142 port 49116 ssh2",
            LogEntry(datetime(DEFAULT_YEAR, 12, 10, 7, 8, 28), "119.137.62.142", "fztu",
                     EventType.ACCEPTED),
            id="connexion-reussie",
        ),
        pytest.param(
            "Dec 10 06:55:46 LabSZ sshd[24200]: Invalid user webmaster from 173.234.31.186",
            LogEntry(datetime(DEFAULT_YEAR, 12, 10, 6, 55, 46), "173.234.31.186", "webmaster",
                     EventType.INVALID_USER),
            id="utilisateur-inexistant",
        ),
    ],
)
def test_un_test_par_type_d_evenement(parser, line, expected):
    assert parser.parse_line(line) == [expected]


@pytest.mark.parametrize(
    "line",
    [
        pytest.param("", id="ligne-vide"),
        pytest.param("texte sans rapport avec un log", id="texte-quelconque"),
        pytest.param(
            "Feb 30 10:00:00 LabSZ sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2",
            id="date-impossible",
        ),
        pytest.param(
            "Dec 10 10:00:00 LabSZ sshd[1]: Failed password for root from 1.2.3 port 22 ssh2",
            id="ip-incomplete",
        ),
        pytest.param(
            "Dec 10 11:04:43 LabSZ sshd[25541]: Received disconnect from 183.62.140.253: "
            "11: Bye Bye [preauth]",
            id="ligne-non-pertinente",
        ),
    ],
)
def test_ligne_mal_formee_ignoree_sans_erreur(parser, line):
    assert parser.parse_line(line) == []


def test_comptage_des_lignes(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text(
        "Dec 10 07:13:43 LabSZ sshd[24227]: Failed password for root from 5.36.59.76 port 42393 ssh2\n"
        "ligne corrompue\n"
        "Dec 10 09:32:20 LabSZ sshd[24680]: Accepted password for fztu from 119.137.62.142 port 49116 ssh2\n"
        "Dec 10 11:04:43 LabSZ sshd[25541]: Received disconnect from 183.62.140.253: 11: Bye Bye [preauth]\n",
        encoding="utf-8",
    )
    parser = LogParser(log)

    entries = list(parser.parse())

    assert len(entries) == 2
    assert (parser.lines_read, parser.lines_matched, parser.lines_ignored) == (4, 2, 2)


def test_message_repete_donne_n_echecs(parser):
    line = ("Dec 10 07:13:56 LabSZ sshd[24227]: message repeated 5 times: "
            "[ Failed password for root from 5.36.59.76 port 42393 ssh2]")

    entries = parser.parse_line(line)

    assert len(entries) == 5
    assert {(e.ip, e.username, e.event_type) for e in entries} == {
        ("5.36.59.76", "root", EventType.FAILED_PASSWORD)
    }


def test_choix_de_l_annee(parser):
    decembre = parser.parse_line("Dec 31 23:59:59 LabSZ sshd[1]: Invalid user test from 1.2.3.4")
    janvier = parser.parse_line("Jan  1 00:00:01 LabSZ sshd[2]: Invalid user test from 1.2.3.4")

    assert decembre[0].timestamp == datetime(DEFAULT_YEAR, 12, 31, 23, 59, 59)
    assert janvier[0].timestamp == datetime(DEFAULT_YEAR + 1, 1, 1, 0, 0, 1)


def test_parse_est_un_generateur(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text("", encoding="utf-8")

    assert isinstance(LogParser(log).parse(), types.GeneratorType)


def test_log_entry_est_immuable():
    entry = LogEntry(datetime(DEFAULT_YEAR, 12, 10), "1.2.3.4", "root", EventType.FAILED_PASSWORD)

    with pytest.raises(dataclasses.FrozenInstanceError):
        entry.ip = "5.6.7.8"
