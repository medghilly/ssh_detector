"""Tests de l'étape 2 : moteur de détection, sur des événements construits à la main."""

from datetime import datetime, timedelta

import pytest

from sshdetect.detectors import (
    BruteForceDetector,
    CompromiseDetector,
    DetectionEngine,
    Detector,
    UserEnumerationDetector,
)
from sshdetect.models import Alert, EventType, LogEntry, Severity

T0 = datetime(2024, 12, 10, 10, 0, 0)
IP = "10.0.0.1"
AUTRE_IP = "10.0.0.2"

ECHEC = EventType.FAILED_PASSWORD
ECHEC_INVALIDE = EventType.FAILED_PASSWORD_INVALID_USER
INVALIDE = EventType.INVALID_USER
SUCCES = EventType.ACCEPTED


def at(minutes: int, seconds: int = 0) -> datetime:
    """Date située `minutes` (et `seconds`) après T0."""
    return T0 + timedelta(minutes=minutes, seconds=seconds)


def event(minutes: int, kind: EventType = ECHEC, ip: str = IP, user: str = "root",
          seconds: int = 0) -> LogEntry:
    return LogEntry(at(minutes, seconds), ip, user, kind)


def echecs(*minutes: int, ip: str = IP) -> list[LogEntry]:
    """Un échec de mot de passe à chacune des minutes données."""
    return [event(m, ip=ip) for m in minutes]


def resume(alerts: list[Alert]) -> list[tuple]:
    """Champs d'une alerte à vérifier, sans la description (texte libre)."""
    return [(a.severity, a.rule, a.ip, a.event_count, a.start, a.end) for a in alerts]


# --- BruteForceDetector, avec N = 3 échecs et T = 10 min ---------------------

@pytest.fixture
def force_brute():
    return BruteForceDetector(threshold=3, window_minutes=10)


def test_force_brute_positif(force_brute):
    alerts = force_brute.detect(echecs(0, 4, 9))

    assert resume(alerts) == [(Severity.MEDIUM, "BRUTE_FORCE", IP, 3, at(0), at(9))]


def test_force_brute_negatif_echecs_trop_etales(force_brute):
    # 3 échecs au total, mais jamais 3 dans une même fenêtre de 10 minutes.
    assert force_brute.detect(echecs(0, 6, 12)) == []


@pytest.mark.parametrize(("nb_echecs", "nb_alertes"), [(2, 0), (3, 1)], ids=["N-1", "N"])
def test_force_brute_limite_du_seuil(force_brute, nb_echecs, nb_alertes):
    assert len(force_brute.detect(echecs(*range(nb_echecs)))) == nb_alertes


@pytest.mark.parametrize(("secondes", "nb_alertes"), [(0, 1), (1, 0)], ids=["T", "T+1s"])
def test_force_brute_limite_de_la_fenetre(force_brute, secondes, nb_alertes):
    # Premier et dernier échec séparés d'exactement T : même fenêtre (borne incluse).
    entries = echecs(0, 5) + [event(10, seconds=secondes)]

    assert len(force_brute.detect(entries)) == nb_alertes


def test_force_brute_ne_cumule_pas_deux_ip(force_brute):
    entries = [event(0, ip=IP), event(1, ip=AUTRE_IP), event(2, ip=IP), event(3, ip=AUTRE_IP)]

    assert force_brute.detect(entries) == []


def test_force_brute_une_seule_alerte_par_rafale(force_brute):
    alerts = force_brute.detect(echecs(*range(30)))  # un échec par minute pendant 30 min

    assert resume(alerts) == [(Severity.HIGH, "BRUTE_FORCE", IP, 30, at(0), at(29))]


def test_force_brute_deux_rafales_separees_par_un_silence(force_brute):
    alerts = force_brute.detect(echecs(0, 1, 2, 20, 21, 22))

    assert [(a.start, a.end) for a in alerts] == [(at(0), at(2)), (at(20), at(22))]


def test_force_brute_compte_seulement_les_echecs(force_brute):
    entries = [event(0), event(1, kind=SUCCES), event(2, kind=INVALIDE),
               event(3, kind=ECHEC_INVALIDE), event(4)]

    alerts = force_brute.detect(entries)

    # 3 échecs (ECHEC, ECHEC_INVALIDE, ECHEC) : SUCCES et INVALIDE ne comptent pas.
    assert [a.event_count for a in alerts] == [3]


def test_force_brute_entrees_dans_le_desordre(force_brute):
    assert resume(force_brute.detect(echecs(9, 0, 4))) == resume(force_brute.detect(echecs(0, 4, 9)))


# --- UserEnumerationDetector, avec K = 3 noms ---------------------------------

@pytest.fixture
def enumeration():
    return UserEnumerationDetector(min_users=3)


def test_enumeration_positif(enumeration):
    entries = [
        event(0, kind=INVALIDE, user="oracle"),
        event(1, kind=ECHEC_INVALIDE, user="oracle"),
        event(2, kind=ECHEC, user="root"),
        event(5, kind=INVALIDE, user="test"),
    ]

    alerts = enumeration.detect(entries)

    assert resume(alerts) == [(Severity.LOW, "USER_ENUMERATION", IP, 4, at(0), at(5))]


def test_enumeration_negatif_meme_nom_repete(enumeration):
    entries = [event(m, user="root") for m in range(10)]

    assert enumeration.detect(entries) == []


@pytest.mark.parametrize(("nb_noms", "attendu"),
                         [(2, []), (3, [Severity.LOW]), (6, [Severity.MEDIUM])],
                         ids=["K-1", "K", "2K"])
def test_enumeration_limite_du_seuil(enumeration, nb_noms, attendu):
    entries = [event(i, user=f"user{i}") for i in range(nb_noms)]

    assert [a.severity for a in enumeration.detect(entries)] == attendu


def test_enumeration_ne_cumule_pas_deux_ip(enumeration):
    entries = [event(0, user="a"), event(1, user="b"), event(2, user="c", ip=AUTRE_IP)]

    assert enumeration.detect(entries) == []


def test_enumeration_ignore_les_connexions_reussies(enumeration):
    entries = [event(0, user="a"), event(1, user="b"), event(2, kind=SUCCES, user="c")]

    assert enumeration.detect(entries) == []


# --- CompromiseDetector, avec N = 3 échecs et T = 10 min ----------------------

@pytest.fixture
def compromission():
    return CompromiseDetector(threshold=3, window_minutes=10)


def test_compromission_positif(compromission):
    entries = echecs(0, 1, 2) + [event(3, kind=SUCCES, user="admin")]

    alerts = compromission.detect(entries)

    assert resume(alerts) == [(Severity.CRITICAL, "COMPROMISE", IP, 4, at(0), at(3))]
    assert "admin" in alerts[0].description


def test_compromission_negatif_succes_sans_echec(compromission):
    assert compromission.detect([event(0, kind=SUCCES)]) == []


def test_compromission_negatif_echecs_d_une_autre_ip(compromission):
    entries = echecs(0, 1, 2, ip=AUTRE_IP) + [event(3, kind=SUCCES)]

    assert compromission.detect(entries) == []


def test_compromission_negatif_echecs_apres_le_succes(compromission):
    entries = [event(0, kind=SUCCES)] + echecs(1, 2, 3)

    assert compromission.detect(entries) == []


@pytest.mark.parametrize(("nb_echecs", "nb_alertes"), [(2, 0), (3, 1)], ids=["N-1", "N"])
def test_compromission_limite_du_seuil(compromission, nb_echecs, nb_alertes):
    entries = echecs(*range(nb_echecs)) + [event(5, kind=SUCCES)]

    assert len(compromission.detect(entries)) == nb_alertes


@pytest.mark.parametrize(("secondes", "nb_alertes"), [(0, 1), (1, 0)], ids=["T", "T+1s"])
def test_compromission_limite_de_la_fenetre(compromission, secondes, nb_alertes):
    # Succès exactement T après le premier échec : il est encore dans la fenêtre.
    entries = echecs(0, 1, 2) + [event(10, kind=SUCCES, seconds=secondes)]

    assert len(compromission.detect(entries)) == nb_alertes


def test_compromission_un_succes_remet_la_serie_a_zero(compromission):
    entries = echecs(0, 1) + [event(2, kind=SUCCES)] + echecs(3) + [event(4, kind=SUCCES)]

    assert compromission.detect(entries) == []


# --- Detector et DetectionEngine ----------------------------------------------

class FauxDetecteur(Detector):
    """Détecteur de test : renvoie des alertes fixées à l'avance et garde ce qu'il a reçu."""

    rule = "FAUX"

    def __init__(self, alerts: list[Alert]) -> None:
        self.alerts = alerts
        self.recus: list[LogEntry] = []

    def detect(self, entries):
        self.recus = list(entries)
        return self.alerts


def alerte(severity: Severity, minutes: int) -> Alert:
    return Alert(severity, "FAUX", IP, 1, at(minutes), at(minutes), "test")


def test_detector_est_abstraite():
    with pytest.raises(TypeError):
        Detector()


def test_moteur_trie_par_severite_puis_par_date():
    low, critical = alerte(Severity.LOW, 0), alerte(Severity.CRITICAL, 5)
    medium_tot, medium_tard = alerte(Severity.MEDIUM, 1), alerte(Severity.MEDIUM, 9)
    moteur = DetectionEngine([FauxDetecteur([low, medium_tard]), FauxDetecteur([critical, medium_tot])])

    assert moteur.run([]) == [critical, medium_tot, medium_tard, low]


def test_moteur_chaque_detecteur_voit_tous_les_evenements():
    premier, second = FauxDetecteur([]), FauxDetecteur([])
    entries = echecs(0, 1, 2)

    DetectionEngine([premier, second]).run(iter(entries))  # un itérateur s'épuise en un passage

    assert premier.recus == second.recus == entries
