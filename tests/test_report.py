"""Tests de l'étape 3 : validation des entrées et génération du rapport."""

import pytest

import report
from sshdetect.integrity import sha256_file


def failed_line(second: int, user: str = "root") -> str:
    return (f"Dec 10 07:13:{second:02d} LabSZ sshd[1]: Failed password for {user} "
            "from 5.36.59.76 port 42393 ssh2\n")


@pytest.fixture
def log_file(tmp_path):
    """Petit journal : 6 échecs en quelques secondes depuis la même IP."""
    path = tmp_path / "auth.log"
    path.write_text("".join(failed_line(s) for s in range(6)), encoding="utf-8")
    return path


def run(log_file, output_dir, *options: str) -> int:
    return report.main([str(log_file), "--output-dir", str(output_dir), *options])


@pytest.mark.parametrize("options", [
    ["--threshold", "0"],
    ["--threshold", "abc"],
    ["--window", "0"],
    ["--window", "1441"],
    ["--users", "1"],
])
def test_parametre_invalide_refuse(log_file, tmp_path, options):
    with pytest.raises(SystemExit) as exit_info:
        run(log_file, tmp_path / "sortie", *options)

    assert exit_info.value.code == 2  # code d'erreur d'argparse, sans trace Python


def test_fichier_introuvable_refuse(tmp_path):
    with pytest.raises(SystemExit) as exit_info:
        run(tmp_path / "absent.log", tmp_path / "sortie")

    assert exit_info.value.code == 2


def test_dossier_de_sortie_qui_est_un_fichier_refuse(log_file):
    with pytest.raises(SystemExit) as exit_info:
        run(log_file, log_file)

    assert exit_info.value.code == 2


def test_execution_nominale(log_file, tmp_path):
    sortie = tmp_path / "sortie" / "sous-dossier"  # créé s'il n'existe pas

    assert run(log_file, sortie) == 0

    texte = (sortie / "rapport.html").read_text(encoding="utf-8")
    assert texte.startswith("<!DOCTYPE html>")
    assert sha256_file(log_file) in texte
    assert "Date de l'analyse" in texte
    assert "BRUTE_FORCE" in texte
    assert texte.count("<li>") == 3  # les trois recommandations
    assert texte.count("data:image/png;base64,") == 2  # graphiques intégrés à la page
    assert (sortie / "top_ips.png").is_file()  # et aussi enregistrés en fichiers image
    assert (sortie / "repartition_horaire.png").is_file()


def test_nom_d_utilisateur_hostile_neutralise(tmp_path):
    hostile = "<script>alert(1)</script>"
    journal = tmp_path / "auth.log"
    journal.write_text("".join(failed_line(s, user=hostile) for s in range(3)), encoding="utf-8")

    run(journal, tmp_path / "sortie")

    texte = (tmp_path / "sortie" / "rapport.html").read_text(encoding="utf-8")
    assert "<script" not in texte  # aucun script ne peut s'exécuter
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in texte  # le nom reste lisible
    assert "Content-Security-Policy" in texte  # seconde ligne de défense


def test_tableau_html_echappe_par_defaut():
    donnees = report.html_table(["Nom"], [["<i>x</i>"]])
    fragment_sur = report.html_table(["Nom"], [[report.Html("<i>x</i>")]])

    assert "&lt;i&gt;x&lt;/i&gt;" in donnees  # une donnée est toujours échappée
    assert "<i>x</i>" in fragment_sur  # seul un fragment Html construit par le programme passe
