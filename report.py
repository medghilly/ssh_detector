"""Point d'entrée : analyse un journal SSH et produit un rapport HTML.

Exemple : python report.py data/SSH_2k.log --threshold 5 --window 10 --users 5

Le dossier de sortie (--output-dir, « rapport » par défaut) reçoit rapport.html
et les deux graphiques en PNG. Le rapport intègre ces graphiques : c'est un
fichier unique, lisible dans n'importe quel navigateur, même déplacé seul.
Les valeurs par défaut des seuils sont justifiées dans sshdetect/detectors.py.
"""

import argparse
import base64
import html
from collections import Counter
from collections.abc import Callable, Iterable
from datetime import datetime
from pathlib import Path

import pandas as pd

from sshdetect import analysis
from sshdetect.detectors import (
    DEFAULT_THRESHOLD,
    DEFAULT_USERS,
    DEFAULT_WINDOW_MINUTES,
    BruteForceDetector,
    CompromiseDetector,
    DetectionEngine,
    UserEnumerationDetector,
)
from sshdetect.integrity import sha256_file
from sshdetect.models import Alert, EventType, Severity
from sshdetect.parser import DEFAULT_YEAR, LogParser

DEFAULT_OUTPUT_DIR = "rapport"
MAX_WINDOW_MINUTES = 1440  # une journée : au-delà, parler de « rafale » n'a plus de sens
REPORT_FILE = "rapport.html"
TOP_IPS_FILE = "top_ips.png"
HOURLY_FILE = "repartition_horaire.png"
TITLE = "Rapport d'analyse des tentatives d'intrusion SSH"

# Seconde ligne de défense contre l'injection de code (XSS) : le navigateur refuse
# tout script et toute ressource externe ; seuls le style intégré et les images
# intégrées (data:) sont autorisés.
CONTENT_SECURITY_POLICY = "default-src 'none'; img-src data:; style-src 'unsafe-inline'"

CSS = """
:root { --ink: #191919; --muted: #5f6670; --navy: #1b2f4e; --accent: #257de0;
        --accent-dark: #1757ac; --rule: #d9dee5; --zebra: #f6f7f9; }
* { box-sizing: border-box; }
body { margin: 0; background: #f3f5f8; color: var(--ink); line-height: 1.55;
       font-family: "Segoe UI", system-ui, -apple-system, Roboto, "Helvetica Neue", Arial, sans-serif; }
header { background: var(--navy); color: #fff; padding: 40px 24px 30px;
         border-bottom: 4px solid var(--accent); }
header > div, main, footer { max-width: 1040px; margin: 0 auto; }
.eyebrow { margin: 0 0 8px; color: #9dc8f7; font-size: .8rem; font-weight: 600;
           letter-spacing: .06em; text-transform: uppercase; }
h1 { margin: 0; font-size: 2rem; line-height: 1.2; }
.meta { margin: 10px 0 0; color: #cce3fd; }
main { padding: 0 24px 40px; }
section { background: #fff; border: 1px solid var(--rule); border-radius: 8px;
          padding: 24px 28px; margin-top: 24px; }
h2 { margin: 0 0 14px; color: var(--navy); font-size: 1.35rem; }
h3 { margin: 26px 0 10px; color: var(--accent-dark); font-size: 1.05rem; }
.tiles { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
         gap: 12px; margin-bottom: 20px; }
.tile { background: var(--zebra); border-radius: 6px; padding: 14px 16px; }
.tile .value { display: block; font-size: 1.8rem; font-weight: 700; color: var(--navy); }
.tile .label { color: var(--muted); font-size: .88rem; }
.table-scroll { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-size: .92rem; }
th { background: var(--navy); color: #fff; text-align: left; font-weight: 600; padding: 8px 10px; }
td { padding: 7px 10px; border-bottom: 1px solid var(--rule); vertical-align: top; }
tbody tr:nth-child(even) { background: var(--zebra); }
.num { text-align: right; font-variant-numeric: tabular-nums; }
.badge { display: inline-block; min-width: 78px; padding: 2px 8px; border-radius: 4px;
         text-align: center; font-size: .8rem; font-weight: 700; }
.badge.critical { background: #dc3c3d; color: #fff; }
.badge.high { background: #f18a59; color: var(--ink); }
.badge.medium { background: #fbb315; color: var(--ink); }
.badge.low { background: #e2e5ea; color: var(--ink); }
dl.facts { display: grid; grid-template-columns: max-content 1fr; gap: 6px 18px; margin: 0 0 14px; }
dl.facts dt { color: var(--muted); }
dl.facts dd { margin: 0; }
code { font-family: Consolas, Menlo, monospace; font-size: .9em; background: var(--zebra);
       padding: 1px 5px; border-radius: 3px; overflow-wrap: anywhere; }
figure { margin: 12px 0 16px; }
figure img { max-width: 100%; height: auto; border: 1px solid var(--rule); border-radius: 6px; }
figcaption, .note { color: var(--muted); font-size: .9rem; }
ol.recommendations li { margin-bottom: 12px; }
footer { padding: 0 24px 32px; color: var(--muted); font-size: .85rem; }
@media print {
  body { background: #fff; }
  main, footer { padding-left: 0; padding-right: 0; }
  section { border: none; padding: 0; }
  header, th, .badge { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
  /* Sur papier rien ne défile : le tableau doit tenir dans la largeur de la page. */
  .table-scroll { overflow: visible; }
  table { font-size: .78rem; }
  th, td { padding: 5px 6px; }
  .badge { min-width: 0; }
  tr, figure { break-inside: avoid; }
  h2, h3 { break-after: avoid; }  /* un titre reste avec ce qui le suit */
}
"""


# --- Validation des entrées de la ligne de commande -------------------------

def bounded_int(minimum: int, maximum: int | None = None) -> Callable[[str], int]:
    """Fabrique un type argparse qui accepte un entier entre minimum et maximum."""
    def convert(text: str) -> int:
        try:
            value = int(text)
        except ValueError:
            raise argparse.ArgumentTypeError(f"« {text} » n'est pas un nombre entier") from None
        if value < minimum or (maximum is not None and value > maximum):
            limits = f"entre {minimum} et {maximum}" if maximum is not None else f"au moins {minimum}"
            raise argparse.ArgumentTypeError(f"{value} refusé : la valeur doit valoir {limits}")
        return value
    return convert


def existing_file(text: str) -> Path:
    """Type argparse : le journal doit être un fichier existant."""
    path = Path(text)
    if not path.is_file():
        raise argparse.ArgumentTypeError(f"fichier introuvable : {text}")
    return path


def output_directory(text: str) -> Path:
    """Type argparse : dossier de sortie, refusé s'il désigne un fichier existant."""
    path = Path(text)
    if path.exists() and not path.is_dir():
        raise argparse.ArgumentTypeError(f"{text} existe déjà et n'est pas un dossier")
    return path


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Détecte les attaques par force brute dans un journal SSH "
                    "et produit un rapport HTML.",
    )
    parser.add_argument("logfile", type=existing_file, help="fichier de logs SSH à analyser")
    parser.add_argument(
        "--threshold", type=bounded_int(1), default=DEFAULT_THRESHOLD, metavar="N",
        help="nombre minimal d'échecs depuis une IP dans la fenêtre (défaut : %(default)s)",
    )
    parser.add_argument(
        "--window", type=bounded_int(1, MAX_WINDOW_MINUTES), default=DEFAULT_WINDOW_MINUTES,
        metavar="T",
        help=f"durée de la fenêtre glissante, en minutes, de 1 à {MAX_WINDOW_MINUTES} "
             "(défaut : %(default)s)",
    )
    parser.add_argument(
        "--users", type=bounded_int(2), default=DEFAULT_USERS, metavar="K",
        help="nombre minimal de noms d'utilisateur distincts par IP (défaut : %(default)s)",
    )
    parser.add_argument(
        "--output-dir", type=output_directory, default=Path(DEFAULT_OUTPUT_DIR),
        metavar="DOSSIER",
        help="dossier qui reçoit le rapport et les graphiques (défaut : %(default)s)",
    )
    return parser


# --- Rendu HTML -------------------------------------------------------------

class Html(str):
    """Fragment HTML construit par ce programme : il est déjà sûr et n'est pas échappé."""


def to_html(value: object) -> str:
    """Convertit une valeur en HTML sûr : tout est échappé, sauf les fragments Html.

    Le nom d'utilisateur est choisi par l'attaquant : sans échappement, un nom
    comme « <script>…</script> » s'exécuterait à l'ouverture du rapport (XSS).
    Échapper par défaut évite d'oublier une valeur.
    """
    return value if isinstance(value, Html) else html.escape(str(value))


def html_table(headers: list[str], rows: Iterable[Iterable[object]],
               numeric: Iterable[int] = ()) -> Html:
    """Tableau HTML ; les colonnes `numeric` sont alignées à droite."""
    numeric = set(numeric)

    def cell(tag: str, index: int, value: object) -> str:
        css = ' class="num"' if index in numeric else ""
        return f"<{tag}{css}>{to_html(value)}</{tag}>"

    head = "".join(cell("th", i, header) for i, header in enumerate(headers))
    body = "".join("<tr>" + "".join(cell("td", i, value) for i, value in enumerate(row)) + "</tr>"
                   for row in rows)
    return Html(f'<div class="table-scroll"><table><thead><tr>{head}</tr></thead>'
                f"<tbody>{body}</tbody></table></div>")


def badge(severity: Severity) -> Html:
    """Étiquette colorée ; le nom du niveau reste écrit (la couleur seule ne suffit pas)."""
    return Html(f'<span class="badge {severity.name.lower()}">{severity.name}</span>')


def code(text: str) -> Html:
    return Html(f"<code>{html.escape(text)}</code>")


def embedded_png(path: Path, alt: str) -> Html:
    """Image PNG intégrée à la page (base64) : le rapport reste un fichier unique."""
    data = base64.b64encode(path.read_bytes()).decode("ascii")
    return Html(f'<img src="data:image/png;base64,{data}" alt="{html.escape(alt)}">')


def figure(path: Path, alt: str, caption: str) -> Html:
    return Html(f"<figure>{embedded_png(path, alt)}"
                f"<figcaption>{html.escape(caption)}</figcaption></figure>")


def tile(value: object, label: str) -> Html:
    return Html(f'<div class="tile"><span class="value">{to_html(value)}</span>'
                f'<span class="label">{html.escape(label)}</span></div>')


def section(title: str, *content: str) -> Html:
    return Html(f"<section><h2>{html.escape(title)}</h2>\n" + "\n".join(content) + "\n</section>")


def format_ratio(ratio: float) -> str:
    """Proportion (entre 0 et 1) en pourcentage au format français : « 26,4 % »."""
    return f"{100 * ratio:.1f} %".replace(".", ",")


def percent(part: int, total: int) -> str:
    """Part de `part` dans `total`, « 0,0 % » si le total est nul."""
    return format_ratio(part / total if total else 0.0)


def render_html(log_path: Path, digest: str, analysed_at: datetime,
                args: argparse.Namespace, log_parser: LogParser,
                df: pd.DataFrame, alerts: list[Alert], image_dir: Path) -> str:
    """Construit la page HTML complète du rapport."""
    failed = analysis.failures(df)
    total_failures = len(failed)
    accepted = int((df["event_type"] == EventType.ACCEPTED.name).sum())
    root_failures = int((failed["username"] == "root").sum())
    invalid_ratio = analysis.invalid_user_ratio(df)
    top_ips = analysis.top_failed_ips(df)
    top_users = analysis.top_usernames(df)
    hourly = analysis.hourly_distribution(df)
    by_severity = Counter(alert.severity for alert in alerts)
    brute_force_ips = {alert.ip for alert in alerts if alert.rule == BruteForceDetector.rule}
    period = (f"du {df['timestamp'].min()} au {df['timestamp'].max()}" if not df.empty
              else "aucun événement reconnu")

    top_ip_share = percent(int(top_ips.iloc[0]) if not top_ips.empty else 0, total_failures)
    severity_summary = ", ".join(f"{by_severity[s]} {s.name}" for s in reversed(Severity))

    summary = section(
        "Résumé chiffré",
        Html('<div class="tiles">'
             + tile(len(alerts), f"alertes ({severity_summary})")
             + tile(total_failures, "échecs d'authentification")
             + tile(failed["ip"].nunique(), "adresses IP à l'origine d'échecs")
             + tile(format_ratio(invalid_ratio), "des échecs visent un compte inexistant")
             + "</div>"),
        html_table(["Indicateur", "Valeur"], [
            ["Lignes lues", log_parser.lines_read],
            ["Lignes reconnues", log_parser.lines_matched],
            ["Lignes ignorées", log_parser.lines_ignored],
            ["Période couverte", period],
            ["Échecs d'authentification", total_failures],
            ["Part des échecs sur des utilisateurs inexistants", format_ratio(invalid_ratio)],
            ["Adresses IP à l'origine d'échecs", failed["ip"].nunique()],
            ["Connexions réussies", accepted],
            ["Alertes", len(alerts)],
            *[[f"dont {severity.name}", by_severity[severity]] for severity in reversed(Severity)],
        ], numeric=[1]),
    )

    integrity = section(
        "Intégrité des preuves",
        Html('<dl class="facts">'
             f"<dt>Fichier analysé</dt><dd>{to_html(log_path.name)}</dd>"
             f"<dt>Empreinte SHA-256</dt><dd>{code(digest)}</dd>"
             f"<dt>Date de l'analyse</dt><dd>{to_html(analysed_at.isoformat(timespec='seconds'))}</dd>"
             f"<dt>Seuils</dt><dd>N = {args.threshold} échecs en T = {args.window} min ; "
             f"K = {args.users} noms d'utilisateur distincts</dd>"
             f"<dt>Année des dates</dt><dd>{DEFAULT_YEAR} (absente du journal, choix documenté)</dd>"
             "</dl>"),
        Html('<p class="note">Pour vérifier que le journal n\'a pas été modifié, recalculer son '
             f"empreinte ({code('sha256sum')} sous Linux, "
             f"{code('Get-FileHash -Algorithm SHA256')} sous Windows) et la comparer à "
             "celle-ci.</p>"),
    )

    alert_rows = ([badge(a.severity), a.rule, a.ip, a.event_count, a.start, a.end, a.description]
                  for a in alerts)
    alerts_section = section(
        "Alertes, de la plus grave à la moins grave",
        html_table(["Sévérité", "Règle", "Adresse IP", "Événements", "Début", "Fin",
                    "Description"], alert_rows, numeric=[3])
        if alerts else Html("<p>Aucune alerte.</p>"),
    )

    statistics = section(
        "Statistiques",
        Html("<h3>Adresses IP les plus actives</h3>"),
        figure(image_dir / TOP_IPS_FILE,
               "Top 10 des adresses IP par nombre d'échecs d'authentification",
               "Les dix adresses IP qui cumulent le plus d'échecs d'authentification."),
        html_table(["Adresse IP", "Échecs", "Part des échecs"],
                   ([ip, count, percent(count, total_failures)] for ip, count in top_ips.items()),
                   numeric=[1, 2]),
        Html("<h3>Répartition horaire des tentatives</h3>"),
        figure(image_dir / HOURLY_FILE,
               "Nombre de tentatives de connexion (échecs et succès) par heure de la journée",
               f"Heure la plus chargée : {int(hourly.idxmax())} h "
               f"({int(hourly.max())} tentatives)."),
        Html("<h3>Noms d'utilisateur les plus ciblés</h3>"),
        html_table(["Nom d'utilisateur", "Échecs", "Part des échecs"],
                   ([name, count, percent(count, total_failures)]
                    for name, count in top_users.items()),
                   numeric=[1, 2]),
    )

    recommendations = section(
        "Recommandations de remédiation",
        Html('<ol class="recommendations">'
             "<li><strong>Interdire la connexion directe en root</strong> "
             f"({code('PermitRootLogin no')} dans {code('sshd_config')}). Le compte root "
             f"concentre {percent(root_failures, total_failures)} des échecs ({root_failures} "
             f"sur {total_failures}) : c'est la cible principale, car son nom est connu "
             "d'avance et il donne tous les droits. Les administrateurs se connectent avec un "
             f"compte nominatif puis utilisent {code('sudo')}, ce qui laisse en plus une trace "
             "de qui a fait quoi.</li>"
             "<li><strong>Imposer l'authentification par clé</strong> "
             f"({code('PasswordAuthentication no')}). Les {total_failures} échecs observés sont "
             f"tous des tentatives par mot de passe ; {format_ratio(invalid_ratio)} visent même "
             "des comptes inexistants, signe de listes de noms et de mots de passe essayées à "
             "la chaîne. Une clé privée ne se devine pas : ces attaques deviennent sans objet, "
             "quelle que soit leur durée.</li>"
             "<li><strong>Bloquer automatiquement les adresses qui répètent les échecs</strong> "
             f"(fail2ban, avec {code(f'maxretry = {args.threshold}')} et "
             f"{code(f'findtime = {args.window}m')}). {len(brute_force_ips)} adresse(s) ont "
             f"dépassé ce seuil ; la plus active totalise {top_ip_share} des échecs à elle "
             "seule. Un blocage après quelques essais aurait arrêté ces attaques presque tout "
             "de suite et allégé le journal du bruit qu'elles génèrent.</li>"
             "</ol>"),
    )

    analysed_text = analysed_at.strftime("%d/%m/%Y à %H:%M")
    return "\n".join([
        "<!DOCTYPE html>",
        '<html lang="fr">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f'<meta http-equiv="Content-Security-Policy" content="{CONTENT_SECURITY_POLICY}">',
        f"<title>{html.escape(TITLE)}</title>",
        f"<style>{CSS}</style>",
        "</head>",
        "<body>",
        "<header><div>",
        '<p class="eyebrow">Rapport produit automatiquement par report.py</p>',
        f"<h1>{html.escape(TITLE)}</h1>",
        f'<p class="meta">Journal {to_html(log_path.name)}, analysé le '
        f"{to_html(analysed_text)}</p>",
        "</div></header>",
        "<main>",
        summary, integrity, alerts_section, statistics, recommendations,
        "</main>",
        "<footer>Rapport généré par report.py. Les dates du journal ne contiennent pas "
        f"l'année : {DEFAULT_YEAR} leur est attribuée par convention.</footer>",
        "</body>",
        "</html>",
        "",
    ])


# --- Programme principal ----------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    """Lance l'analyse complète ; argv permet d'appeler main() depuis un test."""
    arg_parser = build_arg_parser()
    args = arg_parser.parse_args(argv)
    try:
        args.output_dir.mkdir(parents=True, exist_ok=True)
    except OSError as error:
        arg_parser.error(f"impossible de créer le dossier {args.output_dir} : {error.strerror}")

    analysed_at = datetime.now().astimezone()
    digest = sha256_file(args.logfile)

    log_parser = LogParser(args.logfile)
    entries = list(log_parser.parse())
    alerts = DetectionEngine([
        BruteForceDetector(args.threshold, args.window),
        UserEnumerationDetector(args.users),
        CompromiseDetector(args.threshold, args.window),
    ]).run(entries)

    df = analysis.to_dataframe(entries)
    analysis.plot_top_ips(analysis.top_failed_ips(df), args.output_dir / TOP_IPS_FILE)
    analysis.plot_hourly(analysis.hourly_distribution(df), args.output_dir / HOURLY_FILE)
    report_path = args.output_dir / REPORT_FILE
    report_path.write_text(
        render_html(args.logfile, digest, analysed_at, args, log_parser, df, alerts,
                    args.output_dir),
        encoding="utf-8",
    )

    by_severity = Counter(alert.severity.name for alert in alerts)
    print(f"Lignes lues : {log_parser.lines_read} | reconnues : {log_parser.lines_matched}"
          f" | ignorées : {log_parser.lines_ignored}")
    print(f"{len(alerts)} alerte(s) : "
          + ", ".join(f"{by_severity[s.name]} {s.name}" for s in reversed(Severity)))
    print(f"SHA-256 : {digest}")
    print(f"Rapport : {report_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
