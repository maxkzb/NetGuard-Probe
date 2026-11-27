"""Bilingual, escaped, consistent snapshots of a honeypot investigation."""

import html
import json

from .intelligence import utc_now
from .validation import json_document

OUTCOMES_PL = dict(
    connection_only="Wyłącznie połączenie",
    failed_login="Odrzucone logowanie",
    credential_guessing="Powtarzające się próby logowania",
    authenticated="Przyjęte logowanie",
    shell_activity="Przesłane polecenia",
)
STATUS_PL = dict(
    open="Otwarta",
    investigating="W analizie",
    resolved="Zakończona",
    dismissed="Odrzucona",
)


def explanation(session, language):
    if language == "en":
        return session["explanation"]
    return {
        "shell_activity": f'W logu zapisano {session["commands"]} przesłane polecenia. Sam zapis polecenia nie potwierdza jego skutecznego wykonania na rzeczywistym systemie.',
        "authenticated": "Honeypot przyjął dane logowania. Celowo liberalna polityka kont honeypota nie dowodzi przejęcia innego systemu.",
        "credential_guessing": f'W tej sesji odrzucono {session["failures"]} prób logowania; próg reguły wynosi 5. Reguła nie łączy prób z różnych sesji.',
        "failed_login": f'Odrzucono {session["failures"]} prób logowania. Próg powtarzających się prób nie został osiągnięty.',
        "connection_only": "Zaobserwowano połączenie bez zapisanych prób logowania ani poleceń. Niekompletne logi mogą ograniczać ten wniosek.",
    }[session["outcome"]]


def render(hp, identifier, language="en", format="html"):
    if language not in ("en", "pl") or format not in ("html", "json", "md", "jsonl"):
        raise ValueError("Choose language en/pl and format html/json/md/jsonl")
    session = hp.session(identifier)
    total_bytes = hp.db.execute(
        "SELECT COALESCE(SUM(length(raw)),0) FROM hp_events WHERE session_id=?",
        (identifier,),
    ).fetchone()[0]
    if total_bytes > 20 * 1024 * 1024:
        raise ValueError(
            "Session export exceeds 20 MiB; use the original log source or paginated evidence"
        )
    ids = [
        r[0]
        for r in hp.db.execute(
            "SELECT id FROM hp_events WHERE session_id=? ORDER BY timestamp,rowid",
            (identifier,),
        )
    ]
    raws = [hp.raw(i) for i in ids]
    if format == "jsonl":
        return b"".join(raws)
    from .honeypot import digest

    evidence = [
        dict(id=i, sha256=digest(raw), original=json_document(raw))
        for i, raw in zip(ids, raws)
    ]
    source = next(s for s in hp.sources() if s["id"] == session["source_id"])
    coverage = {
        key: source[key]
        for key in (
            "state",
            "error",
            "rejected",
            "ignored",
            "rotations",
            "cursor",
            "last_poll",
        )
    }
    pl = language == "pl"
    title = "Analiza sesji honeypota" if pl else "Honeypot session investigation"
    finding = explanation(session, language)
    limitation = (
        "Zdarzenia z honeypota nie dowodzą kompromitacji systemu produkcyjnego. Polecenie zapisane w logu nie potwierdza jego skutecznego wykonania. Oceń kompletność logów i synchronizację zegarów. Oryginalne rekordy mogą zawierać przesłane dane logowania."
        if pl
        else "Honeypot observations do not prove compromise of a production host. Command input does not prove successful execution. Review collection gaps and sensor clocks. Original events may contain submitted credentials."
    )
    document = dict(
        application="NetGuard Triage",
        generated_at=utc_now(),
        language=language,
        explanation=finding,
        session=session,
        evidence=evidence,
        source_coverage=coverage,
        limitation=limitation,
    )
    if format == "json":
        return json.dumps(document, ensure_ascii=False, indent=2)
    facts = [
        ("Sensor", session["sensor"]),
        ("Źródło" if pl else "Source", session["source_name"]),
        ("Sesja" if pl else "Session", session["session"]),
        ("Adres źródłowy" if pl else "Source IP", session["src_ip"]),
        (
            "Wynik" if pl else "Outcome",
            OUTCOMES_PL[session["outcome"]] if pl else session["outcome"],
        ),
        ("Status", STATUS_PL[session["status"]] if pl else session["status"]),
        ("Wersja reguł" if pl else "Rule version", session["rule_version"]),
        ("Liczba zdarzeń" if pl else "Event count", len(evidence)),
        (
            "Odrzucone rekordy źródła" if pl else "Rejected source records",
            coverage["rejected"],
        ),
        (
            "Rotacje lub zmiany pliku" if pl else "Source rotations or rewrites",
            coverage["rotations"],
        ),
    ]
    esc = lambda value: html.escape(str(value), quote=True)
    if format == "md":
        return (
            "# "
            + title
            + "\n\n"
            + "\n".join(f"- **{key}:** {esc(value)}" for key, value in facts)
            + "\n\n"
            + finding
            + "\n\n"
            + limitation
            + "\n\n"
            + "\n".join(f"- {i}: SHA-256 {digest(raw)}" for i, raw in zip(ids, raws))
            + "\n\n"
            + "\n\n".join(esc(n["text"]) for n in session["notes"])
            + "\n"
        )
    rows = "".join(
        f'<tr><td>{esc(e["original"]["timestamp"])}</td><td>{esc(e["original"]["eventid"])}<pre>{esc(e["original"].get("input",e["original"].get("username","")))}</pre><small>SHA-256 {e["sha256"]}</small></td></tr>'
        for e in evidence
    )
    facts_html = "".join(f"<dt>{key}</dt><dd>{esc(value)}</dd>" for key, value in facts)
    notes = (
        "".join(
            f'<blockquote>{esc(n["text"])}<footer>{esc(n["created_at"])}</footer></blockquote>'
            for n in session["notes"]
        )
        or "<p>—</p>"
    )
    lab = (
        '<p class="notice">CONTROLLED LAB / LABORATORIUM KONTROLOWANE</p>'
        if session["lab"]
        else ""
    )
    return f"""<!doctype html><html lang="{language}"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>{title}</title><style>
body{{font:16px/1.65 system-ui;max-width:960px;margin:40px auto;padding:24px;color:#172b3a}}
h1{{border-bottom:3px solid #168080;padding-bottom:15px}}dl{{display:grid;grid-template-columns:210px 1fr;gap:7px}}
dt{{font-weight:600}}dd{{margin:0;overflow-wrap:anywhere}}table{{width:100%;table-layout:fixed;border-collapse:collapse}}
td{{padding:12px;border-bottom:1px solid #ddd;vertical-align:top;overflow-wrap:anywhere}}
pre,small{{white-space:pre-wrap;overflow-wrap:anywhere}}blockquote,.notice{{background:#eef6f6;padding:18px}}
@media print{{tr{{break-inside:avoid}}body{{margin:0}}}}</style>
<h1>{title}</h1><small>{esc(document['generated_at'])}</small>{lab}<dl>{facts_html}</dl>
<h2>{'Ustalenia' if pl else 'Finding'}</h2><p>{esc(finding)}</p>
<h2>{'Dowody' if pl else 'Evidence'}</h2><table>{rows}</table>
<h2>{'Notatki analityka' if pl else 'Analyst notes'}</h2>{notes}
<h2>{'Zakres i ograniczenia' if pl else 'Scope and limitations'}</h2><p>{esc(limitation)}</p>
<p>{esc(coverage['error'])}</p><footer>NetGuard Triage · Independent portfolio project</footer></html>"""
