"""Escaped, bilingual analyst reports with source hashes and explicit limitations."""
import html
import json

from .intelligence import utc_now

LABELS = {
    'en': dict(title='Network incident investigation', finding='Finding', evidence='Supporting evidence',
        notes='Analyst notes', recommendation='Recommended next steps', limits='Scope and limitations',
        source='Source artifact SHA-256', status='Case status', intelligence='Intelligence source',
        outcome='Observed outcome', generated='Generated', timeline='Time', description='Observation',
        retrospective='Retrospective match: intelligence became available after the observed event.',
        limitation='Network observations alone do not prove infection, identify a user, or reveal encrypted application content. DNS-to-IP correlation can be ambiguous on shared infrastructure. Capture loss, asymmetric routing, NAT, and encrypted DNS may reduce visibility.'),
    'pl': dict(title='Analiza incydentu sieciowego', finding='Ustalenia', evidence='Materiał dowodowy',
        notes='Notatki analityka', recommendation='Zalecane dalsze działania', limits='Zakres i ograniczenia',
        source='SHA-256 pliku źródłowego', status='Status sprawy', intelligence='Źródło informacji o zagrożeniach',
        outcome='Zaobserwowany wynik', generated='Wygenerowano', timeline='Czas', description='Obserwacja',
        retrospective='Dopasowanie retrospektywne: informacja o zagrożeniu pojawiła się po zarejestrowanym zdarzeniu.',
        limitation='Obserwacje sieciowe nie dowodzą infekcji, nie identyfikują użytkownika i nie ujawniają zaszyfrowanej treści aplikacji. Powiązanie DNS z adresem IP może być niejednoznaczne na współdzielonej infrastrukturze. Utrata pakietów, routing asymetryczny, NAT i szyfrowany DNS mogą ograniczać widoczność.')}

POLISH = {
    'established': ('Połączenie z adresem uzyskanym dla domeny z listy ostrzeżeń',
        'Po odpowiedzi DNS zaobserwowano zestawienie połączenia TCP z pasującym adresem w okresie ważności TTL. Samo powiązanie adresu nie dowodzi odwiedzenia konkretnej strony ani infekcji.'),
    'attempted': ('Próba połączenia po zapytaniu o domenę z listy ostrzeżeń',
        'W okresie ważności odpowiedzi DNS zaobserwowano próbę połączenia z pasującym adresem. Nie zaobserwowano pełnego uzgodnienia TCP.'),
    'blocked': ('Odpowiedź DNS wskazuje skonfigurowany sinkhole',
        'Odpowiedź zawiera adres oznaczony jako sinkhole w użytym zbiorze wskaźników. Nie powiązano połączenia z innym adresem odpowiedzi. Wynik jest zgodny z blokowaniem DNS przy ograniczonej widoczności.'),
    'dns_only': ('Zapytanie o domenę z listy ostrzeżeń bez dalszych dowodów',
        'Zarejestrowano pasujące zapytanie DNS. W dostępnych danych nie powiązano dalszego połączenia. Samo zapytanie nie potwierdza dostępu do strony ani kompromitacji.'),
    'scan': ('Próby połączeń z wieloma portami docelowymi',
        'Zaobserwowano co najmniej 20 portów docelowych i entropię rozkładu co najmniej 3,8 bita. Podobny wzorzec może pochodzić z autoryzowanego skanera.'),
    'syn_flood': ('Wysoka liczba pakietów TCP SYN',
        'Przekroczono próg 80 flag SYN i stosunek SYN do ACK równy co najmniej 4. Routing asymetryczny i niepełne przechwytywanie mogą wpływać na wynik.')}

PL_STATUSES = {'open': 'Otwarta', 'investigating': 'W analizie', 'resolved': 'Zakończona', 'dismissed': 'Odrzucona'}
PL_OUTCOMES = {'established': 'Zaobserwowano zestawienie TCP', 'attempted': 'Zaobserwowano próbę połączenia',
               'blocked': 'Odpowiedź wskazuje sinkhole', 'dns_only': 'Wyłącznie dowody DNS',
               'scan': 'Próby połączeń z wieloma portami', 'syn_flood': 'Wysoka liczba flag SYN'}


def report(case, run, language='en', format='html'):
    if language not in LABELS or format not in ('html', 'md', 'json'):
        raise ValueError('Choose report language en/pl and format html/md/json')
    labels = LABELS[language]
    title, explanation = (case['title'], case['explanation']) if language == 'en' else POLISH[case['outcome']]
    if language == 'pl' and case['outcome'] == 'dns_only' and case.get('mixed_sinkhole_answers'):
        explanation = ('Odpowiedzi DNS zawierają zarówno skonfigurowany adres sinkhole, jak i inne adresy. '
                       'Nie można potwierdzić blokowania na podstawie tych mieszanych odpowiedzi. '
                       'W dostępnych danych nie powiązano dalszego połączenia.')
    recommendation = case['recommendation'] if language == 'en' else (
        'Sprawdź logi urządzenia i serwera proxy, ustal odpowiedzialny proces lub użytkownika oraz zakres zdarzenia. '
        'Zweryfikuj autoryzowane skanowania i zasięg przechwytywania przed podjęciem działań ograniczających.')
    coverage = run.get('metadata',{}).get('skipped',0)
    coverage_text = (f'{coverage} source packets were not decoded. Review capture coverage before drawing conclusions.' if language=='en'
                     else f'Liczba niezdekodowanych pakietów: {coverage}. Oceń zakres przechwytywania przed sformułowaniem wniosków.')
    document = dict(application='NetGuard Triage', generated_at=utc_now(), language=language,
                    title=title, explanation=explanation, recommendation=recommendation,
                    source_sha256=run['sha256'], source_name=run['name'], case=case,
                    source_coverage=dict(skipped=coverage,packet_count=run.get('metadata',{}).get('packet_count')),
                    limitation=labels['limitation'])
    if format == 'json':
        return json.dumps(document, ensure_ascii=False, indent=2)
    facts = [('Case ID' if language == 'en' else 'Identyfikator sprawy', case['id']),
             ('Host' if language == 'en' else 'Urządzenie', case['src_ip']),
             ('Domain' if language == 'en' else 'Domena', case['domain'] or '—'),
             (labels['status'], case['status'] if language == 'en' else PL_STATUSES[case['status']]),
             (labels['outcome'], case['outcome'] if language == 'en' else PL_OUTCOMES[case['outcome']]),
             ('Rule' if language == 'en' else 'Wersja reguł', case['rule_version']),
             (labels['intelligence'], case.get('intel_source', 'Behavioral rule' if language == 'en' else 'Reguła behawioralna')),
             ('Snapshot ID' if language == 'en' else 'Identyfikator zbioru', case.get('snapshot_id', '—')),
             ('Intelligence known at' if language == 'en' else 'Informacja dostępna od', case.get('intelligence_known_at', '—')),
             ('Attached evidence' if language == 'en' else 'Załączone zdarzenia',
              f'{len(case["evidence_ids"])} / {case.get("evidence_count",len(case["evidence_ids"]))}'),
             (labels['source'], run['sha256'])]
    if format == 'md':
        def md(value):
            return str(value).replace('\\', '\\\\').replace('<', '&lt;').replace('>', '&gt;').replace('|', '\\|').replace('\n', ' ')
        lines = [f'# {labels["title"]}', '', md(title), '', f'{labels["generated"]}: {document["generated_at"]}', '']
        lines += [f'- **{key}:** {md(value)}' for key, value in facts]
        lines += ['', f'## {labels["finding"]}', '', explanation]
        if case.get('retrospective'):
            lines += ['', labels['retrospective']]
        lines += ['', f'## {labels["evidence"]}', '']
        lines += [f'- {e["timestamp"] if e.get("timestamp_known", True) else "Unknown / Nieznany"} · {md(e["id"])} · {md(e["summary"])}' for e in case['evidence']]
        lines += ['', f'## {labels["notes"]}', ''] + [md(n['text']) for n in case['notes']]
        lines += ['', f'## {labels["recommendation"]}', '', recommendation, '', f'## {labels["limits"]}', '', labels['limitation']]
        if coverage:
            lines += ['', coverage_text]
        return '\n'.join(lines) + '\n'
    esc = lambda value: html.escape(str(value), quote=True)
    fact_html = ''.join(f'<dt>{esc(key)}</dt><dd>{esc(value)}</dd>' for key, value in facts)
    rows = ''.join(f'<tr><td>{esc(e["timestamp"] if e.get("timestamp_known", True) else "Unknown / Nieznany")}</td><td><code>{esc(e["id"])}</code><br>{esc(e["summary"])}</td></tr>' for e in case['evidence'])
    notes = ''.join(f'<blockquote>{esc(n["text"])}<footer>{esc(n["created_at"])}</footer></blockquote>' for n in case['notes'])
    retrospective = f'<p class="notice">{esc(labels["retrospective"])}</p>' if case.get('retrospective') else ''
    return f'''<!doctype html><html lang="{language}"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>{esc(title)} · NetGuard Triage</title><style>
body{{font:16px/1.65 system-ui,sans-serif;color:#182438;max-width:940px;margin:48px auto;padding:0 28px}}
header{{border-bottom:3px solid #237c83;padding-bottom:20px}}small,footer{{color:#53647b}}
h1{{font-size:30px;line-height:1.3}}h2{{font-size:20px;margin-top:36px}}dl{{display:grid;grid-template-columns:180px 1fr;gap:8px}}dt{{font-weight:600}}dd{{margin:0;overflow-wrap:anywhere}}
table{{border-collapse:collapse;width:100%;font-size:14px;table-layout:fixed}}td,th{{border-bottom:1px solid #dae0e8;text-align:left;padding:12px 8px;vertical-align:top;overflow-wrap:anywhere}}code{{overflow-wrap:anywhere}}
blockquote,.notice{{background:#f0f5f7;padding:16px;border-left:3px solid #237c83;white-space:pre-wrap}}.demo{{color:#a35a12}}
@media print{{body{{margin:0;max-width:none}}tr,blockquote{{break-inside:avoid}}}}
</style><header><small>NETGUARD TRIAGE · {esc(labels['title'])}</small><h1>{esc(title)}</h1>
<small>{esc(labels['generated'])}: {esc(document['generated_at'])}</small>
{'<p class="demo">SIMULATED DATASET / DANE SYMULOWANE</p>' if run['demo'] else ''}</header>
<dl>{fact_html}</dl><h2>{esc(labels['finding'])}</h2><p>{esc(explanation)}</p>{retrospective}
<h2>{esc(labels['evidence'])}</h2><table><thead><tr><th>{esc(labels['timeline'])}</th><th>{esc(labels['description'])}</th></tr></thead><tbody>{rows}</tbody></table>
<h2>{esc(labels['notes'])}</h2>{notes or '<p>—</p>'}<h2>{esc(labels['recommendation'])}</h2><p>{esc(recommendation)}</p>
<h2>{esc(labels['limits'])}</h2><p>{esc(labels['limitation'])}</p>{f'<p>{esc(coverage_text)}</p>' if coverage else ''}<footer>Independent portfolio project. No affiliation with or endorsement by NASK or CERT Polska.</footer></html>'''
