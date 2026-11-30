# FGR Antispam

Ein Plugin der Freien Gestalterischen Republik. Schützt Contact-Form-7-Formulare vor Spam – komplett auf dem Server der Seite, ohne externe Dienste (kein Akismet, reCAPTCHA, Turnstile, keine DNSBL- oder Geo-IP-Abfragen).

## Prüfungen

Alle Regeln laufen im CF7-Filter `wpcf7_spam` (Priorität 9, vor den eigenen Prüfungen von CF7). Die erste zutreffende Regel lehnt ab, CF7 zeigt dann die Spam-Meldung des Formulars (oder den eigenen „Hinweis bei Ablehnung“). Ein Fehler in einer Regel lässt die Einsendung durch.

| Kennung | Prüfung | Standard |
|---|---|---|
| `honeypot` | unsichtbares Feld `fgr_as_url` ausgefüllt (wird automatisch in jedes Formular eingefügt) | an |
| `no_token` | kein gültiger, signierter Zeitstempel – Formular nicht geladen (Bot sendet direkt an den CF7-Endpunkt), Signatur falsch, älter als 24 Std. oder schon für eine verschickte Nachricht verwendet | mit Zeitprüfung |
| `too_fast` | schneller abgeschickt als die Mindestzeit | 3 s |
| `name_url` | Adresse im Namensfeld | an |
| `script` | kyrillische oder chinesische Zeichen in einem Feld | an |
| `links` | mehr Links in der Nachricht als erlaubt (`https?://`, `www.`) | max. 1 |
| `too_short` | Nachricht kürzer als die Mindestlänge (eine leere Nachricht blockt nicht) | 10 Zeichen |
| `blocklist` | Begriff aus Sperrliste (lokal + zentral − Ausnahmen), Teilstring ohne Regex, Groß-/Kleinschreibung egal | an |
| `other` | nur im Protokoll: von CF7 selbst abgelehnt (z. B. Sperrliste über IP/Browser) | – |

### Zeitprüfung mit Seiten-Cache

Im Formular-HTML steht kein Zeitstempel (das würde mit Seiten-Cache nicht funktionieren). `assets/js/fgr-antispam.js` holt beim Laden der Seite einen frisch signierten Zeitstempel (`GET /wp-json/fgr-antispam/v1/token`, `Cache-Control: no-store`; ist die REST-API für Besucher gesperrt, über `admin-ajax.php?action=fgr_antispam_token`) und trägt ihn in die versteckten Felder `fgr_as_t`/`fgr_as_s` ein. Signatur: HMAC-SHA256 mit einem zufälligen Geheimnis der Seite (Option `fgr_antispam_secret`). Nach einem erfolgreichen Versand ist der Zeitstempel verbraucht (Transient), das Skript holt einen neuen.

Die Admin-Seite prüft beim Öffnen, ob der Zeitstempel abrufbar ist. Ist er es nicht (Sicherheits-Plugin sperrt beides), würde jede Anfrage abgelehnt → Zeitprüfung auf 0 stellen.

## Sperrliste

- **Zentral**: `https://fgr-plugins-api.fgr.design/antispam/blocklist.txt` (ein Begriff pro Zeile, `#` = Kommentar), nur https, abgerufen zweimal täglich per WP-Cron mit `wp_safe_remote_get` (Timeout 5 s, max. 1 MB / 5000 Begriffe). Es geht nur die IP des Webservers an den FGR-Server, keine Besucher- oder Formulardaten. Bei Fehlern gilt die zuletzt geladene Liste weiter (Option `fgr_antispam_central`).
- **Lokal**: *Einstellungen → Diskussion → Unzulässige Kommentarschlüssel*. Die zentrale Liste wird per Filter `option_disallowed_keys` angehängt, die Datenbank bleibt unverändert (auf der Diskussions-Seite selbst erscheint nur die lokale Liste). Dadurch gilt sie auch für Kommentare und die eigene Sperrlisten-Prüfung von CF7.
- **Ausnahmen** je Seite: Begriffe, die dort nicht blocken (z. B. „SEO“ bei einer Marketing-Agentur).

## Protokoll (optional, Standard aus)

Zwei Schalter: **blockierte Einsendungen** und **durchgelassene Einsendungen** protokollieren (ab v1.1.0). Durchgelassene zu protokollieren zeigt Spam, der durch die Regeln gerutscht ist, ohne dass der Kunde ihn melden muss – das sind aber echte Anfragen, also vorher mit dem Datenschutzbeauftragten abstimmen.

- `{prefix}fgr_spamlog`: Zeit (UTC), Formular, Ergebnis (`blocked`/`passed`), Regel, Bewertung durch FGR (`spam`/`ham`), IP als HMAC-Hash, Textauszug (max. 200 Zeichen, E-Mail-Adressen und Telefonnummern ersetzt), Messwerte als JSON (`secs` bis zum Absenden, `links`, `len`, `script`, `latin_ratio`, `honeypot`). Gelöscht nach 1–30 Tagen (Standard 14) per täglichem WP-Cron.
- Auszug: die Nachrichtenfelder; ohne Nachrichtenfeld die mehrzeiligen Felder des Formulars. Bei durchgelassenen Einsendungen **nur** diese, keine Namen, Firmen oder anderen Felder. Bei blockierten notfalls alle Textfelder außer Name und E-Mail.
- `{prefix}fgr_spamcount`: Tageszähler je Formular und Regel (durchgelassen = Regel `passed`) ohne Personenbezug, 12 Monate.

Ohne Haken wird nichts gespeichert. Beim Abschalten bleiben vorhandene Daten bis zur Frist. Das Update von v1.0.0 ergänzt die Spalten per `dbDelta` (Option `fgr_antispam_db` = 2), vorhandene Einträge gelten als blockiert.

## Backend und Zugriff

*FGR Plugins → Antispam*, zwei Reiter:

- **Auswertung**: Zeitraum (7/30/90 Tage, 12 Monate), Kennzahlen (Einsendungen, blockiert mit Quote, durchgelassen, nicht bewertet, durchgerutschter Spam, Fehlalarme), Verlauf pro Tag, Gründe und Formulare (verlinkt auf den Filter), Protokoll mit Filtern (Ergebnis, Bewertung, Grund, Formular, Suchtext; werden beide Arten protokolliert, mit den Reitern „Durchgelassen“ und „Blockiert“ statt der Ergebnis-Auswahl), Einträge als „Spam“/„kein Spam“ markieren (durchgerutschter Spam wird gelb hervorgehoben), CSV-Export (Semikolon, UTF-8 mit BOM, Formelschutz), **Wortvorschläge**: Wörter und Wortpaare aus mindestens zwei Spam-Einträgen, die in keiner durchgelassenen oder als „kein Spam“ bewerteten Einsendung vorkommen und noch nicht in der Sperrliste stehen.
- **Einstellungen**: Status (CF7, zentrale Liste, Zeitstempel-Selbsttest), Einstellungen, Text testen, Textbaustein für die Datenschutzerklärung (passt sich den Protokoll-Schaltern an).

Sichtbar nur für Administratoren mit einer `@fgr.design`-Adresse (Filter `fgr_antispam_can_manage`). Andere Administratoren sehen nur einen Hinweis, ihre POSTs werden ignoriert. Das ist ein Sichtschutz, keine Sicherheitsgrenze: Ein Administrator kann ohnehin Benutzer anlegen und Plugins bearbeiten.

Jede Einstellung lässt sich in der `wp-config.php` festlegen, z. B. `define( 'FGR_ANTISPAM_MAX_LINKS', 2 );` (Schlüssel in Großbuchstaben mit Präfix `FGR_ANTISPAM_`: `ENABLED`, `CENTRAL`, `CENTRAL_URL`, `EXCEPTIONS`, `MAX_LINKS`, `BLOCK_SCRIPTS`, `MIN_LENGTH`, `MIN_SECONDS`, `HONEYPOT`, `NAME_FIELDS`, `MESSAGE_FIELDS`, `MESSAGE`, `REPORTING`, `LOG_PASSED`, `RETENTION`). Das Feld ist dann im Backend gesperrt.

## WP-CLI

| Befehl | Zweck |
|---|---|
| `wp fgr-spam report [--from=JJJJ-MM-TT] [--to=…] [--form=<id>] [--by=rule\|form_id\|day\|all] [--format=table\|csv\|json]` | Tageszähler auswerten |
| `wp fgr-spam entries [--from=…] [--to=…] [--form=<id>] [--result=blocked\|passed] [--verdict=spam\|ham\|none] [--limit=100] [--format=…]` | Einzeleinträge |
| `wp fgr-spam suggest [--limit=25]` | Wortvorschläge für die zentrale Liste |
| `wp fgr-spam refresh` | zentrale Liste neu laden |
| `wp fgr-spam test "<text>" [--name=<name>]` | Text gegen die Regeln prüfen |

## Dateien

```
fgr-antispam/
├── fgr-antispam.php                 # Header, Update-Checker, Auto-Update, MU-Sync, Laden
├── includes/
│   ├── class-fgr-as-config.php      # Einstellungen, Konstanten, Geheimnis, Zugriff
│   ├── class-fgr-as-blocklist.php   # zentrale Liste, Zusammenführung, Abgleich
│   ├── class-fgr-as-rules.php       # Prüfregeln, Zeitstempel, Honeypot
│   ├── class-fgr-as-log.php         # Protokoll, Zähler, Aufräumen
│   ├── class-fgr-as-admin.php       # Backend
│   └── class-fgr-as-cli.php         # WP-CLI
├── assets/js/fgr-antispam.js        # Zeitstempel holen
├── lib/plugin-update-checker/
└── uninstall.php                    # Tabellen, Optionen, Transients, Cron-Ereignisse
```

Optionen: `fgr_antispam` (Einstellungen), `fgr_antispam_secret`, `fgr_antispam_central`, `fgr_antispam_db`. Cron: `fgr_antispam_refresh` (zweimal täglich), `fgr_antispam_daily`.

## Datenschutz

Die Prüfung läuft vollständig auf dem Server der Seite. Rechtsgrundlage: berechtigtes Interesse (Art. 6 Abs. 1 lit. f DSGVO). Ein Textbaustein für die Datenschutzerklärung steht im Backend. Keine Rechtsberatung – die endgültige Bewertung liegt beim Datenschutzbeauftragten.

**Mindestanforderungen:** PHP 7.4+, WordPress 6.0+, Contact Form 7 (getestet mit 6.2.6). Ohne CF7 ruht die Formularprüfung, die zentrale Liste gilt dann nur für Kommentare.
