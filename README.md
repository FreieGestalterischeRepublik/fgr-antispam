# FGR Antispam

Ein Plugin der Freien Gestalterischen Republik. Schützt Contact-Form-7-Formulare und auf Wunsch Blog-Kommentare vor Spam – komplett auf dem Server der Seite, ohne externe Dienste (kein Akismet, reCAPTCHA, Turnstile, keine DNSBL- oder Geo-IP-Abfragen).

## Prüfungen

Alle Regeln laufen im CF7-Filter `wpcf7_spam` (Priorität 9, vor den eigenen Prüfungen von CF7). Die erste zutreffende Regel lehnt ab, CF7 zeigt dann die Spam-Meldung des Formulars (oder den eigenen „Hinweis bei Ablehnung“). Ein Fehler in einer Regel lässt die Einsendung durch.

| Kennung | Prüfung | Standard |
|---|---|---|
| `honeypot` | unsichtbares Feld `fgr_as_url` ausgefüllt (wird automatisch in jedes Formular eingefügt) | an |
| `no_token` | kein gültiger, signierter Zeitstempel – Formular nicht geladen (Bot sendet direkt an den CF7-Endpunkt), Signatur falsch, älter als 24 Std. oder schon für eine verschickte Nachricht verwendet | mit Zeitprüfung |
| `too_fast` | schneller abgeschickt als die Mindestzeit | 3 s |
| `name_url` | Adresse im Namensfeld | an |
| `html` | HTML-Tags (`<a href=…>`, `<img>`, `<script>`, `<div>`, `</p>` …, auch als `&lt;a`) oder BBCode-Links (`[url=…]`, `[link]`, `[img]`) in einem Feld – die Nachricht wird als Spam abgelehnt. „<3“ oder „a < b“ zählen nicht (Tag-Name direkt nach „<“, bis „>“ nur Attribute) | an |
| `script` | kyrillische oder chinesische Zeichen in einem Feld | an |
| `links` | mehr Links in der Nachricht als erlaubt (`https?://`, `www.`; 0 = gar keine) | max. 1 |
| `too_short` | Nachricht kürzer als die Mindestlänge (eine leere Nachricht blockt nicht) | 10 Zeichen |
| `blocklist` | Begriff aus Sperrliste (lokal + zentral − Ausnahmen), Teilstring ohne Regex, Groß-/Kleinschreibung egal | an |
| `other` | nur im Protokoll: von CF7 selbst abgelehnt (z. B. Sperrliste über IP/Browser) | – |

### CF7-Warnung „Unsichere E-Mail-Konfiguration“ (ab v1.7.1)

CF7 meldet bei Formularen, die eine Mail an die vom Besucher eingegebene Adresse schicken (z. B. Bestätigung in Mail 2), „Unsichere E-Mail-Konfiguration wird ohne ausreichenden Schutz verwendet“, solange weder reCAPTCHA noch Turnstile aktiv ist. Ist der Formularschutz dieses Plugins eingeschaltet, wird genau diese Meldung über `wpcf7_config_validator_available_error_codes` ausgeblendet, alle anderen Prüfungen von CF7 bleiben. Schon gespeicherte Warnungen verschwinden, sobald das Formular gespeichert oder neu geprüft wird.

### Zeitprüfung mit Seiten-Cache

Im Formular-HTML steht kein Zeitstempel (das würde mit Seiten-Cache nicht funktionieren). `assets/js/fgr-antispam.js` holt beim Laden der Seite einen frisch signierten Zeitstempel (`GET /wp-json/fgr-antispam/v1/token`, `Cache-Control: no-store`; ist die REST-API für Besucher gesperrt, über `admin-ajax.php?action=fgr_antispam_token`) und trägt ihn in die versteckten Felder `fgr_as_t`/`fgr_as_s` ein. Signatur: HMAC-SHA256 mit einem zufälligen Geheimnis der Seite (Option `fgr_antispam_secret`). Nach einem erfolgreichen Versand ist der Zeitstempel verbraucht (Transient), das Skript holt einen neuen.

Die Admin-Seite prüft beim Öffnen, ob der Zeitstempel abrufbar ist. Ist er es nicht (Sicherheits-Plugin sperrt beides), würde jede Anfrage abgelehnt → Zeitprüfung auf 0 stellen.

## Name- und Nachrichtenfelder

Drei Prüfungen gelten nur für bestimmte Felder: Mindestlänge und Links für die **Nachricht**, Internetadresse für den **Namen**. Aus der Nachricht stammt auch der Protokoll-Auszug. Ab v1.6.0 automatisch:

- **Nachricht** = alle `[textarea]`-Felder des Formulars, **Name** = Textfelder mit „name“ im Feldnamen (`your-name`, `vorname`, `firmenname` …)
- Einstellung leer = automatisch; sonst feste Liste (Komma). Zusätzlich je eine Liste **ausnehmen** (z. B. `kuendigungsgrund`, damit „Umzug“ nicht an der Mindestlänge scheitert)
- Bis v1.5 gespeicherte Voreinstellungen `your-name` / `your-message` gelten als „automatisch“
- Die Einstellungsseite zeigt je Formular, welche Felder als Name und Nachricht gelten

## Sperrliste

- **Zentral**: `https://fgr-plugins-api.fgr.design/antispam/blocklist.txt` (ein Begriff pro Zeile, `#` = Kommentar), nur https, abgerufen zweimal täglich per WP-Cron mit `wp_safe_remote_get` (Timeout 5 s, max. 1 MB / 5000 Begriffe). Es geht nur die IP des Webservers an den FGR-Server, keine Besucher- oder Formulardaten. Bei Fehlern gilt die zuletzt geladene Liste weiter (Option `fgr_antispam_central`).
- **Lokal**: *Einstellungen → Diskussion → Unzulässige Kommentarschlüssel*. Die zentrale Liste wird per Filter `option_disallowed_keys` angehängt, die Datenbank bleibt unverändert (auf der Diskussions-Seite selbst erscheint nur die lokale Liste). Dadurch gilt sie auch für Kommentare und die eigene Sperrlisten-Prüfung von CF7.
- **Ausnahmen** je Seite: Begriffe, die dort nicht blocken (z. B. „SEO“ bei einer Marketing-Agentur).

## Zentrale Wortliste: Vorschläge und Freigabe

**fgr.design ist die Zentrale** (in deren `wp-config.php`: `define( 'FGR_ANTISPAM_HUB', true );`). Es gibt **bewusst keine Verbindung** zwischen den Seiten: Wortvorschläge werden per Copy & Paste übertragen.

1. **Worthäufigkeiten** (jede Seite): `{prefix}fgr_spamterms` zählt Wörter und Wortpaare aus Spam (blockiert und nicht als „kein Spam“ bewertet, oder als Spam bewertet) über 12 Monate – ohne Bezug zur Einsendung, unabhängig von der Aufbewahrungsfrist der Einzeleinträge. Beim Update werden sie aus dem vorhandenen Protokoll nachgetragen.
2. **Wortvorschläge** (Reiter Auswertung, nur @fgr.design-Administratoren): Filter nach Mindestanzahl Treffer (Standard 10), Suchtext, Wörter/Wortpaare, Sortierung (häufigste, zuletzt, alphabetisch), Anzahl. Wörter, die auch in echten Anfragen des Protokolls vorkommen, sind standardmäßig ausgeblendet. Begriffe, die schon in der Sperrliste stehen, erscheinen nicht. Einzelne Wörter lassen sich ausblenden (Option `fgr_antispam_ignored`).
3. **Kopieren**: „Ausgewählte kopieren“ legt `# Seite: <Domain>` und je Zeile `Wort<Tab>Treffer` in die Zwischenablage (und zeigt den Text zum manuellen Kopieren).
4. **Zentrale** (fgr.design, FGR Plugins → Antispam-Zentrale, nur @fgr.design-Administratoren): Text unter „Begriffe einfügen“ einfügen, als Vorschlag oder direkt freigeben, optional mit Gruppe. Trennzeichen Tab, „;“ oder „|“, Zahl optional, bis 6 Wörter je Begriff. `{prefix}fgr_spamhub` mit Reitern Vorschläge / Freigegeben / Abgelehnt; je Begriff Treffer gesamt, Anzahl Seiten, Treffer je Seite (je Seite zählt die neueste eingefügte Zahl, nicht doppelt). Filter nach Mindesttreffern, Mindestzahl Seiten, Suchtext, Gruppe; Sortierung. Freigeben (mit Gruppe), ablehnen, aus der Liste nehmen.
5. **Veröffentlichen**: Ein Cronjob auf dem FGR-Server holt alle 10 Minuten `wp fgr-spam hub-export` von fgr.design und schreibt `fgr-plugins-api.fgr.design/antispam/blocklist.txt` (Gruppen als `#`-Überschriften). Die Zentrale zeigt, ob die öffentliche Liste der Freigabe entspricht.

Die Deinstallation auf der Zentrale löscht `{prefix}fgr_spamhub` nicht.

## Kommentare (ab v1.7.0, Standard aus)

Einstellung „Blog-Kommentare prüfen“ (`comments`). Gleiche Bausteine wie bei CF7, eigene Grenzen:

- Versteckte Felder (Zeitstempel, Honeypot) über die Aktion `comment_form` – funktioniert mit klassischen und Block-Themes und mit dem WooCommerce-Bewertungsformular. Prüfung im Filter `pre_comment_approved` (Priorität 20). Hat WordPress (Sperrliste, IP) oder ein anderes Plugin den Kommentar schon als Spam/Papierkorb eingestuft, bleibt es dabei, im Protokoll als `other`.
- **Bot-Merkmale** (`honeypot`, `no_token`, `too_fast`, `pings`) → Kommentar wird abgewiesen (403, „Hinweis bei Ablehnung“ oder Standardtext, mit Zurück-Link).
- **Inhalts-Merkmale** (`links`, `html`, `script`, `blocklist`, `name_url`, `too_short`) → Spam-Ordner (Standard, Fehlalarme unter Kommentare → Spam wiederherstellen) oder abweisen (`comment_action` = `reject`).
- Links: höchstens `comment_max_links` (Standard 2) im Kommentartext, das Feld „Website“ zählt nicht. Mindestlänge `comment_min_length` (Standard 0 = aus).
- HTML zählt nur mit `<a>`, `<img>`, `<script>`, `<iframe>` usw. oder BBCode-Links, `<b>`/`<em>`/`<code>` sind erlaubt (Schalter `block_html` gilt für beides).
- Name = Feld „Name“ (Adresse im Namen = `name_url`), Zeichensätze und Sperrliste über Name, E-Mail, Website und Text.
- Eingeloggte Benutzer werden nicht geprüft. WooCommerce-Bewertungen (Typ `review`) nur mit `comment_reviews`.
- `block_pings` (Standard an, wirkt nur mit `comments`): Pingbacks/Trackbacks ablehnen, `pingback.ping` aus XML-RPC und `X-Pingback`-Header entfernen.
- Der Zeitstempel wird nach einem angenommenen Kommentar verbraucht (Aktion `comment_post`), bei Spam nicht.
- Protokoll wie bei CF7, „Formular“ = Kennung `999999001` (Kommentare) bzw. `999999002` (Produktbewertungen), angezeigt als „Kommentare“/„Produktbewertungen“. Keine vollständige Speicherung, die Kommentare liegen ohnehin in WordPress.
- **Selbsttest** im Status: lädt den neuesten Beitrag mit offenen Kommentaren und prüft, ob die versteckten Felder im Formular stehen. Gibt ein Theme oder Plugin (z. B. wpDiscuz) das Formular nicht über `comment_form()` aus, fehlen sie und jeder Kommentar würde mit `no_token` abgewiesen → Zeitprüfung auf 0 oder Kommentarprüfung aus.

## Protokoll (optional, Standard aus)

- **Blockierte Einsendungen** protokollieren, aufbewahren 1–30 Tage (Standard 14, Einstellung `retention`).
- **Durchgelassene Einsendungen** protokollieren, aufbewahren 1–730 Tage (Standard 365, `retention_passed`). Ihr IP-Hash wird schon nach der Frist der blockierten entfernt.
- **Vollständige Anfragen speichern** (`store_full`, Standard aus): durchgelassene Einsendungen mit allen Formularfeldern (Name, E-Mail, Telefon, Nachricht …) in der Spalte `fields` (JSON), im Protokoll per Klick ansehbar, durchsuchbar und im CSV-Export – ersetzt Flamingo. Das sind echte Anfragen mit Kontaktdaten: vorher mit dem Datenschutzbeauftragten abstimmen.

Tabellen:

- `{prefix}fgr_spamlog`: Zeit (UTC), Formular, Ergebnis (`blocked`/`passed`), Regel, Bewertung durch FGR (`spam`/`ham`), IP als HMAC-Hash, Textauszug (max. 200 Zeichen, E-Mail-Adressen und Telefonnummern ersetzt, HTML bleibt als Text sichtbar und wird nur maskiert ausgegeben), Messwerte als JSON (`secs` bis zum Absenden, `links`, `len`, `script`, `html`, `latin_ratio`, `honeypot`), bei vollständiger Speicherung `fields`. Aufräumen täglich per WP-Cron.
- Auszug: die Nachrichtenfelder; ohne Nachrichtenfeld die mehrzeiligen Felder des Formulars. Bei blockierten notfalls alle Textfelder außer Name und E-Mail.
- `{prefix}fgr_spamcount`: Tageszähler je Formular und Regel (durchgelassen = Regel `passed`) ohne Personenbezug, **dauerhaft** (Grundlage des Überblicks, Zeitraum bis „gesamt“).

Ohne Haken wird nichts gespeichert. Beim Abschalten bleiben vorhandene Daten bis zur Frist. Datenbank-Updates laufen per `dbDelta` automatisch (Option `fgr_antispam_db`).

## Backend und Zugriff

*FGR Plugins → Antispam*, zwei Reiter:

- **Auswertung**: Zeitraum (7/30/90 Tage, 12 Monate, gesamt), Kennzahlen (Einsendungen, blockiert mit Quote, durchgelassen, nicht bewertet, durchgerutschter Spam, Fehlalarme), Verlauf pro Tag, Gründe und Formulare (verlinkt auf den Filter), Protokoll mit Filtern (Ergebnis, Bewertung, Grund, Formular, Suchtext; werden beide Arten protokolliert, mit den Reitern „Durchgelassen“ und „Blockiert“ statt der Ergebnis-Auswahl), Einträge als „Spam“/„kein Spam“ markieren (durchgerutschter Spam wird gelb hervorgehoben), CSV-Export (Semikolon, UTF-8 mit BOM, Formelschutz), **Wortvorschläge**: Wörter und Wortpaare aus mindestens zwei Spam-Einträgen, die in keiner durchgelassenen oder als „kein Spam“ bewerteten Einsendung vorkommen und noch nicht in der Sperrliste stehen.
- **Einstellungen**: Status (CF7, zentrale Liste, Zeitstempel-Selbsttest), Einstellungen (mit Erklärung, welche CF7-Felder als Name/Nachricht eingetragen werden sollen und welche nicht), Text testen, Textbaustein für die Datenschutzerklärung (passt sich den Protokoll-Schaltern an).

Sichtbar nur für Administratoren mit einer `@fgr.design`-Adresse (Filter `fgr_antispam_can_manage`). Andere Administratoren sehen nur einen Hinweis, ihre POSTs werden ignoriert. Das ist ein Sichtschutz, keine Sicherheitsgrenze: Ein Administrator kann ohnehin Benutzer anlegen und Plugins bearbeiten.

Jede Einstellung lässt sich in der `wp-config.php` festlegen, z. B. `define( 'FGR_ANTISPAM_MAX_LINKS', 2 );` (Schlüssel in Großbuchstaben mit Präfix `FGR_ANTISPAM_`: `ENABLED`, `CENTRAL`, `CENTRAL_URL`, `EXCEPTIONS`, `MAX_LINKS`, `BLOCK_SCRIPTS`, `BLOCK_HTML`, `MIN_LENGTH`, `MIN_SECONDS`, `HONEYPOT`, `NAME_FIELDS`, `NAME_EXCLUDE`, `MESSAGE_FIELDS`, `MESSAGE_EXCLUDE`, `MESSAGE`, `REPORTING`, `LOG_PASSED`, `RETENTION`, `RETENTION_PASSED`, `STORE_FULL`, `COMMENTS`, `COMMENT_REVIEWS`, `COMMENT_MAX_LINKS`, `COMMENT_MIN_LENGTH`, `COMMENT_ACTION`, `BLOCK_PINGS`). Das Feld ist dann im Backend gesperrt.

## WP-CLI

| Befehl | Zweck |
|---|---|
| `wp fgr-spam report [--from=JJJJ-MM-TT] [--to=…] [--form=<id>] [--by=rule\|form_id\|day\|all] [--format=table\|csv\|json]` | Tageszähler auswerten |
| `wp fgr-spam entries [--from=…] [--to=…] [--form=<id>] [--result=blocked\|passed] [--verdict=spam\|ham\|none] [--limit=100] [--format=…]` | Einzeleinträge |
| `wp fgr-spam suggest [--min=10] [--limit=25]` | Wortvorschläge für die zentrale Liste |
| `wp fgr-spam hub-export` | nur Zentrale: freigegebene Liste als Text (für den Cronjob) |
| `wp fgr-spam hub-import <datei\|https-url>` | nur Zentrale: Liste importieren und freigeben, `#`-Überschriften → Gruppen |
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
│   ├── class-fgr-as-comments.php    # Prüfung von Kommentaren (ab v1.7.0)
│   ├── class-fgr-as-log.php         # Protokoll, Zähler, Aufräumen
│   ├── class-fgr-as-admin.php       # Backend
│   ├── class-fgr-as-hub.php         # Zentrale (nur fgr.design): Einfügen, Freigabe, Export
│   └── class-fgr-as-cli.php         # WP-CLI
├── assets/js/fgr-antispam.js        # Zeitstempel holen
├── lib/plugin-update-checker/
└── uninstall.php                    # Tabellen, Optionen, Transients, Cron-Ereignisse
```

Optionen: `fgr_antispam` (Einstellungen), `fgr_antispam_secret`, `fgr_antispam_central`, `fgr_antispam_db`. Cron: `fgr_antispam_refresh` (zweimal täglich), `fgr_antispam_daily`.

## Datenschutz

Die Prüfung läuft vollständig auf dem Server der Seite. Rechtsgrundlage: berechtigtes Interesse (Art. 6 Abs. 1 lit. f DSGVO). Ein Textbaustein für die Datenschutzerklärung steht im Backend. Keine Rechtsberatung – die endgültige Bewertung liegt beim Datenschutzbeauftragten.

**Mindestanforderungen:** PHP 7.4+, WordPress 6.0+, Contact Form 7 (getestet mit 6.2.6). Ohne CF7 ruht die Formularprüfung; Kommentare werden mit der Einstellung `comments` trotzdem geprüft, sonst gilt für sie nur die zentrale Liste über die WordPress-Sperrliste.
