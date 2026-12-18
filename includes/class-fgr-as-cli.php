<?php
defined( 'ABSPATH' ) || exit;

/**
 * WP-CLI: wp fgr-spam report | entries | refresh | test | unblock
 */
class FGR_AS_CLI {

    /**
     * Abgewehrte Einsendungen (Tageszähler) für einen Zeitraum.
     *
     * [--from=<datum>]
     * : Beginn (JJJJ-MM-TT), Standard: vor 30 Tagen.
     *
     * [--to=<datum>]
     * : Ende (JJJJ-MM-TT), Standard: heute.
     *
     * [--form=<id>]
     * : nur dieses CF7-Formular.
     *
     * [--by=<gruppe>]
     * : rule (Standard), form_id, day oder all.
     *
     * [--format=<format>]
     * : table (Standard), csv, json.
     *
     * ## EXAMPLES
     *
     *     wp fgr-spam report --from=2026-11-01 --by=all --format=csv
     */
    public function report( $args, $assoc ) {
        list( $from, $to ) = self::range( $assoc );
        $rows = FGR_AS_Log::counts( $from, $to, (int) ( $assoc['form'] ?? 0 ), $assoc['by'] ?? 'rule' );
        if ( ! $rows ) {
            WP_CLI::log( "Keine abgewehrten Einsendungen von $from bis $to" . ( FGR_AS_Config::get( 'reporting' ) ? '.' : ' (Protokoll ist aus).' ) );
            return;
        }
        WP_CLI\Utils\format_items( $assoc['format'] ?? 'table', $rows, array_keys( $rows[0] ) );
    }

    /**
     * Einzeleinträge des Protokolls (nur innerhalb der Aufbewahrungsfrist).
     *
     * [--from=<datum>]
     * : Beginn (JJJJ-MM-TT), Standard: vor 30 Tagen.
     *
     * [--to=<datum>]
     * : Ende (JJJJ-MM-TT), Standard: heute.
     *
     * [--form=<id>]
     * : nur dieses CF7-Formular.
     *
     * [--result=<ergebnis>]
     * : blocked oder passed.
     *
     * [--verdict=<bewertung>]
     * : spam, ham oder none.
     *
     * [--limit=<anzahl>]
     * : höchstens so viele Einträge, Standard 100.
     *
     * [--format=<format>]
     * : table (Standard), csv, json.
     */
    public function entries( $args, $assoc ) {
        list( $from, $to ) = self::range( $assoc );
        $rows = FGR_AS_Log::entries( [
            'from'    => $from,
            'to'      => $to,
            'form'    => (int) ( $assoc['form'] ?? 0 ),
            'result'  => $assoc['result'] ?? '',
            'verdict' => $assoc['verdict'] ?? '',
        ], (int) ( $assoc['limit'] ?? 100 ) );
        if ( ! $rows ) {
            WP_CLI::log( 'Keine Einträge.' );
            return;
        }
        WP_CLI\Utils\format_items( $assoc['format'] ?? 'table', $rows, array_keys( $rows[0] ) );
    }

    /**
     * Wortvorschläge für die zentrale Liste aus dem Protokoll (letzte 12 Monate).
     *
     * [--min=<treffer>]
     * : Mindestanzahl Treffer, Standard 10.
     *
     * [--limit=<anzahl>]
     * : höchstens so viele Vorschläge, Standard 25.
     */
    public function suggest( $args, $assoc ) {
        $res = FGR_AS_Log::suggestions( [ 'min' => (int) ( $assoc['min'] ?? 10 ), 'limit' => (int) ( $assoc['limit'] ?? 25 ) ] );
        if ( ! $res['rows'] ) {
            WP_CLI::log( 'Keine Vorschläge mit dieser Mindestanzahl.' );
            return;
        }
        WP_CLI\Utils\format_items( 'table', $res['rows'], [ 'term', 'hits', 'last_seen', 'ham' ] );
    }

    /**
     * Zentrale Wortliste neu laden.
     */
    public function refresh() {
        $data = FGR_AS_Blocklist::refresh();
        if ( '' !== $data['error'] ) {
            WP_CLI::warning( 'Nicht geladen: ' . $data['error'] . ' – es gilt die zuletzt geladene Liste (' . count( $data['terms'] ) . ' Begriffe).' );
            return;
        }
        WP_CLI::success( count( $data['terms'] ) . ' Begriffe geladen.' );
    }

    /**
     * Einen Nachrichtentext gegen die Regeln prüfen (ohne Zeitprüfung und Honeypot).
     *
     * <text>
     * : Nachricht.
     *
     * [--name=<name>]
     * : Inhalt des Namensfelds.
     */
    public function test( $args, $assoc ) {
        $c    = FGR_AS_Config::all();
        $data = [ 'nachricht' => $args[0] ];
        $tags = [ 'nachricht' => 'textarea' ];
        if ( isset( $assoc['name'] ) ) {
            $data['name'] = $assoc['name'];
            $tags['name'] = 'text';
        }
        $rule = FGR_AS_Rules::evaluate( $data, [], null, [ 'min_seconds' => 0, 'honeypot' => false, 'block_ua' => false, 'name_fields' => '', 'name_exclude' => '', 'message_fields' => '', 'message_exclude' => '' ], $tags );
        if ( '' === $rule ) {
            WP_CLI::success( 'würde durchgehen' );
        } else {
            WP_CLI::log( 'würde abgelehnt: ' . $rule . ' – ' . ( FGR_AS_Log::RULES[ $rule ] ?? '' ) );
        }
    }

    /**
     * Nur Zentrale (fgr.design): freigegebene Wortliste als Text ausgeben – für den Cronjob, der sie nach
     * fgr-plugins-api.fgr.design/antispam/blocklist.txt schreibt.
     *
     * @subcommand hub-export
     */
    public function hub_export() {
        if ( ! FGR_AS_Hub::enabled() ) {
            WP_CLI::error( 'Diese Seite ist nicht die Antispam-Zentrale (FGR_ANTISPAM_HUB fehlt).' );
        }
        echo FGR_AS_Hub::export(); // phpcs:ignore WordPress.Security.EscapeOutput
    }

    /**
     * Nur Zentrale: Wortliste importieren und als freigegeben übernehmen (Kommentar-Überschriften → Gruppen).
     *
     * <quelle>
     * : Datei oder https-Adresse, z. B. die bisherige blocklist.txt.
     *
     * @subcommand hub-import
     */
    public function hub_import( $args ) {
        if ( ! FGR_AS_Hub::enabled() ) {
            WP_CLI::error( 'Diese Seite ist nicht die Antispam-Zentrale (FGR_ANTISPAM_HUB fehlt).' );
        }
        FGR_AS_Hub::install();
        $src = $args[0];
        if ( 0 === strpos( $src, 'https://' ) ) {
            $res = wp_safe_remote_get( $src, [ 'timeout' => 10 ] );
            if ( is_wp_error( $res ) || 200 !== (int) wp_remote_retrieve_response_code( $res ) ) {
                WP_CLI::error( 'Nicht abrufbar: ' . $src );
            }
            $text = (string) wp_remote_retrieve_body( $res );
        } elseif ( is_readable( $src ) ) {
            $text = (string) file_get_contents( $src ); // phpcs:ignore WordPress.WP.AlternativeFunctions
        } else {
            WP_CLI::error( 'Nicht lesbar: ' . $src );
        }
        $c = FGR_AS_Hub::import( $text );
        WP_CLI::success( "{$c['new']} neu, {$c['approved']} schon vorhanden (freigegeben), {$c['invalid']} ungültig." );
    }

    /**
     * Zähler für eine IP-Adresse zurücksetzen (Registrierung und Kasse), z. B. wenn ein Kunde gesperrt wurde.
     *
     * <ip>
     * : IP-Adresse des Kunden.
     *
     * ## EXAMPLES
     *
     *     wp fgr-spam unblock 203.0.113.7
     */
    public function unblock( $args ) {
        $ip = (string) ( $args[0] ?? '' );
        if ( false === filter_var( $ip, FILTER_VALIDATE_IP ) ) {
            WP_CLI::error( 'Keine gültige IP-Adresse.' );
        }
        $hash = FGR_AS_Woo::ip_hash( $ip );
        WP_CLI::log( sprintf( 'letzte Stunde: %d Konten, %d Bestellversuche, %d fehlgeschlagene Zahlungen', FGR_AS_Woo::hits( 'reg', $hash ), FGR_AS_Woo::hits( 'try', $hash ), FGR_AS_Woo::hits( 'fail', $hash ) ) );
        FGR_AS_Woo::reset( $hash );
        WP_CLI::success( 'Zähler für ' . $ip . ' zurückgesetzt.' );
    }

    private static function range( array $assoc ): array {
        $from = $assoc['from'] ?? gmdate( 'Y-m-d', time() - 29 * DAY_IN_SECONDS );
        $to   = $assoc['to'] ?? gmdate( 'Y-m-d' );
        foreach ( [ $from, $to ] as $d ) {
            if ( ! preg_match( '/^\d{4}-\d{2}-\d{2}$/', $d ) ) {
                WP_CLI::error( 'Datum bitte als JJJJ-MM-TT: ' . $d );
            }
        }
        return [ $from, $to ];
    }
}
