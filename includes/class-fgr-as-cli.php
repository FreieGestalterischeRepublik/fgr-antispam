<?php
defined( 'ABSPATH' ) || exit;

/**
 * WP-CLI: wp fgr-spam report | entries | refresh | test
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
     * [--limit=<anzahl>]
     * : höchstens so viele Vorschläge, Standard 25.
     */
    public function suggest( $args, $assoc ) {
        $rows = FGR_AS_Log::suggestions( gmdate( 'Y-m-d', time() - 364 * DAY_IN_SECONDS ), gmdate( 'Y-m-d' ), (int) ( $assoc['limit'] ?? 25 ) );
        if ( ! $rows ) {
            WP_CLI::log( 'Noch keine Vorschläge.' );
            return;
        }
        WP_CLI\Utils\format_items( 'table', $rows, [ 'term', 'spam' ] );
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
        $data = [ ( FGR_AS_Config::lines( $c['message_fields'], true )[0] ?? 'your-message' ) => $args[0] ];
        if ( isset( $assoc['name'] ) ) {
            $data[ FGR_AS_Config::lines( $c['name_fields'], true )[0] ?? 'your-name' ] = $assoc['name'];
        }
        $rule = FGR_AS_Rules::evaluate( $data, [], null, [ 'min_seconds' => 0, 'honeypot' => false ] );
        if ( '' === $rule ) {
            WP_CLI::success( 'würde durchgehen' );
        } else {
            WP_CLI::log( 'würde abgelehnt: ' . $rule . ' – ' . ( FGR_AS_Log::RULES[ $rule ] ?? '' ) );
        }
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
