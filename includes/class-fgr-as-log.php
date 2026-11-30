<?php
defined( 'ABSPATH' ) || exit;

/**
 * Protokoll und Auswertung.
 *
 * - {prefix}fgr_spamlog: Einzeleinträge – blockierte Einsendungen (Einstellung „reporting“) und optional auch
 *   durchgelassene („log_passed“). Zeit (UTC), Formular, Ergebnis, Regel, IP-Hash, Textauszug, Messwerte
 *   (Sekunden bis zum Absenden, Links, Länge, fremde Zeichen, Zeitstempel gültig) und die Bewertung durch FGR
 *   („spam“/„ham“). Gelöscht nach der Aufbewahrungsfrist (1–30 Tage, Standard 14).
 * - {prefix}fgr_spamcount: Tageszähler je Formular und Regel (durchgelassen = Regel „passed“) ohne
 *   Personenbezug, 12 Monate.
 */
class FGR_AS_Log {

    const DB_VERSION = '2';
    const DB_OPTION  = 'fgr_antispam_db';
    const CRON       = 'fgr_antispam_daily';
    const COUNT_DAYS = 365;

    /** Regel-Kennungen und ihre Beschreibung */
    const RULES = [
        'honeypot'  => 'Honeypot-Feld ausgefüllt',
        'no_token'  => 'ohne gültigen Zeitstempel (Formular nicht geladen, z. B. Bot sendet direkt)',
        'too_fast'  => 'zu schnell abgeschickt',
        'name_url'  => 'Adresse im Namensfeld',
        'script'    => 'kyrillische oder chinesische Zeichen',
        'links'     => 'zu viele Links',
        'too_short' => 'Nachricht zu kurz',
        'blocklist' => 'Begriff aus der Sperrliste',
        'other'     => 'von Contact Form 7 selbst abgelehnt (z. B. Sperrliste über IP/Browser, Akismet)',
        'passed'    => 'durchgelassen',
    ];

    const VERDICTS = [ '' => 'nicht bewertet', 'spam' => 'Spam', 'ham' => 'kein Spam' ];

    /** Wörter, die in Wortvorschlägen nichts zu suchen haben */
    const STOPWORDS = 'aber alle allem also auch auf aus bei bin bis bitte dann dass das dem den der des die dies diese dieser doch dort durch ein eine einem einen einer eines euch fuer für gibt habe haben hallo hat ich ihr ihre ihnen ist jetzt kann koennen können mehr mich mir mit nach nicht noch nur oder ohne sehr sich sie sind über und uns unser unsere vom von vor war wenn werden wie wir wird zum zur about also and are can for from have hello here into just like more not our that the their there this with would will you your';

    public static function init(): void {
        add_action( 'plugins_loaded', function () {
            if ( get_option( self::DB_OPTION ) !== self::DB_VERSION ) {
                self::install(); // nach Auto-Updates läuft der Aktivierungs-Hook nicht
            }
        } );
        add_action( self::CRON, [ __CLASS__, 'cleanup' ] );
        add_action( 'init', function () {
            if ( ! wp_next_scheduled( self::CRON ) ) {
                wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', self::CRON );
            }
        } );
    }

    public static function table( string $name = 'log' ): string {
        global $wpdb;
        return $wpdb->prefix . ( 'log' === $name ? 'fgr_spamlog' : 'fgr_spamcount' );
    }

    public static function install(): void {
        global $wpdb;
        require_once ABSPATH . 'wp-admin/includes/upgrade.php';
        $charset = $wpdb->get_charset_collate();
        dbDelta( 'CREATE TABLE ' . self::table() . " (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  created_at datetime NOT NULL,
  form_id bigint(20) unsigned NOT NULL DEFAULT 0,
  result varchar(10) NOT NULL DEFAULT 'blocked',
  rule varchar(20) NOT NULL DEFAULT '',
  verdict varchar(10) NOT NULL DEFAULT '',
  ip_hash char(64) NOT NULL DEFAULT '',
  excerpt varchar(255) NOT NULL DEFAULT '',
  signals varchar(255) NOT NULL DEFAULT '',
  PRIMARY KEY  (id),
  KEY created_at (created_at),
  KEY form_rule (form_id,rule),
  KEY result_verdict (result,verdict)
) $charset;" );
        dbDelta( 'CREATE TABLE ' . self::table( 'count' ) . " (
  day date NOT NULL,
  form_id bigint(20) unsigned NOT NULL DEFAULT 0,
  rule varchar(20) NOT NULL DEFAULT '',
  hits int(10) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (day,form_id,rule)
) $charset;" );
        update_option( self::DB_OPTION, self::DB_VERSION, false );
    }

    /**
     * Einsendung protokollieren – blockierte nur mit „reporting“, durchgelassene nur mit „log_passed“.
     *
     * @param string $rule    Regel-Kennung, bei durchgelassenen „passed“
     * @param array  $signals Messwerte (siehe FGR_AS_Rules::signals)
     */
    public static function add( int $form_id, string $rule, string $ip, string $text, array $signals = [] ): void {
        $passed = 'passed' === $rule;
        if ( ! FGR_AS_Config::get( $passed ? 'log_passed' : 'reporting' ) ) {
            return;
        }
        global $wpdb;
        $now = time();
        $wpdb->insert( self::table(), [
            'created_at' => gmdate( 'Y-m-d H:i:s', $now ),
            'form_id'    => $form_id,
            'result'     => $passed ? 'passed' : 'blocked',
            'rule'       => $rule,
            'ip_hash'    => '' === $ip ? '' : hash_hmac( 'sha256', $ip, FGR_AS_Config::secret() ),
            'excerpt'    => self::excerpt( $text ),
            'signals'    => substr( (string) wp_json_encode( $signals ), 0, 255 ),
        ], [ '%s', '%d', '%s', '%s', '%s', '%s', '%s' ] );
        $wpdb->query( $wpdb->prepare(
            'INSERT INTO ' . self::table( 'count' ) . ' (day, form_id, rule, hits) VALUES (%s, %d, %s, 1) ON DUPLICATE KEY UPDATE hits = hits + 1',
            gmdate( 'Y-m-d', $now ), $form_id, $rule
        ) );
    }

    /** Textauszug: höchstens 200 Zeichen, ohne E-Mail-Adressen und Telefonnummern */
    public static function excerpt( string $text ): string {
        $text = wp_strip_all_tags( $text );
        $text = preg_replace( '/[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+/u', '[E-Mail]', $text );
        $text = preg_replace( '/(?<!\w)\+?\(?\d[\d\s\/\-().]{5,}\d(?!\w)/u', '[Telefon]', $text );
        $text = trim( preg_replace( '/\s+/u', ' ', $text ) );
        return function_exists( 'mb_substr' ) ? mb_substr( $text, 0, 200, 'UTF-8' ) : substr( $text, 0, 200 );
    }

    /** täglich: Einzeleinträge nach der Frist, Zähler nach 12 Monaten löschen */
    public static function cleanup(): void {
        global $wpdb;
        $days = FGR_AS_Config::get( 'retention' );
        $wpdb->query( $wpdb->prepare( 'DELETE FROM ' . self::table() . ' WHERE created_at < %s', gmdate( 'Y-m-d H:i:s', time() - $days * DAY_IN_SECONDS ) ) );
        $wpdb->query( $wpdb->prepare( 'DELETE FROM ' . self::table( 'count' ) . ' WHERE day < %s', gmdate( 'Y-m-d', time() - self::COUNT_DAYS * DAY_IN_SECONDS ) ) );
    }

    // ── Auswertung ───────────────────────────────────────────────────────────

    /** Zähler im Zeitraum (Y-m-d, einschließlich), optional ein Formular; gruppiert nach $by */
    public static function counts( string $from, string $to, int $form_id = 0, string $by = 'rule' ): array {
        global $wpdb;
        $by    = in_array( $by, [ 'rule', 'form_id', 'day', 'all' ], true ) ? $by : 'rule';
        $group = 'all' === $by ? 'day, form_id, rule' : $by;
        $where = $wpdb->prepare( 'day BETWEEN %s AND %s', $from, $to ) . ( $form_id ? $wpdb->prepare( ' AND form_id = %d', $form_id ) : '' );
        // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
        return $wpdb->get_results( "SELECT $group, SUM(hits) AS hits FROM " . self::table( 'count' ) . " WHERE $where GROUP BY $group ORDER BY " . ( 'all' === $by ? 'day DESC, form_id, rule' : 'hits DESC' ), ARRAY_A );
    }

    /** blockiert/durchgelassen je Tag oder je Formular (aus den Zählern) */
    public static function split( string $from, string $to, string $by = 'day' ): array {
        global $wpdb;
        $by = 'form_id' === $by ? 'form_id' : 'day';
        // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
        $rows = $wpdb->get_results( $wpdb->prepare( "SELECT $by AS k, SUM(IF(rule = 'passed', 0, hits)) AS blocked, SUM(IF(rule = 'passed', hits, 0)) AS passed FROM " . self::table( 'count' ) . " WHERE day BETWEEN %s AND %s GROUP BY $by ORDER BY $by", $from, $to ), ARRAY_A );
        $out = [];
        foreach ( $rows as $r ) {
            $out[ $r['k'] ] = [ 'blocked' => (int) $r['blocked'], 'passed' => (int) $r['passed'] ];
        }
        return $out;
    }

    /** Bewertungen im Protokoll: durchgerutschter Spam, Fehlalarme, offene Einträge */
    public static function verdict_counts( string $from, string $to ): array {
        global $wpdb;
        $rows = $wpdb->get_results( $wpdb->prepare( 'SELECT result, verdict, COUNT(*) AS n FROM ' . self::table() . ' WHERE created_at BETWEEN %s AND %s GROUP BY result, verdict', $from . ' 00:00:00', $to . ' 23:59:59' ), ARRAY_A );
        $out = [ 'slipped' => 0, 'false_positive' => 0, 'open_passed' => 0, 'open_blocked' => 0 ];
        foreach ( $rows as $r ) {
            $n = (int) $r['n'];
            if ( 'passed' === $r['result'] && 'spam' === $r['verdict'] ) {
                $out['slipped'] += $n;
            } elseif ( 'blocked' === $r['result'] && 'ham' === $r['verdict'] ) {
                $out['false_positive'] += $n;
            } elseif ( '' === $r['verdict'] ) {
                $out[ 'passed' === $r['result'] ? 'open_passed' : 'open_blocked' ] += $n;
            }
        }
        return $out;
    }

    /**
     * WHERE-Bedingung für Einzeleinträge.
     *
     * @param array $f from, to (Y-m-d), form, result (blocked|passed), rule, verdict (spam|ham|none), q (Suchtext)
     */
    private static function where( array $f ): string {
        global $wpdb;
        $w = [ $wpdb->prepare( 'created_at BETWEEN %s AND %s', ( $f['from'] ?? '2000-01-01' ) . ' 00:00:00', ( $f['to'] ?? gmdate( 'Y-m-d' ) ) . ' 23:59:59' ) ];
        if ( ! empty( $f['form'] ) ) {
            $w[] = $wpdb->prepare( 'form_id = %d', (int) $f['form'] );
        }
        if ( ! empty( $f['result'] ) && in_array( $f['result'], [ 'blocked', 'passed' ], true ) ) {
            $w[] = $wpdb->prepare( 'result = %s', $f['result'] );
        }
        if ( ! empty( $f['rule'] ) && isset( self::RULES[ $f['rule'] ] ) ) {
            $w[] = $wpdb->prepare( 'rule = %s', $f['rule'] );
        }
        if ( ! empty( $f['verdict'] ) ) {
            $w[] = $wpdb->prepare( 'verdict = %s', 'none' === $f['verdict'] ? '' : ( 'spam' === $f['verdict'] ? 'spam' : 'ham' ) );
        }
        if ( isset( $f['q'] ) && '' !== trim( (string) $f['q'] ) ) {
            $w[] = $wpdb->prepare( 'excerpt LIKE %s', '%' . $wpdb->esc_like( trim( (string) $f['q'] ) ) . '%' );
        }
        return implode( ' AND ', $w );
    }

    /** Einzeleinträge, neueste zuerst */
    public static function entries( array $filter, int $limit = 50, int $offset = 0 ): array {
        global $wpdb;
        // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
        return $wpdb->get_results( 'SELECT id, created_at, form_id, result, rule, verdict, ip_hash, excerpt, signals FROM ' . self::table() . ' WHERE ' . self::where( $filter ) . ' ORDER BY id DESC LIMIT ' . max( 1, $limit ) . ' OFFSET ' . max( 0, $offset ), ARRAY_A );
    }

    public static function count_entries( array $filter ): int {
        global $wpdb;
        // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
        return (int) $wpdb->get_var( 'SELECT COUNT(*) FROM ' . self::table() . ' WHERE ' . self::where( $filter ) );
    }

    /** Bewertung durch FGR setzen: spam, ham oder '' (zurücksetzen) */
    public static function set_verdict( array $ids, string $verdict ): int {
        global $wpdb;
        $ids = array_values( array_filter( array_map( 'intval', $ids ) ) );
        if ( ! $ids || ! isset( self::VERDICTS[ $verdict ] ) ) {
            return 0;
        }
        $in = implode( ',', $ids );
        // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
        return (int) $wpdb->query( $wpdb->prepare( 'UPDATE ' . self::table() . " SET verdict = %s WHERE id IN ($in)", $verdict ) );
    }

    /**
     * Wortvorschläge für die Sperrliste: Wörter und Wortpaare, die in als Spam bewerteten (und blockierten)
     * Einträgen häufig vorkommen, aber nie in als „kein Spam“ bewerteten oder unbewerteten durchgelassenen
     * Einträgen, und die noch nicht in der Sperrliste stehen.
     *
     * @return array<int,array{term:string,spam:int}>
     */
    public static function suggestions( string $from, string $to, int $limit = 25 ): array {
        global $wpdb;
        $rows = $wpdb->get_results( $wpdb->prepare( 'SELECT result, verdict, excerpt FROM ' . self::table() . ' WHERE created_at BETWEEN %s AND %s', $from . ' 00:00:00', $to . ' 23:59:59' ), ARRAY_A );
        $spam = [];
        $good = [];
        foreach ( $rows as $r ) {
            $is_spam = 'spam' === $r['verdict'] || ( 'blocked' === $r['result'] && 'ham' !== $r['verdict'] );
            $terms   = self::terms_of( $r['excerpt'] );
            foreach ( $terms as $t ) {
                if ( $is_spam ) {
                    $spam[ $t ] = ( $spam[ $t ] ?? 0 ) + 1;
                } else {
                    $good[ $t ] = true;
                }
            }
        }
        $blocked = FGR_AS_Blocklist::terms();
        $out     = [];
        arsort( $spam );
        foreach ( $spam as $t => $n ) {
            if ( $n < 2 || isset( $good[ $t ] ) || '' !== FGR_AS_Blocklist::match( $t, $blocked ) ) {
                continue;
            }
            $out[] = [ 'term' => (string) $t, 'spam' => $n ];
            if ( count( $out ) >= $limit ) {
                break;
            }
        }
        return $out;
    }

    /** Wörter (ab 4 Buchstaben, ohne Füllwörter) und Wortpaare eines Auszugs, je einmal */
    private static function terms_of( string $text ): array {
        static $stop = null;
        if ( null === $stop ) {
            $stop = array_flip( explode( ' ', self::STOPWORDS ) );
        }
        $text  = function_exists( 'mb_strtolower' ) ? mb_strtolower( $text, 'UTF-8' ) : strtolower( $text );
        $text  = preg_replace( '/\[(e-mail|telefon)\]|https?:\/\/\S+|www\.\S+/u', ' ', $text );
        $words = preg_split( '/[^\p{L}\p{N}]+/u', $text, -1, PREG_SPLIT_NO_EMPTY );
        $out   = [];
        $prev  = '';
        foreach ( $words as $w ) {
            $keep = ( function_exists( 'mb_strlen' ) ? mb_strlen( $w, 'UTF-8' ) : strlen( $w ) ) >= 4 && ! isset( $stop[ $w ] ) && ! ctype_digit( $w );
            if ( $keep ) {
                $out[ $w ] = true;
                if ( '' !== $prev ) {
                    $out[ $prev . ' ' . $w ] = true;
                }
            }
            $prev = $keep ? $w : '';
        }
        return array_keys( $out );
    }

    public static function form_title( int $id ): string {
        $title = $id ? get_the_title( $id ) : '';
        return $title ? $title . ' (#' . $id . ')' : ( $id ? '#' . $id : '–' );
    }

    /** Messwerte lesbar, z. B. „12 s · 1 Link · 230 Zeichen“ */
    public static function signals_label( string $json ): string {
        $s = json_decode( $json, true );
        if ( ! is_array( $s ) ) {
            return '';
        }
        $out = [];
        if ( isset( $s['secs'] ) ) {
            $out[] = null === $s['secs'] ? 'kein Zeitstempel' : ( $s['secs'] >= 3600 ? round( $s['secs'] / 3600, 1 ) . ' Std.' : ( $s['secs'] >= 120 ? round( $s['secs'] / 60 ) . ' Min.' : $s['secs'] . ' s' ) );
        }
        if ( ! empty( $s['links'] ) ) {
            $out[] = $s['links'] . ' Link' . ( 1 === $s['links'] ? '' : 's' );
        }
        if ( isset( $s['len'] ) ) {
            $out[] = $s['len'] . ' Zeichen';
        }
        if ( ! empty( $s['script'] ) ) {
            $out[] = 'fremde Zeichen';
        }
        if ( ! empty( $s['latin_ratio'] ) && $s['latin_ratio'] < 100 ) {
            $out[] = $s['latin_ratio'] . ' % lat.';
        }
        return implode( ' · ', $out );
    }
}
