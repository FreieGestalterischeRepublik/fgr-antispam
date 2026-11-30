<?php
defined( 'ABSPATH' ) || exit;

/**
 * Spam-Protokoll (nur wenn „Reporting“ an ist):
 * - {prefix}fgr_spamlog: Einzeleinträge (Zeit UTC, Formular, Regel, IP-Hash, Textauszug), werden nach der
 *   Aufbewahrungsfrist (1–30 Tage, Standard 14) gelöscht
 * - {prefix}fgr_spamcount: Tageszähler je Formular und Regel ohne Personenbezug, 12 Monate
 */
class FGR_AS_Log {

    const DB_VERSION = '1';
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
    ];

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
  rule varchar(20) NOT NULL DEFAULT '',
  ip_hash char(64) NOT NULL DEFAULT '',
  excerpt varchar(255) NOT NULL DEFAULT '',
  PRIMARY KEY  (id),
  KEY created_at (created_at),
  KEY form_rule (form_id,rule)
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

    /** abgewehrte Einsendung protokollieren (nur mit aktivem Reporting) */
    public static function add( int $form_id, string $rule, string $ip, string $text ): void {
        if ( ! FGR_AS_Config::get( 'reporting' ) ) {
            return;
        }
        global $wpdb;
        $now = time();
        $wpdb->insert( self::table(), [
            'created_at' => gmdate( 'Y-m-d H:i:s', $now ),
            'form_id'    => $form_id,
            'rule'       => $rule,
            'ip_hash'    => '' === $ip ? '' : hash_hmac( 'sha256', $ip, FGR_AS_Config::secret() ),
            'excerpt'    => self::excerpt( $text ),
        ], [ '%s', '%d', '%s', '%s', '%s' ] );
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

    /** Zähler im Zeitraum (Y-m-d, einschließlich), optional ein Formular; gruppiert nach $by */
    public static function counts( string $from, string $to, int $form_id = 0, string $by = 'rule' ): array {
        global $wpdb;
        $by    = in_array( $by, [ 'rule', 'form_id', 'day', 'all' ], true ) ? $by : 'rule';
        $group = 'all' === $by ? 'day, form_id, rule' : $by;
        $where = $wpdb->prepare( 'day BETWEEN %s AND %s', $from, $to ) . ( $form_id ? $wpdb->prepare( ' AND form_id = %d', $form_id ) : '' );
        // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
        return $wpdb->get_results( "SELECT $group, SUM(hits) AS hits FROM " . self::table( 'count' ) . " WHERE $where GROUP BY $group ORDER BY " . ( 'all' === $by ? 'day DESC, form_id, rule' : 'hits DESC' ), ARRAY_A );
    }

    /** Einzeleinträge, neueste zuerst */
    public static function entries( string $from, string $to, int $form_id = 0, int $limit = 200 ): array {
        global $wpdb;
        $where = $wpdb->prepare( 'created_at BETWEEN %s AND %s', $from . ' 00:00:00', $to . ' 23:59:59' ) . ( $form_id ? $wpdb->prepare( ' AND form_id = %d', $form_id ) : '' );
        // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
        return $wpdb->get_results( 'SELECT created_at, form_id, rule, ip_hash, excerpt FROM ' . self::table() . " WHERE $where ORDER BY id DESC LIMIT " . (int) $limit, ARRAY_A );
    }

    public static function form_title( int $id ): string {
        $title = $id ? get_the_title( $id ) : '';
        return $title ? $title . ' (#' . $id . ')' : ( $id ? '#' . $id : '–' );
    }
}
