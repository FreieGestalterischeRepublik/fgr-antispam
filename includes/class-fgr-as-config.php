<?php
defined( 'ABSPATH' ) || exit;

/**
 * Einstellungen: eine Option (Array), jeder Wert zusätzlich per Konstante in der wp-config.php
 * überschreibbar, z. B. define( 'FGR_ANTISPAM_MAX_LINKS', 2 ); – dann ist das Feld im Backend gesperrt.
 */
class FGR_AS_Config {

    const OPTION = 'fgr_antispam';
    const SECRET = 'fgr_antispam_secret';

    /** Schlüssel => Standardwert */
    const DEFAULTS = [
        'enabled'        => true,
        'central'        => true,
        'central_url'    => 'https://fgr-plugins-api.fgr.design/antispam/blocklist.txt',
        'exceptions'     => '',            // ein Begriff pro Zeile
        'max_links'      => 1,
        'block_scripts'  => true,          // kyrillisch, chinesisch
        'block_html'     => true,          // HTML-Tags oder BBCode-Links in einem Feld
        'block_gibberish' => true,         // Buchstabensalat in mindestens zwei Feldern
        'block_ua'       => true,          // keine oder in Anführungszeichen gesetzte Browserkennung
        'min_length'     => 10,
        'min_seconds'    => 3,             // 0 = Zeitprüfung aus
        'honeypot'       => true,
        'name_fields'    => '',            // leer = automatisch (Textfelder mit „name“ im Feldnamen), sonst feste Liste
        'name_exclude'   => '',            // nie als Name behandeln
        'message_fields' => '',            // leer = automatisch (alle [textarea]-Felder), sonst feste Liste
        'message_exclude' => '',           // nie als Nachricht behandeln (z. B. Felder mit kurzen gültigen Antworten)
        'message'        => '',            // eigener Hinweis bei Ablehnung (leer = Text des Formulars)
        'reporting'      => false,         // blockierte Einsendungen protokollieren
        'log_passed'     => false,         // durchgelassene Einsendungen protokollieren (nur Nachrichtentext)
        'retention'      => 14,            // Tage, 1–30: blockierte Einträge; danach auch IP-Hash der durchgelassenen weg
        'retention_passed' => 365,         // Tage, 1–730: durchgelassene Einträge
        'store_full'     => false,         // durchgelassene Einsendungen vollständig speichern (alle Felder, statt Flamingo)
        // Kommentare (ab v1.7.0)
        'comments'           => false,     // Blog-Kommentare prüfen
        'comment_reviews'    => false,     // auch WooCommerce-Produktbewertungen
        'comment_max_links'  => 2,         // Links im Kommentartext (das Website-Feld zählt nicht)
        'comment_min_length' => 0,         // 0 = aus („Danke!“ ist ein echter Kommentar)
        'comment_action'     => 'spam',    // Inhalts-Treffer: 'spam' = Spam-Ordner, 'reject' = abweisen
        'block_pings'        => true,      // Pingbacks und Trackbacks ablehnen (nur mit „comments“)
        // Registrierung und WooCommerce-Kasse (ab v1.8.0)
        'registration'       => false,     // Registrierung prüfen (WooCommerce „Mein Konto“ und wp-login.php)
        'disposable'         => true,      // Wegwerf-E-Mail-Adressen ablehnen (nur mit „registration“)
        'register_limit'     => 3,         // neue Konten pro IP und Stunde, 0 = unbegrenzt
        'wc_checkout'        => false,     // Kasse vor Kartentests schützen
        'checkout_attempts'  => 15,        // Bestellversuche pro IP und Stunde, 0 = unbegrenzt
        'checkout_failed'    => 5,         // fehlgeschlagene Zahlungen pro IP und Stunde, 0 = unbegrenzt
        // GiveWP (ab v1.11.0)
        'givewp'             => false,     // Spendenformulare prüfen (Browserkennung, Mindestzeit)
        'givewp_min_seconds' => 8,         // Mindestzeit für Spenden, 0 = aus, höchstens 60
    ];

    private static $cache = null;

    public static function all(): array {
        if ( null === self::$cache ) {
            $saved = (array) get_option( self::OPTION, [] );
            $out   = [];
            foreach ( self::DEFAULTS as $key => $default ) {
                $value       = self::locked( $key ) ? constant( self::constant( $key ) ) : ( $saved[ $key ] ?? $default );
                $out[ $key ] = self::cast( $key, $value );
            }
            self::$cache = $out;
        }
        return self::$cache;
    }

    public static function get( string $key ) {
        return self::all()[ $key ];
    }

    public static function save( array $values ): void {
        $out = [];
        foreach ( self::DEFAULTS as $key => $default ) {
            $out[ $key ] = self::cast( $key, $values[ $key ] ?? $default );
        }
        update_option( self::OPTION, $out, false );
        self::$cache = null;
    }

    public static function constant( string $key ): string {
        return 'FGR_ANTISPAM_' . strtoupper( $key );
    }

    /** per Konstante festgelegt */
    public static function locked( string $key ): bool {
        return defined( self::constant( $key ) );
    }

    private static function cast( string $key, $value ) {
        $default = self::DEFAULTS[ $key ];
        if ( is_bool( $default ) ) {
            return (bool) $value;
        }
        if ( is_int( $default ) ) {
            $value = max( 0, (int) $value );
            if ( 'retention' === $key ) {
                return min( 30, max( 1, $value ) );
            }
            if ( 'retention_passed' === $key ) {
                return min( 730, max( 1, $value ) );
            }
            if ( in_array( $key, [ 'register_limit', 'checkout_attempts', 'checkout_failed' ], true ) ) {
                return min( 99, $value );
            }
            if ( 'givewp_min_seconds' === $key ) {
                return min( 60, $value ); // ein Tippfehler darf keine Spenden aussperren
            }
            return $value;
        }
        $value = trim( (string) $value );
        if ( 'comment_action' === $key ) {
            return 'reject' === $value ? 'reject' : 'spam';
        }
        // bis v1.5 gespeicherte alte Voreinstellungen bedeuten jetzt „automatisch“
        if ( ( 'name_fields' === $key && 'your-name' === $value ) || ( 'message_fields' === $key && 'your-message' === $value ) ) {
            return '';
        }
        return $value;
    }

    /** Liste aus einem Text (Zeilen oder Komma) */
    public static function lines( string $text, bool $comma = false ): array {
        $parts = preg_split( $comma ? '/[\r\n,]+/' : '/\r\n|\r|\n/', $text );
        return array_values( array_unique( array_filter( array_map( 'trim', $parts ), 'strlen' ) ) );
    }

    /** Geheimnis der Seite (Zeitstempel-Signatur, IP-Hash), wird einmal erzeugt */
    public static function secret(): string {
        $secret = (string) get_option( self::SECRET, '' );
        if ( strlen( $secret ) < 32 ) {
            $secret = wp_generate_password( 64, true, true );
            update_option( self::SECRET, $secret, false );
        }
        return $secret;
    }

    /**
     * Einstellungen und Protokoll nur für die Agentur: Administratoren mit einer @fgr.design-Adresse.
     * Filter fgr_antispam_can_manage für Ausnahmen.
     */
    public static function can_manage( ?WP_User $user = null ): bool {
        $user = $user ?: wp_get_current_user();
        $ok   = $user && $user->exists() && user_can( $user, 'manage_options' )
            && '@fgr.design' === strtolower( substr( (string) $user->user_email, -11 ) );
        return (bool) apply_filters( 'fgr_antispam_can_manage', $ok, $user );
    }
}
