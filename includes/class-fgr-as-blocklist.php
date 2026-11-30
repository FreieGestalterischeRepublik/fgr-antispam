<?php
defined( 'ABSPATH' ) || exit;

/**
 * Sperrliste: zentrale Wortliste vom Agentur-Server + lokale WP-Sperrliste
 * (Einstellungen → Diskussion → Unzulässige Kommentarschlüssel), abzüglich der Ausnahmen der Seite.
 *
 * - Abruf zweimal täglich per WP-Cron (Timeout 5 s), nie während einer Formular-Einsendung –
 *   außer es gibt noch gar keine Liste (erster Lauf).
 * - Die letzte erfolgreich geladene Liste bleibt in der Option fgr_antispam_central, auch wenn der Server
 *   später nicht erreichbar ist.
 * - Die zentrale Liste hängt per Filter option_disallowed_keys an der WP-Sperrliste. Die Datenbank wird nicht
 *   verändert. Damit gilt sie auch für die eigene Prüfung von Contact Form 7 und für Kommentare.
 */
class FGR_AS_Blocklist {

    const OPTION   = 'fgr_antispam_central';
    const CRON     = 'fgr_antispam_refresh';
    const MAX_SIZE = 1048576; // 1 MB
    const MAX_TERMS = 5000;

    public static function init(): void {
        add_filter( 'option_disallowed_keys', [ __CLASS__, 'merge' ] );
        add_filter( 'default_option_disallowed_keys', [ __CLASS__, 'merge' ] );
        add_action( self::CRON, [ __CLASS__, 'refresh' ] );
        add_action( 'init', function () {
            if ( ! wp_next_scheduled( self::CRON ) ) {
                wp_schedule_event( time() + MINUTE_IN_SECONDS, 'twicedaily', self::CRON );
            }
        } );
    }

    /** WP-Sperrliste + zentrale Liste − Ausnahmen (nicht auf der Seite, auf der man die lokale Liste bearbeitet) */
    public static function merge( $value ) {
        if ( ! FGR_AS_Config::get( 'enabled' ) || self::editing_local_list() ) {
            return $value;
        }
        $terms = self::terms( (string) $value );
        return implode( "\n", $terms );
    }

    /** Diskussions-Einstellungen: dort soll nur die lokale Liste erscheinen und gespeichert werden */
    private static function editing_local_list(): bool {
        global $pagenow;
        return is_admin() && ! wp_doing_ajax() && in_array( $pagenow ?? '', [ 'options-discussion.php', 'options.php' ], true );
    }

    /** alle Begriffe, die blocken: lokal + zentral − Ausnahmen */
    public static function terms( ?string $local = null ): array {
        if ( null === $local ) {
            remove_filter( 'option_disallowed_keys', [ __CLASS__, 'merge' ] );
            $local = (string) get_option( 'disallowed_keys', '' );
            add_filter( 'option_disallowed_keys', [ __CLASS__, 'merge' ] );
        }
        $terms = FGR_AS_Config::lines( $local );
        if ( FGR_AS_Config::get( 'central' ) ) {
            $terms = array_merge( $terms, self::central()['terms'] );
        }
        $except = array_map( [ __CLASS__, 'lower' ], FGR_AS_Config::lines( FGR_AS_Config::get( 'exceptions' ) ) );
        $out    = [];
        foreach ( $terms as $t ) {
            $key = self::lower( $t );
            if ( '' !== $key && ! in_array( $key, $except, true ) ) {
                $out[ $key ] = $t;
            }
        }
        return array_values( $out );
    }

    /** erster Begriff, der im Text vorkommt (Teilstring, Groß-/Kleinschreibung egal, wie WordPress) */
    public static function match( string $text, array $terms ): string {
        $text = self::lower( $text );
        foreach ( $terms as $t ) {
            if ( '' !== $t && false !== strpos( $text, self::lower( $t ) ) ) {
                return $t;
            }
        }
        return '';
    }

    private static function lower( string $s ): string {
        return function_exists( 'mb_strtolower' ) ? mb_strtolower( trim( $s ), 'UTF-8' ) : strtolower( trim( $s ) );
    }

    /** zuletzt geladene zentrale Liste: [ terms[], fetched, checked, error, url ] */
    public static function central(): array {
        $data = get_option( self::OPTION, null );
        if ( ! is_array( $data ) ) {
            // noch nie geladen: einmal versuchen, Fehler bleiben ohne Folgen
            $data = self::refresh();
        }
        return array_merge( [ 'terms' => [], 'fetched' => 0, 'checked' => 0, 'error' => '', 'url' => '' ], $data );
    }

    /** zentrale Liste neu laden; bei Fehler bleibt die letzte gute Liste */
    public static function refresh(): array {
        $old  = get_option( self::OPTION, null );
        $data = is_array( $old ) ? $old : [ 'terms' => [], 'fetched' => 0 ];
        $url  = FGR_AS_Config::get( 'central_url' );
        $data['checked'] = time();
        $data['url']     = $url;
        $data['error']   = '';

        if ( ! FGR_AS_Config::get( 'central' ) || '' === $url ) {
            $data['error'] = 'Zentrale Liste ist ausgeschaltet.';
        } elseif ( 'https' !== wp_parse_url( $url, PHP_URL_SCHEME ) || ! wp_http_validate_url( $url ) ) {
            $data['error'] = 'Ungültige Adresse der zentralen Liste (nur https).';
        } else {
            // wp_safe_remote_get: keine Weiterleitung auf interne Adressen (SSRF-Schutz)
            $response = wp_safe_remote_get( $url, [
                'timeout'             => 5,
                'limit_response_size' => self::MAX_SIZE,
                'user-agent'          => 'FGR-Antispam/' . FGR_AS_VERSION, // keine Seiten- oder Besucherdaten
            ] );
            $code = is_wp_error( $response ) ? 0 : (int) wp_remote_retrieve_response_code( $response );
            if ( 200 !== $code ) {
                $data['error'] = is_wp_error( $response ) ? $response->get_error_message() : 'HTTP ' . $code;
            } else {
                $data['terms']   = self::parse( (string) wp_remote_retrieve_body( $response ) );
                $data['fetched'] = time();
            }
        }
        update_option( self::OPTION, $data, false );
        return $data;
    }

    /** ein Begriff pro Zeile, # = Kommentar */
    public static function parse( string $body ): array {
        $body  = preg_replace( '/^\xEF\xBB\xBF/', '', $body );
        $terms = [];
        foreach ( preg_split( '/\r\n|\r|\n/', $body ) as $line ) {
            $line = trim( $line );
            if ( '' === $line || '#' === $line[0] ) {
                continue;
            }
            $terms[ self::lower( $line ) ] = $line;
            if ( count( $terms ) >= self::MAX_TERMS ) {
                break;
            }
        }
        return array_values( $terms );
    }
}
