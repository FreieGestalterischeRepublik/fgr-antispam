<?php
defined( 'ABSPATH' ) || exit;

/**
 * Prüfung von Blog-Kommentaren (ab v1.7.0, Einstellung „comments“, Standard aus).
 *
 * Gleiche Bausteine wie bei Contact Form 7 (signierter Zeitstempel per JS, Honeypot, Sperrliste, Protokoll),
 * aber eigene Grenzen: Links im Kommentar sind häufiger erlaubt, das Website-Feld zählt nicht als Link,
 * HTML ist nur mit Links, Bildern, Skripten oder BBCode-Links verdächtig (WordPress erlaubt <b>, <em> usw.).
 *
 * Ergebnis bei einem Treffer:
 * - Bot-Merkmale (Honeypot, kein Zeitstempel, zu schnell, Pingback/Trackback): Kommentar wird abgewiesen.
 * - Inhalts-Merkmale (Links, HTML, Zeichensatz, Sperrliste, Name, Länge): Spam-Ordner (Standard,
 *   Fehlalarme lassen sich unter Kommentare → Spam wiederherstellen) oder abweisen („comment_action“).
 *
 * Eingeloggte Benutzer werden nicht geprüft. WooCommerce-Bewertungen (Kommentartyp „review“) nur mit
 * „comment_reviews“.
 */
class FGR_AS_Comments {

    /** Kennungen im Protokoll statt einer Formular-ID */
    const LOG_COMMENTS = 999999001;
    const LOG_REVIEWS  = 999999002;

    /** Regeln, die auf einen Bot hindeuten – immer abweisen */
    const BOT_RULES = [ 'honeypot', 'no_token', 'too_fast', 'pings' ];

    /** Regel des aktuellen Kommentars, für comment_post */
    private static $current = null;

    public static function init(): void {
        if ( ! FGR_AS_Config::get( 'enabled' ) || ! FGR_AS_Config::get( 'comments' ) ) {
            return;
        }
        FGR_AS_Rules::init_token();
        add_action( 'comment_form', [ __CLASS__, 'fields' ] );
        add_filter( 'pre_comment_approved', [ __CLASS__, 'check' ], 20, 2 );
        add_action( 'comment_post', [ __CLASS__, 'after' ], 10, 3 );
        if ( FGR_AS_Config::get( 'block_pings' ) ) {
            add_filter( 'xmlrpc_methods', function ( $methods ) {
                unset( $methods['pingback.ping'], $methods['pingback.extensions.getPingbacks'] );
                return $methods;
            } );
            add_filter( 'wp_headers', function ( $headers ) {
                unset( $headers['X-Pingback'] );
                return $headers;
            } );
        }
    }

    // ── Formular ─────────────────────────────────────────────────────────────

    /** versteckte Felder im Kommentarformular (auch WooCommerce-Bewertungen, Block-Themes) */
    public static function fields(): void {
        FGR_AS_Rules::enqueue();
        if ( FGR_AS_Config::get( 'min_seconds' ) > 0 ) {
            echo '<input type="hidden" name="' . esc_attr( FGR_AS_Rules::F_TIME ) . '" value="" />';
            echo '<input type="hidden" name="' . esc_attr( FGR_AS_Rules::F_SIG ) . '" value="" />';
        }
        if ( FGR_AS_Config::get( 'honeypot' ) ) {
            echo '<p class="fgr-as-hp" aria-hidden="true" style="position:absolute!important;left:-9999px!important;width:1px!important;height:1px!important;overflow:hidden!important"><label>Dieses Feld bitte leer lassen <input type="text" name="' . esc_attr( FGR_AS_Rules::F_HONEY ) . '" value="" size="20" tabindex="-1" autocomplete="off" /></label></p>';
        }
    }

    // ── Prüfung ──────────────────────────────────────────────────────────────

    /**
     * @param int|string|WP_Error $approved  1, 0, 'spam', 'trash' oder WP_Error
     * @param array               $comment   Kommentardaten
     * @return int|string|WP_Error
     */
    public static function check( $approved, $comment ) {
        self::$current = null;
        $comment = wp_unslash( (array) $comment ); // wp_new_comment() übergibt die Daten mit Backslashes
        $type =(string) ( $comment['comment_type'] ?? 'comment' );
        $type = '' === $type ? 'comment' : $type;
        if ( ! self::applies( $type, $comment ) ) {
            return $approved;
        }
        $log_id = 'review' === $type ? self::LOG_REVIEWS : self::LOG_COMMENTS;

        // schon von WordPress (Sperrliste, IP) oder einem anderen Plugin als Spam eingestuft
        if ( is_wp_error( $approved ) || in_array( $approved, [ 'spam', 'trash' ], true ) ) {
            self::log( $log_id, 'other', $comment );
            return $approved;
        }

        try {
            $rule = self::evaluate( $comment, $_POST, $type ); // phpcs:ignore WordPress.Security.NonceVerification
        } catch ( \Throwable $e ) {
            return $approved; // eine Regel darf das Kommentieren nie verhindern
        }

        if ( '' === $rule ) {
            self::$current = [ 'log_id' => $log_id, 'rule' => 'passed', 'comment' => $comment ];
            return $approved;
        }

        self::log( $log_id, $rule, $comment );
        if ( in_array( $rule, self::BOT_RULES, true ) || 'reject' === FGR_AS_Config::get( 'comment_action' ) ) {
            $msg = FGR_AS_Config::get( 'message' );
            return new WP_Error(
                'fgr_antispam',
                '' !== $msg ? esc_html( $msg ) : 'Ihr Kommentar konnte nicht gespeichert werden. Bitte laden Sie die Seite neu und versuchen Sie es noch einmal.',
                403
            );
        }
        return 'spam';
    }

    /** gilt die Prüfung für diesen Kommentar? */
    private static function applies( string $type, array $comment ): bool {
        if ( is_user_logged_in() || ! empty( $comment['user_id'] ) ) {
            return false;
        }
        if ( in_array( $type, [ 'pingback', 'trackback' ], true ) ) {
            return true;
        }
        if ( 'review' === $type ) {
            return (bool) FGR_AS_Config::get( 'comment_reviews' );
        }
        return 'comment' === $type;
    }

    /**
     * Regeln für einen Kommentar; gibt die Kennung der ersten zutreffenden Regel zurück, sonst ''.
     * Nutzt die Regeln der Formularprüfung mit den Grenzen für Kommentare.
     */
    public static function evaluate( array $comment, array $raw, string $type = 'comment', ?int $now = null ): string {
        if ( in_array( $type, [ 'pingback', 'trackback' ], true ) ) {
            return FGR_AS_Config::get( 'block_pings' ) ? 'pings' : '';
        }
        $data = [
            'author'  => (string) ( $comment['comment_author'] ?? '' ),
            'email'   => (string) ( $comment['comment_author_email'] ?? '' ),
            'url'     => (string) ( $comment['comment_author_url'] ?? '' ),
            'comment' => (string) ( $comment['comment_content'] ?? '' ),
        ];
        $rule = FGR_AS_Rules::evaluate( $data, $raw, $now, [
            'block_html'      => false, // eigene, mildere HTML-Prüfung unten
            'max_links'       => FGR_AS_Config::get( 'comment_max_links' ),
            'min_length'      => FGR_AS_Config::get( 'comment_min_length' ),
            'name_fields'     => 'author',
            'name_exclude'    => '',
            'message_fields'  => 'comment',
            'message_exclude' => '',
        ], [ 'author' => 'text', 'email' => 'email', 'url' => 'url', 'comment' => 'textarea' ] );

        if ( '' === $rule && FGR_AS_Config::get( 'block_html' ) && ( self::has_link_html( $data['comment'] ) || self::has_link_html( $data['author'] ) ) ) {
            $rule = 'html';
        }
        return $rule;
    }

    /**
     * HTML, das in Kommentaren auf Spam hindeutet: Links, Bilder, Skripte, iframes (auch als &lt;…) und
     * BBCode-Links. Formatierungen wie <b>, <em>, <code> oder <blockquote> sind in Kommentaren normal.
     */
    public static function has_link_html( string $v ): bool {
        return (bool) preg_match( '~<\s*(?:a|img|script|iframe|object|embed|form|meta|link|style)\b[^>]*>~i', $v )
            || (bool) preg_match( '~&lt;\s*/?\s*(?:a|img|script|iframe)\b~i', $v )
            || (bool) preg_match( '~\[(?:url|link|img)(?:=[^\]]*)?\]~i', $v );
    }

    // ── nach der Prüfung ─────────────────────────────────────────────────────

    /** Zeitstempel verbrauchen und durchgelassenen Kommentar protokollieren */
    public static function after( $comment_id, $approved, $data = [] ): void {
        if ( null === self::$current ) {
            return;
        }
        FGR_AS_Rules::use_token();
        if ( 'spam' !== $approved ) {
            self::log( self::$current['log_id'], 'passed', self::$current['comment'] );
        }
        self::$current = null;
    }

    private static function log( int $log_id, string $rule, array $comment ): void {
        try {
            $text = (string) ( $comment['comment_content'] ?? '' );
            FGR_AS_Log::add(
                $log_id,
                $rule,
                (string) ( $comment['comment_author_IP'] ?? '' ),
                $text,
                FGR_AS_Rules::signals( [ 'comment' => $text, 'author' => (string) ( $comment['comment_author'] ?? '' ) ], $_POST, $text ) // phpcs:ignore WordPress.Security.NonceVerification
            );
        } catch ( \Throwable $e ) {
            // Protokoll ist Nebensache
        }
    }

    /** Beiträge mit offenen Kommentaren (für den Selbsttest im Backend) */
    public static function sample_post(): int {
        $q = get_posts( [
            'post_type'      => 'post',
            'post_status'    => 'publish',
            'posts_per_page' => 1,
            'has_password'   => false,
            'fields'         => 'ids',
            'orderby'        => 'date',
            'order'          => 'DESC',
            'comment_status' => 'open',
        ] );
        return $q ? (int) $q[0] : 0;
    }
}
