<?php
defined( 'ABSPATH' ) || exit;

/**
 * Prüfregeln für Contact Form 7 im Filter wpcf7_spam (Priorität 9, also vor den eigenen Prüfungen von CF7).
 * Kommentare nutzen dieselben Regeln über FGR_AS_Comments.
 * Ist $spam schon true, wird nichts mehr geprüft. Ein Fehler in einer Regel lässt die Einsendung durch.
 *
 * Zeitprüfung mit Seiten-Cache: Das Formular-HTML enthält keinen Zeitstempel. Ein kleines Skript holt beim
 * Laden der Seite einen frisch signierten Zeitstempel (REST fgr-antispam/v1/token, HMAC mit dem Geheimnis
 * der Seite) und trägt ihn in versteckte Felder ein. Beim Absenden wird Signatur und Abstand geprüft.
 * Bots, die direkt an den CF7-Endpunkt senden, haben keinen gültigen Zeitstempel (Regel no_token).
 */
class FGR_AS_Rules {

    const F_TIME  = 'fgr_as_t';
    const F_SIG   = 'fgr_as_s';
    const F_HONEY = 'fgr_as_url';
    const TOKEN_MAX_AGE = DAY_IN_SECONDS;

    /** Regel, die zuletzt angeschlagen hat (für Protokoll und Meldung) */
    private static $hit = '';

    public static function init(): void {
        if ( ! FGR_AS_Config::get( 'enabled' ) ) {
            return;
        }
        add_filter( 'wpcf7_spam', [ __CLASS__, 'check' ], 9, 2 );
        add_filter( 'wpcf7_spam', [ __CLASS__, 'log' ], 999, 2 );
        add_filter( 'wpcf7_display_message', [ __CLASS__, 'message' ], 20, 2 );
        add_filter( 'wpcf7_form_hidden_fields', [ __CLASS__, 'hidden_fields' ] );
        add_filter( 'wpcf7_form_elements', [ __CLASS__, 'honeypot_field' ] );
        add_action( 'wpcf7_mail_sent', [ __CLASS__, 'use_token' ] );
        add_action( 'wpcf7_enqueue_scripts', [ __CLASS__, 'enqueue' ] );
        add_filter( 'wpcf7_config_validator_available_error_codes', [ __CLASS__, 'config_codes' ] );
        add_action( 'admin_init', [ __CLASS__, 'revalidate_forms' ] );
        self::init_token();
    }

    /**
     * CF7 meldet „Unsichere E-Mail-Konfiguration ohne ausreichenden Schutz“, sobald eine Mail an eine vom
     * Besucher eingegebene Adresse geht (z. B. Bestätigung in Mail 2) und weder reCAPTCHA noch Turnstile
     * aktiv ist. Den Schutz übernimmt hier dieses Plugin, das CF7 nicht kennt: Meldung ausblenden,
     * solange der Formularschutz eingeschaltet ist (init() läuft sonst nicht).
     */
    public static function config_codes( $codes ) {
        return array_values( array_diff( (array) $codes, [ 'unsafe_email_without_protection' ] ) );
    }

    /** gespeicherte CF7-Warnungen einmalig neu prüfen (sonst bleiben sie stehen, bis das Formular gespeichert wird) */
    public static function revalidate_forms(): void {
        if ( get_option( 'fgr_antispam_cf7_checked' ) === FGR_AS_VERSION
            || ! class_exists( 'WPCF7_ContactForm' ) || ! class_exists( 'WPCF7_ConfigValidator' ) ) {
            return;
        }
        update_option( 'fgr_antispam_cf7_checked', FGR_AS_VERSION, false );
        try {
            foreach ( WPCF7_ContactForm::find() as $form ) {
                $validator = new WPCF7_ConfigValidator( $form );
                $validator->validate();
                $validator->save();
            }
        } catch ( \Throwable $e ) {
            // nur Anzeige im Backend, nicht kritisch
        }
    }

    /** Zeitstempel-Endpunkte – gemeinsam für Formulare und Kommentare, nur einmal registrieren */
    public static function init_token(): void {
        static $done = false;
        if ( $done ) {
            return;
        }
        $done = true;
        add_action( 'rest_api_init', [ __CLASS__, 'rest' ] );
        // Ersatzweg, falls ein Sicherheits-Plugin die REST-API für Besucher sperrt
        add_action( 'wp_ajax_nopriv_fgr_antispam_token', [ __CLASS__, 'ajax_token' ] );
        add_action( 'wp_ajax_fgr_antispam_token', [ __CLASS__, 'ajax_token' ] );
    }

    /** frisch signierter Zeitstempel */
    public static function token(): array {
        $t = time();
        return [ 't' => $t, 's' => self::sign( $t ) ];
    }

    public static function ajax_token(): void {
        nocache_headers();
        wp_send_json( self::token() );
    }

    // ── Formular ─────────────────────────────────────────────────────────────

    public static function hidden_fields( $fields ) {
        if ( FGR_AS_Config::get( 'min_seconds' ) > 0 ) {
            $fields[ self::F_TIME ] = '';
            $fields[ self::F_SIG ]  = '';
        }
        return $fields;
    }

    public static function honeypot_field( $html ) {
        if ( ! FGR_AS_Config::get( 'honeypot' ) ) {
            return $html;
        }
        return $html . '<p class="fgr-as-hp" aria-hidden="true"><label>Dieses Feld bitte leer lassen <input type="text" name="' . self::F_HONEY . '" value="" size="20" tabindex="-1" autocomplete="off" /></label></p>';
    }

    /**
     * Versteckte Felder (Zeitstempel, Honeypot) als HTML ausgeben – für Formulare außerhalb von CF7
     * (Kommentare, Registrierung). Das Skript füllt den Zeitstempel beim Laden der Seite.
     */
    public static function print_fields(): void {
        self::enqueue();
        if ( FGR_AS_Config::get( 'min_seconds' ) > 0 ) {
            echo '<input type="hidden" name="' . esc_attr( self::F_TIME ) . '" value="" />';
            echo '<input type="hidden" name="' . esc_attr( self::F_SIG ) . '" value="" />';
        }
        if ( FGR_AS_Config::get( 'honeypot' ) ) {
            echo '<p class="fgr-as-hp" aria-hidden="true" style="position:absolute!important;left:-9999px!important;width:1px!important;height:1px!important;overflow:hidden!important"><label>Dieses Feld bitte leer lassen <input type="text" name="' . esc_attr( self::F_HONEY ) . '" value="" size="20" tabindex="-1" autocomplete="off" /></label></p>';
        }
    }

    public static function enqueue(): void {
        static $done = false;
        if ( $done ) {
            return;
        }
        $done = true;
        wp_register_style( 'fgr-antispam', false, [], FGR_AS_VERSION );
        wp_enqueue_style( 'fgr-antispam' );
        wp_add_inline_style( 'fgr-antispam', '.wpcf7 .fgr-as-hp{position:absolute!important;left:-9999px!important;top:auto!important;width:1px!important;height:1px!important;overflow:hidden!important}' );
        $std  = FGR_AS_Config::get( 'min_seconds' ) > 0;
        $give = FGR_AS_Give::time_active();
        if ( $std || $give ) {
            wp_enqueue_script( 'fgr-antispam', FGR_AS_URL . 'assets/js/fgr-antispam.js', [], FGR_AS_VERSION, true );
            wp_add_inline_script( 'fgr-antispam', 'window.fgrAntispam=' . wp_json_encode( [
                'url'  => esc_url_raw( rest_url( 'fgr-antispam/v1/token' ) ),
                'ajax' => esc_url_raw( admin_url( 'admin-ajax.php?action=fgr_antispam_token' ) ),
                't'   => self::F_TIME,
                's'   => self::F_SIG,
                'std'  => $std,
                'give' => $give,
            ] ) . ';', 'before' );
        }
    }

    public static function rest(): void {
        register_rest_route( 'fgr-antispam/v1', '/token', [
            'methods'             => 'GET',
            'permission_callback' => '__return_true',
            'callback'            => function () {
                $res = new WP_REST_Response( self::token() );
                $res->header( 'Cache-Control', 'no-store, no-cache, must-revalidate, max-age=0' );
                return $res;
            },
        ] );
    }

    private static function sign( int $t ): string {
        return hash_hmac( 'sha256', 'fgr-antispam|' . $t, FGR_AS_Config::secret() );
    }

    // ── Prüfung ──────────────────────────────────────────────────────────────

    public static function check( $spam, $submission = null ) {
        if ( $spam || ! $submission instanceof WPCF7_Submission ) {
            return $spam;
        }
        try {
            $rule = self::evaluate( (array) $submission->get_posted_data(), $_POST, null, [], self::form_tags( $submission->get_contact_form() ) ); // phpcs:ignore WordPress.Security.NonceVerification
            if ( '' !== $rule ) {
                self::$hit = $rule;
                if ( method_exists( $submission, 'add_spam_log' ) ) {
                    $submission->add_spam_log( [ 'agent' => 'fgr-antispam', 'reason' => FGR_AS_Log::RULES[ $rule ] ?? $rule ] );
                }
                return true;
            }
        } catch ( \Throwable $e ) {
            // eine Regel darf das Absenden nie verhindern
        }
        return $spam;
    }

    /**
     * Regeln in fester Reihenfolge; gibt die Kennung der ersten zutreffenden Regel zurück, sonst ''.
     * $data = Felder des Formulars (CF7), $raw = rohe POST-Daten (für die eigenen Felder).
     */
    public static function evaluate( array $data, array $raw, ?int $now = null, array $override = [], ?array $tags = null ): string {
        $c   = array_merge( FGR_AS_Config::all(), $override );
        $now = $now ?? time();

        $bot = self::bot_check( $raw, $now, $c );
        if ( '' !== $bot ) {
            return $bot;
        }

        $fields   = self::fields( array_keys( $data ), $tags, $c );
        $names    = self::values( $data, $fields['names'] );
        $messages = self::values( $data, $fields['messages'] );
        $all      = self::values( $data );

        // HTML oder BBCode in einem Feld – auch in den rohen POST-Daten, falls CF7 etwas herausfiltert
        if ( $c['block_html'] ) {
            foreach ( array_merge( $all, self::values( $raw ) ) as $v ) {
                if ( self::has_html( $v ) ) {
                    return 'html';
                }
            }
        }

        // Adresse im Namensfeld
        foreach ( $names as $v ) {
            if ( preg_match( '~https?://|www\.|\.(com|net|org|ru|cn|info|biz|xyz|top)\b~i', $v ) ) {
                return 'name_url';
            }
        }

        // fremde Zeichensätze
        if ( $c['block_scripts'] ) {
            foreach ( $all as $v ) {
                if ( preg_match( '/[\p{Cyrillic}\p{Han}]/u', $v ) ) {
                    return 'script';
                }
            }
        }

        // Buchstabensalat
        if ( $c['block_gibberish'] && self::is_gibberish( $data, $tags ) ) {
            return 'gibberish';
        }

        // Links in der Nachricht
        $links = 0;
        foreach ( $messages as $v ) {
            $links += preg_match_all( '~https?://|www\.~i', $v );
        }
        if ( $links > $c['max_links'] ) {
            return 'links';
        }

        // Mindestlänge (nur, wenn die Nachricht ausgefüllt ist – leere optionale Felder blocken nicht)
        if ( $c['min_length'] > 0 ) {
            foreach ( $messages as $v ) {
                $len = function_exists( 'mb_strlen' ) ? mb_strlen( trim( $v ), 'UTF-8' ) : strlen( trim( $v ) );
                if ( $len > 0 && $len < $c['min_length'] ) {
                    return 'too_short';
                }
            }
        }

        // Sperrliste (lokal + zentral − Ausnahmen) über alle Textfelder
        $terms = FGR_AS_Blocklist::terms();
        if ( $terms && '' !== FGR_AS_Blocklist::match( implode( "\n", $all ), $terms ) ) {
            return 'blocklist';
        }
        return '';
    }

    /**
     * Bot-Merkmale aus den eigenen Feldern: Honeypot ausgefüllt, kein gültiger Zeitstempel, zu schnell.
     * Dazu die Browserkennung. Gibt 'honeypot', 'bad_ua', 'no_token', 'too_fast' oder '' zurück. Auch für Registrierungen (FGR_AS_Woo).
     */
    public static function bot_check( array $raw, ?int $now = null, ?array $c = null ): string {
        $c   = $c ?? FGR_AS_Config::all();
        $now = $now ?? time();

        // Honeypot
        if ( $c['honeypot'] && '' !== trim( (string) ( $raw[ self::F_HONEY ] ?? '' ) ) ) {
            return 'honeypot';
        }

        // Browserkennung (WordPress versieht $_SERVER mit Backslashes)
        if ( $c['block_ua'] && self::is_bad_ua( (string) wp_unslash( $_SERVER['HTTP_USER_AGENT'] ?? '' ) ) ) { // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
            return 'bad_ua';
        }

        // Zeitprüfung
        if ( $c['min_seconds'] > 0 ) {
            $t = (string) ( $raw[ self::F_TIME ] ?? '' );
            $s = (string) ( $raw[ self::F_SIG ] ?? '' );
            if ( ! ctype_digit( $t ) || ! hash_equals( self::sign( (int) $t ), $s ) || (int) $t > $now + 60 || $now - (int) $t > self::TOKEN_MAX_AGE ) {
                return 'no_token';
            }
            if ( get_transient( self::used_key( $s ) ) ) {
                return 'no_token'; // schon für eine verschickte Nachricht verwendet
            }
            if ( $now - (int) $t < $c['min_seconds'] ) {
                return 'too_fast';
            }
        }
        return '';
    }

    /**
     * Sekunden seit dem Laden des Formulars, null ohne gültigen Zeitstempel (fehlt, falsche Signatur, älter als
     * 24 Stunden). Ob er schon verwendet wurde, spielt hier keine Rolle (GiveWP prüft beim Absenden zweimal).
     */
    public static function token_age( array $raw, ?int $now = null ): ?int {
        $now = $now ?? time();
        $t   = $raw[ self::F_TIME ] ?? '';
        $s   = $raw[ self::F_SIG ] ?? '';
        if ( ! is_string( $t ) || ! is_string( $s ) || ! ctype_digit( $t ) || ! hash_equals( self::sign( (int) $t ), $s )
            || (int) $t > $now + 60 || $now - (int) $t > self::TOKEN_MAX_AGE ) {
            return null;
        }
        return max( 0, $now - (int) $t );
    }

    /** keine Browserkennung oder eine, die mit einem Anführungszeichen beginnt – das macht kein echter Browser */
    public static function is_bad_ua( string $ua ): bool {
        $ua = trim( $ua );
        return '' === $ua || '"' === $ua[0] || "'" === $ua[0];
    }

    /**
     * Zufällige Buchstabenfolgen („tPFBnMZQlNvTedfwhpI“) in mindestens zwei Textfeldern. Ein Feld zählt nur, wenn
     * es aus einem einzigen Wort ab 12 Buchstaben (A–Z, ohne Ziffern und Umlaute) besteht und darin mindestens
     * dreimal auf einen Klein- ein Großbuchstabe folgt. Ein einzelnes Feld reicht nie: Es könnte ein
     * zusammengeschriebener Firmenname sein. Mit bekannten Feldtypen zählen nur [text] und [textarea], also
     * keine versteckten Felder mit Kennungen.
     */
    public static function is_gibberish( array $data, ?array $tags = null ): bool {
        $hits = 0;
        foreach ( array_keys( $data ) as $key ) {
            if ( null !== $tags && ! in_array( $tags[ $key ] ?? '', [ 'text', 'textarea' ], true ) ) {
                continue;
            }
            foreach ( self::values( $data, [ (string) $key ] ) as $v ) {
                $v = trim( $v );
                if ( preg_match( '/^[A-Za-z]{12,}$/', $v ) && preg_match_all( '/[a-z](?=[A-Z])/', $v ) >= 3 ) {
                    $hits++;
                    break;
                }
            }
        }
        return $hits >= 2;
    }

    /**
     * HTML-Tags (auch als &lt;…&gt;) oder BBCode-Links. „<3“ oder „a < b und c > d“ zählen nicht: Es muss ein
     * bekannter Tag-Name direkt nach „<“ folgen und bis „>“ nur Attribute.
     */
    public static function has_html( string $v ): bool {
        $tags = 'a|abbr|b|big|blockquote|body|br|center|code|div|em|embed|font|form|h[1-6]|head|hr|html|i|iframe|img|input|li|link|meta|object|ol|p|pre|s|script|small|span|strike|strong|style|sub|sup|svg|table|tbody|td|th|tr|u|ul|video';
        // Tag-Name direkt nach „<“ bzw. „</“, danach nur Attribute (name, name=wert, name="wert") bis „>“
        $attr = '(?:\s+[a-z][a-z0-9_:-]*(?:\s*=\s*(?:"[^"]*"|\'[^\']*\'|[^\s"\'<>]+))?)*';
        return (bool) preg_match( '~</?(?:' . $tags . ')' . $attr . '\s*/?>~i', $v )
            || (bool) preg_match( '~&lt;\s*/?\s*(?:a|img|script|iframe)\b~i', $v )
            || (bool) preg_match( '~\[(?:url|link|img)(?:=[^\]]*)?\]~i', $v );
    }

    /** Zeitstempel nach dem Versand als verbraucht merken (24 Std., solange er gültig wäre) */
    public static function use_token(): void {
        $s = (string) ( $_POST[ self::F_SIG ] ?? '' ); // phpcs:ignore WordPress.Security.NonceVerification
        if ( 64 === strlen( $s ) && ctype_xdigit( $s ) ) {
            set_transient( self::used_key( $s ), 1, self::TOKEN_MAX_AGE );
        }
    }

    private static function used_key( string $sig ): string {
        return 'fgr_as_used_' . substr( $sig, 0, 32 );
    }

    /** Feldtypen eines CF7-Formulars: [ Feldname => Typ ] (text, textarea, email …) */
    public static function form_tags( $form ): ?array {
        if ( ! $form || ! method_exists( $form, 'scan_form_tags' ) ) {
            return null;
        }
        $tags = [];
        foreach ( $form->scan_form_tags() as $tag ) {
            if ( '' !== (string) $tag->name ) {
                $tags[ (string) $tag->name ] = (string) $tag->basetype;
            }
        }
        return $tags;
    }

    /**
     * Welche Felder als Name und welche als Nachricht gelten.
     * Automatisch (Einstellung leer): Name = Textfelder mit „name“ im Feldnamen, Nachricht = alle [textarea]-Felder.
     * Ohne Formular (Test im Backend, WP-CLI) wird nach dem Feldnamen geraten. Ausnahmen werden immer abgezogen.
     *
     * @param string[]   $keys Feldnamen der Einsendung
     * @param array|null $tags Feldtypen des Formulars (form_tags)
     * @return array{names:string[],messages:string[]}
     */
    public static function fields( array $keys, ?array $tags, ?array $c = null ): array {
        $c    = $c ?? FGR_AS_Config::all();
        $keys = null !== $tags ? array_keys( $tags ) : array_map( 'strval', $keys );
        $pick = function ( string $list, string $exclude, callable $auto ) use ( $keys ) {
            $set = '' !== $list ? FGR_AS_Config::lines( $list, true ) : array_values( array_filter( $keys, $auto ) );
            return array_values( array_diff( $set, FGR_AS_Config::lines( $exclude, true ) ) );
        };
        return [
            'names'    => $pick( $c['name_fields'], $c['name_exclude'], function ( $k ) use ( $tags ) {
                return ( null === $tags || in_array( $tags[ $k ] ?? '', [ 'text' ], true ) ) && false !== stripos( $k, 'name' );
            } ),
            'messages' => $pick( $c['message_fields'], $c['message_exclude'], function ( $k ) use ( $tags ) {
                return null !== $tags ? 'textarea' === ( $tags[ $k ] ?? '' ) : (bool) preg_match( '/message|nachricht|anfrage|text|comment|kommentar/i', $k );
            } ),
        ];
    }

    /** Textwerte der Felder (alle oder nur die genannten), ohne CF7-interne und eigene Felder */
    private static function values( array $data, ?array $only = null ): array {
        $out = [];
        foreach ( $data as $key => $value ) {
            $key = (string) $key;
            if ( '_' === substr( $key, 0, 1 ) || 0 === strpos( $key, 'fgr_as_' ) || ( null !== $only && ! in_array( $key, $only, true ) ) ) {
                continue;
            }
            foreach ( (array) $value as $v ) {
                if ( is_scalar( $v ) && '' !== (string) $v ) {
                    $out[] = (string) $v;
                }
            }
        }
        return $out;
    }

    // ── nach der Prüfung ─────────────────────────────────────────────────────

    /**
     * Protokoll am Ende der Prüfung: blockierte Einsendungen (auch von CF7 selbst abgelehnte) und – wenn
     * eingeschaltet – durchgelassene. Bei durchgelassenen wird nur der Nachrichtentext gespeichert, keine
     * Namen, Firmen oder anderen Felder.
     */
    public static function log( $spam, $submission = null ) {
        if ( ! $submission instanceof WPCF7_Submission || ! FGR_AS_Config::get( $spam ? 'reporting' : 'log_passed' ) ) {
            return $spam;
        }
        try {
            $form = $submission->get_contact_form();
            $data = (array) $submission->get_posted_data();
            $raw  = $_POST; // phpcs:ignore WordPress.Security.NonceVerification
            $text = self::log_text( $data, $form, ! $spam );
            FGR_AS_Log::add(
                $form ? (int) $form->id() : 0,
                $spam ? ( self::$hit ?: 'other' ) : 'passed',
                (string) $submission->get_meta( 'remote_ip' ),
                $text,
                self::signals( $data, $raw, $text ),
                ! $spam && FGR_AS_Config::get( 'store_full' ) ? self::full_fields( $data ) : []
            );
        } catch ( \Throwable $e ) {
            // Protokoll ist Nebensache
        }
        return $spam;
    }

    /**
     * Text fürs Protokoll: die Nachrichtenfelder; ohne Nachrichtenfeld die mehrzeiligen Felder (textarea) des
     * Formulars. Bei blockierten Einsendungen notfalls alle Textfelder außer Name und E-Mail, damit man den
     * Spam erkennt.
     */
    private static function log_text( array $data, $form, bool $passed ): string {
        $tags   = self::form_tags( $form );
        $fields = self::fields( array_keys( $data ), $tags );
        $msg    = self::values( $data, $fields['messages'] );
        if ( ! $msg && ! $passed && $tags ) {
            // blockiert ohne Nachrichtenfeld: übrige Textfelder außer Name, damit man den Spam erkennt
            $areas = [];
            foreach ( $tags as $name => $type ) {
                if ( in_array( $type, [ 'text', 'url', 'textarea' ], true ) && ! in_array( $name, $fields['names'], true ) ) {
                    $areas[] = $name;
                }
            }
            $msg = self::values( $data, $areas );
        }
        return implode( ' ', $msg );
    }

    /** alle Felder einer Einsendung (ohne CF7-interne und eigene) – für „vollständige Anfragen speichern“ */
    private static function full_fields( array $data ): array {
        $out = [];
        foreach ( $data as $key => $value ) {
            $key = (string) $key;
            if ( '_' === substr( $key, 0, 1 ) || 0 === strpos( $key, 'fgr_as_' ) ) {
                continue;
            }
            $vals = array_filter( array_map( function ( $v ) {
                return is_scalar( $v ) ? trim( (string) $v ) : '';
            }, (array) $value ), 'strlen' );
            $out[ $key ] = implode( ', ', $vals );
        }
        return $out;
    }

    /** Messwerte für die Auswertung (ohne personenbezogene Inhalte) */
    public static function signals( array $data, array $raw, string $text ): array {
        $t     = (string) ( $raw[ self::F_TIME ] ?? '' );
        $s     = (string) ( $raw[ self::F_SIG ] ?? '' );
        $valid = ctype_digit( $t ) && hash_equals( self::sign( (int) $t ), $s );
        $all   = implode( ' ', self::values( $data ) );
        $len   = function_exists( 'mb_strlen' ) ? mb_strlen( trim( $text ), 'UTF-8' ) : strlen( trim( $text ) );
        // Anteil lateinischer Buchstaben an allen Buchstaben der Nachricht
        $letters = preg_match_all( '/\p{L}/u', $text );
        $latin   = preg_match_all( '/\p{Latin}/u', $text );
        return [
            'secs'        => $valid ? max( 0, time() - (int) $t ) : null,
            'links'       => (int) preg_match_all( '~https?://|www\.~i', $text ),
            'len'         => $len,
            'script'      => (bool) preg_match( '/[\p{Cyrillic}\p{Han}]/u', $all ),
            'html'        => self::has_html( $all ),
            'latin_ratio' => $letters ? (int) round( 100 * $latin / $letters ) : 100,
            'honeypot'    => '' !== trim( (string) ( $raw[ self::F_HONEY ] ?? '' ) ),
        ];
    }

    /** eigener Hinweis bei Ablehnung durch dieses Plugin (sonst der Spam-Text des Formulars) */
    public static function message( $message, $status ) {
        $own = FGR_AS_Config::get( 'message' );
        return ( 'spam' === $status && '' !== self::$hit && '' !== $own ) ? $own : $message;
    }
}
