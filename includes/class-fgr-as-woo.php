<?php
defined( 'ABSPATH' ) || exit;

/**
 * Registrierung und WooCommerce-Kasse (ab v1.8.0). Zwei Schalter, beide Standard aus.
 *
 * Registrierung („registration“): WooCommerce „Mein Konto“ und wp-login.php?action=register.
 * - Bot-Merkmale wie bei Kommentaren (Honeypot, signierter Zeitstempel, zu schnell) über die Aktionen
 *   woocommerce_register_form / register_form.
 * - Adresse im Vor-/Nachnamen (name_url), Wegwerf-Adressen („disposable“), höchstens „register_limit“
 *   neue Konten pro IP und Stunde.
 *
 * Kasse („wc_checkout“): Kartentests (Bots probieren gestohlene Kreditkarten mit vielen Bestellungen aus).
 * Bewusst keine Felder und keine Inhaltsprüfung: Express-Zahlungen (Apple Pay, PayPal-Buttons), Block-Checkout
 * und Checkout-Plugins schicken die versteckten Felder nicht mit, und ein verlorener Kauf kostet mehr als
 * Spam. Stattdessen pro IP und Stunde:
 * - höchstens „checkout_attempts“ Bestellversuche (klassisch: nach erfolgreicher Prüfung der Eingaben;
 *   Block-Checkout: jeder POST an die Store-API /wc/store/v1/checkout),
 * - höchstens „checkout_failed“ fehlgeschlagene Zahlungen (Bestellstatus „Fehlgeschlagen“).
 * Gesperrte Versuche zählen nicht mit, nach einer Stunde ohne neue Versuche ist die IP wieder frei.
 * Administratoren und Shop-Manager werden nie gebremst.
 *
 * IP: nur REMOTE_ADDR (Proxy-Header lassen sich fälschen). Hinter einem Proxy/CDN über den Filter
 * fgr_antispam_client_ip anpassen. Gespeichert wird nur ein Hash, in Transients mit 1 Stunde Laufzeit.
 */
class FGR_AS_Woo {

    /** Kennungen im Protokoll statt einer Formular-ID */
    const LOG_REGISTER = 999999003;
    const LOG_CHECKOUT = 999999004;
    const LOG_TICKET   = 999999005;

    const WINDOW   = HOUR_IN_SECONDS;
    const META_IP  = '_fgr_as_ip';

    /** aktuelle Registrierung wurde geprüft und durchgelassen (für die Zählung danach) */
    private static $register_ok = false;

    /** IP-Hash des aktuellen Bestellversuchs */
    private static $checkout_ip = '';

    public static function init(): void {
        if ( ! FGR_AS_Config::get( 'enabled' ) ) {
            return;
        }
        if ( FGR_AS_Config::get( 'registration' ) ) {
            FGR_AS_Rules::init_token();
            // WooCommerce „Mein Konto“
            add_action( 'woocommerce_register_form', [ 'FGR_AS_Rules', 'print_fields' ] );
            add_filter( 'woocommerce_process_registration_errors', [ __CLASS__, 'check_wc_registration' ], 20, 4 );
            add_action( 'woocommerce_created_customer', [ __CLASS__, 'registered' ] );
            // WordPress-Registrierung (wp-login.php?action=register)
            add_action( 'register_form', [ 'FGR_AS_Rules', 'print_fields' ] );
            add_filter( 'registration_errors', [ __CLASS__, 'check_wp_registration' ], 20, 3 );
            add_action( 'register_new_user', [ __CLASS__, 'registered' ] );
        }
        if ( FGR_AS_Config::get( 'wc_checkout' ) && class_exists( 'WooCommerce' ) ) {
            add_action( 'woocommerce_after_checkout_validation', [ __CLASS__, 'check_classic_checkout' ], 20, 2 );
            add_filter( 'rest_pre_dispatch', [ __CLASS__, 'check_store_api' ], 20, 3 );
            add_action( 'woocommerce_checkout_order_processed', [ __CLASS__, 'remember_ip' ], 10, 3 );
            add_action( 'woocommerce_store_api_checkout_order_processed', [ __CLASS__, 'remember_ip' ] );
            add_action( 'woocommerce_order_status_failed', [ __CLASS__, 'payment_failed' ], 10, 2 );
        }
    }

    // ── Registrierung ────────────────────────────────────────────────────────

    /** WooCommerce „Mein Konto“ → Registrieren */
    public static function check_wc_registration( $errors, $username = '', $password = '', $email = '' ) {
        if ( ! $errors instanceof WP_Error ) {
            $errors = new WP_Error();
        }
        $rule = self::run_registration( (string) $email, $_POST ); // phpcs:ignore WordPress.Security.NonceVerification
        if ( '' !== $rule ) {
            $errors->add( 'fgr_antispam', self::registration_message( $rule ) );
        }
        return $errors;
    }

    /** wp-login.php?action=register */
    public static function check_wp_registration( $errors, $login = '', $email = '' ) {
        if ( ! $errors instanceof WP_Error ) {
            $errors = new WP_Error();
        }
        $rule = self::run_registration( (string) $email, $_POST ); // phpcs:ignore WordPress.Security.NonceVerification
        if ( '' !== $rule ) {
            $errors->add( 'fgr_antispam', '<strong>Fehler:</strong> ' . self::registration_message( $rule ) );
        }
        return $errors;
    }

    /** prüfen und protokollieren; Fehler in einer Regel lassen die Registrierung durch */
    private static function run_registration( string $email, array $raw ): string {
        self::$register_ok = false;
        try {
            $rule = self::evaluate_registration( $email, wp_unslash( $raw ) );
        } catch ( \Throwable $e ) {
            return '';
        }
        if ( '' === $rule ) {
            self::$register_ok = true;
            return '';
        }
        self::log( self::LOG_REGISTER, $rule, self::domain( $email ), $raw );
        return $rule;
    }

    /**
     * Regeln für eine Registrierung; gibt die Kennung der ersten zutreffenden Regel zurück, sonst ''.
     * Keine Sperrliste und keine Zeichensatzprüfung: E-Mail-Adressen und Benutzernamen sind zu kurz, um
     * sicher zu urteilen („cialis“ steckt in „specialist@…“).
     */
    public static function evaluate_registration( string $email, array $raw, ?int $now = null, ?string $ip = null ): string {
        $bot = FGR_AS_Rules::bot_check( $raw, $now );
        if ( '' !== $bot ) {
            return $bot;
        }
        foreach ( [ 'first_name', 'last_name', 'billing_first_name', 'billing_last_name', 'account_first_name', 'account_last_name' ] as $key ) {
            if ( isset( $raw[ $key ] ) && is_scalar( $raw[ $key ] ) && preg_match( '~https?://|www\.|\.(com|net|org|ru|cn|info|biz|xyz|top)\b~i', (string) $raw[ $key ] ) ) {
                return 'name_url';
            }
        }
        if ( FGR_AS_Config::get( 'disposable' ) && self::is_disposable( $email ) ) {
            return 'disposable';
        }
        $limit = (int) FGR_AS_Config::get( 'register_limit' );
        if ( $limit > 0 && self::hits( 'reg', $ip ?? self::ip_hash() ) >= $limit ) {
            return 'rate_limit';
        }
        return '';
    }

    /** nach einer angelegten Registrierung: Zeitstempel verbrauchen, Konto zählen, protokollieren */
    public static function registered( $user_id = 0 ): void {
        if ( ! self::$register_ok ) {
            return; // z. B. Kundenkonto über die Kasse angelegt – nicht von hier geprüft
        }
        self::$register_ok = false;
        FGR_AS_Rules::use_token();
        self::hit( 'reg', self::ip_hash() );
        $user = get_userdata( (int) $user_id );
        self::log( self::LOG_REGISTER, 'passed', $user ? self::domain( (string) $user->user_email ) : '', $_POST ); // phpcs:ignore WordPress.Security.NonceVerification
    }

    /**
     * Schnittstelle für das FGR Ticketsystem (ab v1.10.0): Das prüft Bot-Merkmale im eigenen
     * Registrierungsformular selbst; hier kommen die Wegwerf-Adressen und das Protokoll dazu.
     * Unabhängig vom Schalter „registration“, der nur WooCommerce und wp-login.php betrifft.
     *
     * @param string   $rule bereits zutreffende Regel oder ''
     * @param int|null $secs Sekunden zwischen Laden und Absenden, null ohne gültigen Zeitstempel
     * @return string Regel-Kennung oder ''
     */
    public static function check_ticket_registration( string $email, string $rule, ?int $secs ): string {
        if ( ! FGR_AS_Config::get( 'enabled' ) ) {
            return $rule;
        }
        try {
            if ( '' === $rule && FGR_AS_Config::get( 'disposable' ) && self::is_disposable( $email ) ) {
                $rule = 'disposable';
            }
            if ( '' !== $rule ) {
                self::log_ticket_registration( $email, $rule, $secs );
            }
        } catch ( \Throwable $e ) {
            // ein Fehler hier darf die Registrierung nicht verhindern
        }
        return $rule;
    }

    /** Registrierung im Ticketsystem protokollieren; $rule „passed“ = durchgelassen */
    public static function log_ticket_registration( string $email, string $rule, ?int $secs ): void {
        if ( ! FGR_AS_Config::get( 'enabled' ) ) {
            return;
        }
        try {
            $domain  = self::domain( $email );
            $signals = FGR_AS_Rules::signals( [], [], '' );
            $signals['secs']     = $secs;
            $signals['honeypot'] = 'honeypot' === $rule;
            FGR_AS_Log::add( self::LOG_TICKET, $rule, self::ip(), '' !== $domain ? 'Domain: ' . $domain : '', $signals );
        } catch ( \Throwable $e ) {
            // Protokoll ist Nebensache
        }
    }

    private static function registration_message( string $rule ): string {
        if ( 'disposable' === $rule ) {
            $msg = 'Bitte verwenden Sie eine dauerhafte E-Mail-Adresse, keine Wegwerf-Adresse.';
        } elseif ( 'rate_limit' === $rule ) {
            $msg = 'Von Ihrem Anschluss wurden gerade schon mehrere Konten angelegt. Bitte versuchen Sie es später noch einmal.';
        } elseif ( 'name_url' === $rule ) {
            $msg = 'Bitte geben Sie im Namen keine Internetadresse an.';
        } else {
            $own = FGR_AS_Config::get( 'message' );
            $msg = '' !== $own ? $own : 'Die Registrierung konnte nicht abgeschlossen werden. Bitte laden Sie die Seite neu und versuchen Sie es noch einmal.';
        }
        return esc_html( (string) apply_filters( 'fgr_antispam_registration_message', $msg, $rule ) );
    }

    /** Wegwerf-Adresse? Prüft die Domain und alle übergeordneten Domains. */
    public static function is_disposable( string $email ): bool {
        $domain = self::domain( $email );
        if ( '' === $domain ) {
            return false;
        }
        static $list = null;
        if ( null === $list ) {
            $list = array_flip( array_map( 'strtolower', (array) apply_filters( 'fgr_antispam_disposable_domains', require FGR_AS_DIR . 'includes/disposable-domains.php' ) ) );
        }
        $parts = explode( '.', $domain );
        while ( count( $parts ) >= 2 ) {
            if ( isset( $list[ implode( '.', $parts ) ] ) ) {
                return true;
            }
            array_shift( $parts );
        }
        return false;
    }

    private static function domain( string $email ): string {
        $at = strrpos( $email, '@' );
        return false === $at ? '' : strtolower( trim( substr( $email, $at + 1 ), " \t\n\r\0\x0B." ) );
    }

    // ── Kasse ────────────────────────────────────────────────────────────────

    /** klassischer Checkout (auch Express-Zahlungen, die über WC_Checkout laufen) */
    public static function check_classic_checkout( $data, $errors ): void {
        if ( ! $errors instanceof WP_Error || $errors->has_errors() || self::exempt() ) {
            return; // Eingabefehler: kein echter Bestellversuch
        }
        $rule = self::checkout_attempt();
        if ( '' !== $rule ) {
            $errors->add( 'fgr_antispam', self::checkout_message() );
        }
    }

    /** Block-Checkout: POST an die Store-API */
    public static function check_store_api( $result, $server, $request ) {
        if ( null !== $result || ! $request instanceof WP_REST_Request || 'POST' !== $request->get_method()
            || ! preg_match( '~^/wc/store(?:/v\d+)?/checkout/?$~', (string) $request->get_route() ) || self::exempt() ) {
            return $result;
        }
        $rule = self::checkout_attempt();
        if ( '' !== $rule ) {
            return new WP_Error( 'fgr_antispam_checkout', self::checkout_message(), [ 'status' => 429 ] );
        }
        return $result;
    }

    /** Grenzen prüfen; ist der Versuch erlaubt, wird er gezählt. Gibt die Regel zurück oder ''. */
    private static function checkout_attempt(): string {
        try {
            $ip   = self::ip_hash();
            $rule = self::evaluate_checkout( $ip );
            if ( '' === $rule ) {
                self::$checkout_ip = $ip;
                self::hit( 'try', $ip );
                return '';
            }
            self::log( self::LOG_CHECKOUT, $rule, '', [] );
            return $rule;
        } catch ( \Throwable $e ) {
            return ''; // eine Regel darf das Bestellen nie verhindern
        }
    }

    /** Regeln der Kasse für einen IP-Hash: 'card_testing', 'rate_limit' oder '' */
    public static function evaluate_checkout( string $ip ): string {
        if ( '' === $ip ) {
            return '';
        }
        $failed = (int) FGR_AS_Config::get( 'checkout_failed' );
        if ( $failed > 0 && self::hits( 'fail', $ip ) >= $failed ) {
            return 'card_testing';
        }
        $tries = (int) FGR_AS_Config::get( 'checkout_attempts' );
        if ( $tries > 0 && self::hits( 'try', $ip ) >= $tries ) {
            return 'rate_limit';
        }
        return '';
    }

    /** IP-Hash am Auftrag merken, damit ein späteres „Fehlgeschlagen“ der richtigen IP zugeordnet wird */
    public static function remember_ip( $order_or_id, $posted = null, $order = null ): void {
        try {
            $order = $order instanceof WC_Order ? $order : ( $order_or_id instanceof WC_Order ? $order_or_id : wc_get_order( $order_or_id ) );
            $ip    = '' !== self::$checkout_ip ? self::$checkout_ip : self::ip_hash();
            if ( $order instanceof WC_Order && '' !== $ip && ! self::exempt() ) {
                $order->update_meta_data( self::META_IP, $ip );
                $order->save_meta_data();
            }
        } catch ( \Throwable $e ) {
            // nicht kritisch
        }
    }

    /** Zahlung fehlgeschlagen – zählt für die IP, von der bestellt wurde (auch wenn ein Webhook den Status setzt) */
    public static function payment_failed( $order_id, $order = null ): void {
        try {
            $order = $order instanceof WC_Order ? $order : wc_get_order( $order_id );
            $ip    = $order instanceof WC_Order ? (string) $order->get_meta( self::META_IP ) : '';
            if ( '' !== $ip ) {
                self::hit( 'fail', $ip );
            }
        } catch ( \Throwable $e ) {
            // nicht kritisch
        }
    }

    private static function checkout_message(): string {
        $msg = 'Von Ihrem Anschluss gab es gerade sehr viele Bestellversuche. Bitte versuchen Sie es in einer Stunde noch einmal oder nehmen Sie Kontakt mit uns auf.';
        return esc_html( (string) apply_filters( 'fgr_antispam_checkout_message', $msg ) );
    }

    /** Administratoren und Shop-Manager werden nie gebremst */
    private static function exempt(): bool {
        return is_user_logged_in() && current_user_can( 'manage_woocommerce' );
    }

    // ── Zähler pro IP ────────────────────────────────────────────────────────

    public static function ip(): string {
        $ip = isset( $_SERVER['REMOTE_ADDR'] ) ? (string) $_SERVER['REMOTE_ADDR'] : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
        $ip = (string) apply_filters( 'fgr_antispam_client_ip', $ip );
        return false !== filter_var( $ip, FILTER_VALIDATE_IP ) ? $ip : '';
    }

    public static function ip_hash( ?string $ip = null ): string {
        $ip = $ip ?? self::ip();
        return '' === $ip ? '' : substr( hash_hmac( 'sha256', 'rl|' . $ip, FGR_AS_Config::secret() ), 0, 32 );
    }

    private static function key( string $kind, string $ip ): string {
        return 'fgr_as_rl_' . $kind . '_' . $ip;
    }

    /** Anzahl in der letzten Stunde */
    public static function hits( string $kind, string $ip ): int {
        if ( '' === $ip ) {
            return 0;
        }
        $cut = time() - self::WINDOW;
        return count( array_filter( (array) get_transient( self::key( $kind, $ip ) ), function ( $t ) use ( $cut ) {
            return (int) $t > $cut;
        } ) );
    }

    public static function hit( string $kind, string $ip ): void {
        if ( '' === $ip ) {
            return;
        }
        $cut   = time() - self::WINDOW;
        $times = array_values( array_filter( (array) get_transient( self::key( $kind, $ip ) ), function ( $t ) use ( $cut ) {
            return (int) $t > $cut;
        } ) );
        $times[] = time();
        set_transient( self::key( $kind, $ip ), array_slice( $times, -100 ), self::WINDOW );
    }

    /** Zähler einer IP löschen (WP-CLI) */
    public static function reset( string $ip_hash ): void {
        foreach ( [ 'reg', 'try', 'fail' ] as $kind ) {
            delete_transient( self::key( $kind, $ip_hash ) );
        }
    }

    // ── Protokoll ────────────────────────────────────────────────────────────

    /** Protokoll: bei Registrierungen nur die Domain der E-Mail-Adresse, bei der Kasse kein Text */
    private static function log( int $log_id, string $rule, string $domain, array $raw ): void {
        try {
            $text = '' !== $domain ? 'Domain: ' . $domain : '';
            FGR_AS_Log::add( $log_id, $rule, self::ip(), $text, self::LOG_CHECKOUT === $log_id ? [] : FGR_AS_Rules::signals( [], $raw, '' ) );
        } catch ( \Throwable $e ) {
            // Protokoll ist Nebensache
        }
    }

    // ── Status im Backend ────────────────────────────────────────────────────

    /** Registrierungsformulare dieser Seite: [ Bezeichnung => URL ] (für den Selbsttest) */
    public static function registration_forms(): array {
        $out = [];
        if ( function_exists( 'wc_get_page_permalink' ) && 'yes' === get_option( 'woocommerce_enable_myaccount_registration' ) ) {
            $out['WooCommerce „Mein Konto“'] = wc_get_page_permalink( 'myaccount' );
        }
        if ( get_option( 'users_can_register' ) ) {
            $out['WordPress-Registrierung'] = wp_registration_url();
        }
        return $out;
    }
}
