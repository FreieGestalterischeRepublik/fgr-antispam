<?php
defined( 'ABSPATH' ) || exit;

/**
 * GiveWP-Spendenformulare (ab v1.11.0). Schalter „givewp“, Standard aus.
 *
 * Bots schicken Spendenformulare mit dem voreingestellten Betrag ab und hinterlassen offene Spenden. Geprüft wird
 * nur, was ein echter Spender nie auslöst – eine verlorene Spende ist schlimmer als ein Bot-Eintrag:
 * - Browserkennung (bad_ua, Schalter „block_ua“),
 * - Mindestzeit (too_fast, „givewp_min_seconds“, 0 = aus). Fehlt der Zeitstempel, ist er ungültig oder älter als
 *   24 Stunden, geht die Spende durch (kein no_token).
 * Keine Inhaltsprüfung, keine Wortliste, kein Honeypot (GiveWP hat einen eigenen), keine Sperre nach IP.
 *
 * Klassische Formulare: Hook give_checkout_error_checks. GiveWP ruft ihn beim Absenden zweimal auf (erst per AJAX,
 * dann beim echten Absenden), bei PayPal auch vor dem Anlegen der Bestellung. Der Zeitstempel wird deshalb nie
 * als verbraucht markiert. Er kommt wie bei CF7 per Skript, ist also cache-fest.
 *
 * Formulare aus dem Visual Form Builder (v3): Route givewp-donate, Hook givewp_donate_form_data_validated (ab
 * GiveWP 3.15) – nach der Prüfung der Eingaben, bevor Spender, Spende oder Zahlung angelegt werden. Das Formular
 * ist eine React-App in einem iframe; der Zeitstempel hängt an der Absende-Adresse (donateUrl). Ein eigenes
 * Formularfeld würde GiveWP als Zusatzfeld an jeder Spende speichern.
 */
class FGR_AS_Give {

    /** Kennung im Protokoll statt einer Formular-ID */
    const LOG_GIVE = 999999006;

    /** ab dieser GiveWP-Version gibt es den Hook für v3-Formulare */
    const V3_MIN = '3.15.0';

    public static function init(): void {
        if ( ! self::active() ) {
            return;
        }
        add_action( 'give_checkout_error_checks', [ __CLASS__, 'check_classic' ], 20 );
        add_action( 'givewp_donate_form_data_validated', [ __CLASS__, 'check_v3' ], 5 );
        if ( self::time_active() ) {
            FGR_AS_Rules::init_token();
            add_action( 'give_donation_form_top', [ __CLASS__, 'print_fields' ] );
            add_action( 'give_embed_head', [ __CLASS__, 'embed_script' ], 5 );
            add_action( 'givewp_donation_form_enqueue_scripts', [ __CLASS__, 'v3_token' ] );
        }
    }

    /** GiveWP läuft auf dieser Seite */
    public static function available(): bool {
        return defined( 'GIVE_VERSION' ) && function_exists( 'give_set_error' );
    }

    public static function active(): bool {
        return FGR_AS_Config::get( 'enabled' ) && FGR_AS_Config::get( 'givewp' ) && self::available();
    }

    /** Mindestzeit für Spenden aktiv (unabhängig von der Zeitprüfung der anderen Formulare) */
    public static function time_active(): bool {
        return self::active() && FGR_AS_Config::get( 'givewp_min_seconds' ) > 0;
    }

    /** kann die installierte GiveWP-Version v3-Formulare prüfen lassen? */
    public static function v3_supported(): bool {
        return self::available() && version_compare( GIVE_VERSION, self::V3_MIN, '>=' );
    }

    // ── Zeitstempel ──────────────────────────────────────────────────────────

    /** klassisches Formular: leere Felder, das Skript trägt den Zeitstempel beim Laden der Seite ein */
    public static function print_fields(): void {
        FGR_AS_Rules::enqueue();
        echo '<input type="hidden" name="' . esc_attr( FGR_AS_Rules::F_TIME ) . '" value="" />';
        echo '<input type="hidden" name="' . esc_attr( FGR_AS_Rules::F_SIG ) . '" value="" />';
    }

    /**
     * Klassische Formulare mit den Vorlagen „Classic“ und „Sequoia“ laufen in einem iframe. GiveWP nimmt dort alle
     * fremden Skripte aus der Warteschlange (give_embed_head, Priorität 2) – unseres danach wieder einreihen.
     */
    public static function embed_script(): void {
        FGR_AS_Rules::enqueue();
        wp_enqueue_script( 'fgr-antispam' );
    }

    /**
     * v3-Formular: Zeitstempel an die Absende-Adresse hängen. Läuft beim Ausgeben des iframes, vor dem Start der App.
     * Kommt der iframe aus einem Cache, ist der Zeitstempel nur älter – die Spende geht dann durch.
     */
    public static function v3_token(): void {
        $token = FGR_AS_Rules::token();
        $query = FGR_AS_Rules::F_TIME . '=' . $token['t'] . '&' . FGR_AS_Rules::F_SIG . '=' . $token['s'];
        wp_add_inline_script(
            'givewp-donation-form-registrars',
            '(function(d){if(d&&typeof d.donateUrl==="string"){d.donateUrl+=(d.donateUrl.indexOf("?")<0?"?":"&")+' . wp_json_encode( $query ) . ';}})(window.givewpDonationFormExports);',
            'before'
        );
    }

    // ── Prüfung ──────────────────────────────────────────────────────────────

    /** klassisches Formular (AJAX-Prüfung, echtes Absenden, PayPal-Bestellung) */
    public static function check_classic(): void {
        $raw  = wp_unslash( $_POST ); // phpcs:ignore WordPress.Security.NonceVerification
        $rule = self::run( $raw, absint( is_scalar( $raw['give-form-id'] ?? 0 ) ? $raw['give-form-id'] ?? 0 : 0 ) );
        if ( '' !== $rule ) {
            give_set_error( 'fgr_antispam', self::message( $rule ) );
        }
    }

    /**
     * v3-Formular. Die Antwort hat das Format der GiveWP-Route; unter „gateway_error“ zeigt das Formular den Text
     * unverändert an. Bewusst keine Exception: Damit schriebe GiveWP alle Formulardaten samt Name und
     * E-Mail-Adresse in sein eigenes Protokoll.
     *
     * @param object $data Give\DonationForms\DataTransferObjects\DonateControllerData
     */
    public static function check_v3( $data = null ): void {
        $rule = self::run( wp_unslash( $_GET ), is_object( $data ) ? (int) ( $data->formId ?? 0 ) : 0 ); // phpcs:ignore WordPress.Security.NonceVerification
        if ( '' !== $rule ) {
            wp_send_json_error( [
                'type'   => 'gateway_error',
                'errors' => new WP_Error( 'gateway_error', self::message( $rule ) ),
            ] );
        }
    }

    /** prüfen und protokollieren; ein Fehler in einer Regel lässt die Spende durch */
    private static function run( array $raw, int $form_id ): string {
        try {
            $ua   = (string) wp_unslash( $_SERVER['HTTP_USER_AGENT'] ?? '' ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
            $rule = self::evaluate( $raw, $ua );
        } catch ( \Throwable $e ) {
            return '';
        }
        if ( '' !== $rule ) {
            self::log( $rule, $raw, $form_id );
        }
        return $rule;
    }

    /** Regeln für eine Spende: 'bad_ua', 'too_fast' oder '' */
    public static function evaluate( array $raw, string $ua, ?int $now = null ): string {
        if ( FGR_AS_Config::get( 'block_ua' ) && FGR_AS_Rules::is_bad_ua( $ua ) ) {
            return 'bad_ua';
        }
        $min = (int) FGR_AS_Config::get( 'givewp_min_seconds' );
        if ( $min > 0 ) {
            $age = FGR_AS_Rules::token_age( $raw, $now );
            if ( null !== $age && $age < $min ) {
                return 'too_fast';
            }
        }
        return '';
    }

    private static function message( string $rule ): string {
        $msg = 'too_fast' === $rule
            ? 'Das ging sehr schnell. Bitte warten Sie ein paar Sekunden und klicken Sie dann noch einmal.'
            : 'Die Spende konnte nicht angenommen werden. Bitte versuchen Sie es mit einem anderen Browser.';
        return esc_html( (string) apply_filters( 'fgr_antispam_donation_message', $msg, $rule ) );
    }

    /** nur abgelehnte Versuche, ohne Angaben aus dem Formular – als Text nur die Nummer des Formulars */
    private static function log( string $rule, array $raw, int $form_id ): void {
        try {
            $signals = [ 'secs' => FGR_AS_Rules::token_age( $raw ) ];
            FGR_AS_Log::add( self::LOG_GIVE, $rule, FGR_AS_Woo::ip(), $form_id ? 'Formular #' . $form_id : '', $signals );
        } catch ( \Throwable $e ) {
            // Protokoll ist Nebensache
        }
    }

    // ── Status im Backend ────────────────────────────────────────────────────

    /** veröffentlichte Formulare dieser Seite: [ 'classic' => Anzahl, 'v3' => Anzahl ] */
    public static function form_counts(): array {
        $out = [ 'classic' => 0, 'v3' => 0 ];
        if ( ! self::available() ) {
            return $out;
        }
        try {
            $ids = get_posts( [ 'post_type' => 'give_forms', 'post_status' => 'publish', 'fields' => 'ids', 'posts_per_page' => 500, 'no_found_rows' => true ] );
            foreach ( $ids as $id ) {
                $out[ give_get_meta( $id, 'formBuilderSettings', true ) ? 'v3' : 'classic' ]++;
            }
        } catch ( \Throwable $e ) {
            // nur Anzeige
        }
        return $out;
    }
}
