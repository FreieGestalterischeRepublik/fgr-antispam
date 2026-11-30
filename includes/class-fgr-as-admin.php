<?php
defined( 'ABSPATH' ) || exit;

/**
 * Backend: FGR Plugins → Antispam, nur für FGR (Administratoren mit @fgr.design-Adresse).
 * Andere Administratoren erreichen die Seite über die Plugin-Übersicht, sehen dort aber nur einen Hinweis.
 */
class FGR_AS_Admin {

    const PAGE = 'fgr-antispam';

    public function __construct() {
        add_action( 'admin_menu', [ $this, 'menu' ], 20 );
        add_action( 'admin_init', [ $this, 'handle' ] );
        add_filter( 'plugin_action_links_' . plugin_basename( FGR_AS_FILE ), function ( $links ) {
            if ( FGR_AS_Config::can_manage() ) {
                array_unshift( $links, '<a href="' . esc_url( self::url() ) . '">Einstellungen</a>' );
            }
            return $links;
        } );
    }

    private static function url( array $args = [] ): string {
        return add_query_arg( array_merge( [ 'page' => self::PAGE ], $args ), admin_url( 'admin.php' ) );
    }

    public function menu(): void {
        global $admin_page_hooks;
        $parent = isset( $admin_page_hooks['fgr-plugins'] ) ? 'fgr-plugins' : 'options-general.php';
        // für alle anderen versteckt (kein Menüpunkt), die Seite zeigt ihnen nur einen Hinweis
        add_submenu_page( FGR_AS_Config::can_manage() ? $parent : '', 'FGR Antispam', 'Antispam', 'manage_options', self::PAGE, [ $this, 'render' ] );
    }

    public function handle(): void {
        if ( empty( $_POST['fgr_as_action'] ) || ! FGR_AS_Config::can_manage() ) {
            return;
        }
        check_admin_referer( 'fgr_antispam', 'fgr_as_nonce' );
        $action = sanitize_key( $_POST['fgr_as_action'] );

        if ( 'save' === $action ) {
            $in  = wp_unslash( $_POST );
            $old = FGR_AS_Config::all();
            $new = [];
            foreach ( FGR_AS_Config::DEFAULTS as $key => $default ) {
                if ( FGR_AS_Config::locked( $key ) ) {
                    $new[ $key ] = $old[ $key ]; // per Konstante festgelegt
                } elseif ( is_bool( $default ) ) {
                    $new[ $key ] = ! empty( $in[ $key ] );
                } elseif ( in_array( $key, [ 'exceptions', 'message' ], true ) ) {
                    $new[ $key ] = sanitize_textarea_field( $in[ $key ] ?? '' );
                } elseif ( 'central_url' === $key ) {
                    $new[ $key ] = esc_url_raw( trim( $in[ $key ] ?? '' ) );
                } else {
                    $new[ $key ] = sanitize_text_field( $in[ $key ] ?? '' );
                }
            }
            $url_changed = $new['central_url'] !== $old['central_url'] || $new['central'] !== $old['central'];
            FGR_AS_Config::save( $new );
            if ( $url_changed ) {
                FGR_AS_Blocklist::refresh();
            }
            self::notice( 'Einstellungen gespeichert.' );
        }
        if ( 'refresh' === $action ) {
            $data = FGR_AS_Blocklist::refresh();
            self::notice( '' === $data['error'] ? 'Zentrale Liste neu geladen: ' . count( $data['terms'] ) . ' Begriffe.' : 'Zentrale Liste konnte nicht geladen werden: ' . $data['error'] . ' Es gilt weiter die zuletzt geladene Liste.', '' === $data['error'] ? 'success' : 'error' );
        }
        if ( 'test' === $action ) {
            $text = sanitize_textarea_field( wp_unslash( $_POST['test_text'] ?? '' ) );
            set_transient( 'fgr_as_test_' . get_current_user_id(), $text, 300 );
        }
        wp_safe_redirect( self::url() . ( 'test' === $action ? '#fgr-as-test' : '' ) );
        exit;
    }

    private static function notice( string $msg, string $type = 'success' ): void {
        set_transient( 'fgr_as_notice_' . get_current_user_id(), [ $msg, $type ], 60 );
    }

    private static function fmt( int $ts ): string {
        return $ts ? wp_date( 'd.m.Y H:i', $ts ) : '–';
    }

    // ── Seite ────────────────────────────────────────────────────────────────

    public function render(): void {
        echo '<div class="wrap fgr-as">';
        if ( ! FGR_AS_Config::can_manage() ) {
            echo '<h1>FGR Antispam</h1><div class="notice notice-info inline"><p>Der Spam-Schutz für die Kontaktformulare ist aktiv. Die Einstellungen verwaltet die Freie Gestalterische Republik. Bei Fragen wenden Sie sich bitte an uns.</p></div></div>';
            return;
        }
        $c       = FGR_AS_Config::all();
        $central = FGR_AS_Blocklist::central();
        $notice  = get_transient( 'fgr_as_notice_' . get_current_user_id() );
        if ( $notice ) {
            delete_transient( 'fgr_as_notice_' . get_current_user_id() );
        }
        $lock = function ( string $key ): string {
            return FGR_AS_Config::locked( $key ) ? ' disabled title="festgelegt in der wp-config.php (' . esc_attr( FGR_AS_Config::constant( $key ) ) . ')"' : '';
        };
        ?>
        <style>
            .fgr-as .fgr-as-box{background:#fff;border:1px solid #c3c4c7;padding:4px 20px 16px;margin:16px 0;max-width:1100px}
            .fgr-as .fgr-as-ok{color:#008a20}.fgr-as .fgr-as-warn{color:#b32d2e}.fgr-as .fgr-as-muted{color:#646970}
            .fgr-as table.widefat td,.fgr-as table.widefat th{padding:6px 10px}
            .fgr-as .fgr-as-excerpt{max-width:520px;word-break:break-word}
        </style>
        <h1>FGR Antispam</h1>
        <?php if ( $notice ) : ?><div class="notice notice-<?php echo esc_attr( $notice[1] ); ?> is-dismissible"><p><?php echo esc_html( $notice[0] ); ?></p></div><?php endif; ?>
        <p>Schützt die Contact-Form-7-Formulare dieser Seite vor Spam, komplett auf diesem Server, ohne externe Dienste. Diese Seite sehen nur Administratoren mit einer @fgr.design-Adresse.</p>

        <div class="fgr-as-box">
            <h2>Status</h2>
            <p><?php echo defined( 'WPCF7_VERSION' ) ? '<span class="fgr-as-ok">✓ Contact Form 7 ' . esc_html( WPCF7_VERSION ) . ' aktiv</span>' : '<span class="fgr-as-warn">✗ Contact Form 7 ist nicht aktiv – die Formularprüfung ruht. Die zentrale Liste gilt trotzdem für Kommentare.</span>'; ?>
                · Schutz <?php echo $c['enabled'] ? '<span class="fgr-as-ok">an</span>' : '<span class="fgr-as-warn">aus</span>'; ?>
                · Protokoll <?php echo $c['reporting'] ? '<span class="fgr-as-ok">an</span> (' . (int) $c['retention'] . ' Tage)' : '<span class="fgr-as-muted">aus</span>'; ?></p>
            <p>Zentrale Liste: <?php if ( ! $c['central'] ) : ?><span class="fgr-as-muted">ausgeschaltet</span><?php else : ?><strong><?php echo count( $central['terms'] ); ?> Begriffe</strong>, zuletzt geladen <?php echo esc_html( self::fmt( (int) $central['fetched'] ) ); ?><?php endif; ?>
                <?php if ( $c['central'] && '' !== $central['error'] ) : ?><br><span class="fgr-as-warn">Letzter Abruf (<?php echo esc_html( self::fmt( (int) $central['checked'] ) ); ?>) fehlgeschlagen: <?php echo esc_html( rtrim( $central['error'], '.' ) ); ?>. Es gilt die zuletzt geladene Liste.</span><?php endif; ?></p>
            <p>Zeitstempel für die Zeitprüfung: <span id="fgr-as-selftest" class="fgr-as-muted">wird geprüft …</span></p>
            <form method="post" style="display:inline">
                <?php wp_nonce_field( 'fgr_antispam', 'fgr_as_nonce' ); ?>
                <input type="hidden" name="fgr_as_action" value="refresh">
                <?php submit_button( 'Zentrale Liste jetzt neu laden', 'secondary', 'submit', false ); ?>
            </form>
        </div>

        <form method="post" class="fgr-as-box">
            <?php wp_nonce_field( 'fgr_antispam', 'fgr_as_nonce' ); ?>
            <input type="hidden" name="fgr_as_action" value="save">
            <h2>Einstellungen</h2>
            <p class="description">Jeder Wert lässt sich auch in der <code>wp-config.php</code> festlegen, z. B. <code>define( 'FGR_ANTISPAM_MAX_LINKS', 2 );</code> – das Feld ist dann hier gesperrt.</p>
            <table class="form-table" role="presentation">
                <tr><th>Schutz</th><td><label><input type="checkbox" name="enabled" value="1" <?php checked( $c['enabled'] ); echo $lock( 'enabled' ); ?>> alle Prüfungen aktiv</label></td></tr>
                <tr><th>Zentrale Liste</th><td><label><input type="checkbox" name="central" value="1" <?php checked( $c['central'] ); echo $lock( 'central' ); ?>> Wortliste vom FGR-Server verwenden</label><br>
                    <input type="url" name="central_url" value="<?php echo esc_attr( $c['central_url'] ); ?>" class="large-text code"<?php echo $lock( 'central_url' ); ?>>
                    <p class="description">Wird zweimal täglich geladen und zur lokalen Liste unter <a href="<?php echo esc_url( admin_url( 'options-discussion.php' ) ); ?>">Einstellungen → Diskussion → Unzulässige Kommentarschlüssel</a> hinzugefügt (ohne die Datenbank zu ändern). Sie gilt damit auch für Kommentare.</p></td></tr>
                <tr><th><label for="fgr-as-exc">Ausnahmen</label></th><td><textarea id="fgr-as-exc" name="exceptions" rows="4" class="large-text code"<?php echo $lock( 'exceptions' ); ?>><?php echo esc_textarea( $c['exceptions'] ); ?></textarea>
                    <p class="description">Ein Begriff pro Zeile. Diese Begriffe blocken auf dieser Seite nicht (z. B. „SEO“ bei einer Marketing-Agentur).</p></td></tr>
                <tr><th>Links</th><td>höchstens <input type="number" name="max_links" min="0" value="<?php echo (int) $c['max_links']; ?>" class="small-text"<?php echo $lock( 'max_links' ); ?>> Link(s) in der Nachricht</td></tr>
                <tr><th>Zeichensätze</th><td><label><input type="checkbox" name="block_scripts" value="1" <?php checked( $c['block_scripts'] ); echo $lock( 'block_scripts' ); ?>> kyrillische und chinesische Zeichen sperren</label></td></tr>
                <tr><th>Mindestlänge</th><td><input type="number" name="min_length" min="0" value="<?php echo (int) $c['min_length']; ?>" class="small-text"<?php echo $lock( 'min_length' ); ?>> Zeichen in der Nachricht <span class="description">(0 = aus; eine leere Nachricht blockt nicht)</span></td></tr>
                <tr><th>Zeitprüfung</th><td>frühestens nach <input type="number" name="min_seconds" min="0" value="<?php echo (int) $c['min_seconds']; ?>" class="small-text"<?php echo $lock( 'min_seconds' ); ?>> Sekunden absenden <span class="description">(0 = aus)</span>
                    <p class="description">Ohne gültigen Zeitstempel (Formular nicht geladen, z. B. ein Bot sendet direkt) wird die Einsendung ebenfalls abgelehnt.</p></td></tr>
                <tr><th>Honeypot</th><td><label><input type="checkbox" name="honeypot" value="1" <?php checked( $c['honeypot'] ); echo $lock( 'honeypot' ); ?>> unsichtbares Feld in jedes Formular einfügen</label>
                    <p class="description">Ausschalten, wenn auf dieser Seite schon ein anderes Honeypot-Plugin läuft.</p></td></tr>
                <tr><th>Feldnamen</th><td><label>Name <input type="text" name="name_fields" value="<?php echo esc_attr( $c['name_fields'] ); ?>" class="regular-text code"<?php echo $lock( 'name_fields' ); ?>></label><br>
                    <label>Nachricht <input type="text" name="message_fields" value="<?php echo esc_attr( $c['message_fields'] ); ?>" class="regular-text code"<?php echo $lock( 'message_fields' ); ?>></label>
                    <p class="description">Namen der CF7-Felder, mehrere mit Komma. Felder in den Formularen dieser Seite: <?php echo esc_html( implode( ', ', self::form_fields() ) ?: '–' ); ?></p></td></tr>
                <tr><th><label for="fgr-as-msg">Hinweis bei Ablehnung</label></th><td><textarea id="fgr-as-msg" name="message" rows="2" class="large-text"<?php echo $lock( 'message' ); ?> placeholder="leer = Spam-Meldung des Formulars"><?php echo esc_textarea( $c['message'] ); ?></textarea>
                    <p class="description">Sollte einen anderen Kontaktweg nennen, z. B. „Ihre Nachricht konnte nicht gesendet werden. Bitte schreiben Sie uns an info@… oder rufen Sie an.“</p></td></tr>
                <tr><th>Protokoll</th><td><label><input type="checkbox" name="reporting" value="1" <?php checked( $c['reporting'] ); echo $lock( 'reporting' ); ?>> abgewehrte Einsendungen protokollieren</label><br>
                    Einzeleinträge <input type="number" name="retention" min="1" max="30" value="<?php echo (int) $c['retention']; ?>" class="small-text"<?php echo $lock( 'retention' ); ?>> Tage aufbewahren (1–30)
                    <p class="description">Gespeichert werden Zeit, Formular, Grund, IP nur als Hash und höchstens 200 Zeichen Text ohne E-Mail-Adressen und Telefonnummern. Dazu Tageszähler ohne Personenbezug für 12 Monate. Ohne Haken wird nichts gespeichert.</p></td></tr>
            </table>
            <?php submit_button( 'Einstellungen speichern' ); ?>
        </form>

        <?php $this->render_test(); ?>
        <?php $this->render_stats( $c ); ?>

        <div class="fgr-as-box">
            <h2>Textbaustein für die Datenschutzerklärung</h2>
            <p class="description">Vorschlag, keine Rechtsberatung – die endgültige Fassung prüft der Datenschutzbeauftragte.</p>
            <textarea readonly rows="7" class="large-text" onclick="this.select()">Schutz vor Spam in Kontaktformularen
Zum Schutz vor missbräuchlicher Nutzung unserer Kontaktformulare (Spam) prüfen wir eingehende Nachrichten automatisiert auf typische Spam-Merkmale, z. B. Links, bestimmte Begriffe, die Ausfüllzeit und ein für Menschen unsichtbares Prüffeld. Die Prüfung findet ausschließlich auf unserem eigenen Server statt; es werden keine Daten an Dritte übermittelt. <?php echo $c['reporting'] ? 'Als Spam abgewiesene Einsendungen protokollieren wir zur Kontrolle der Prüfregeln für ' . (int) $c['retention'] . ' Tage in gekürzter Form (Zeitpunkt, Grund, IP-Adresse nur als nicht rückrechenbarer Hash, Textauszug ohne E-Mail-Adressen und Telefonnummern) und löschen sie danach automatisch. ' : ''; ?>Rechtsgrundlage ist unser berechtigtes Interesse am Schutz vor missbräuchlicher Nutzung (Art. 6 Abs. 1 lit. f DSGVO).</textarea>
        </div>

        <script>
        ( function () {
            var out = document.getElementById( 'fgr-as-selftest' );
            function get( url ) {
                return fetch( url + ( url.indexOf( '?' ) < 0 ? '?' : '&' ) + '_=' + Date.now(), { credentials: 'omit', cache: 'no-store' } )
                    .then( function ( r ) { if ( ! r.ok ) { throw new Error( 'HTTP ' + r.status ); } return r.json(); } )
                    .then( function ( d ) { if ( ! d || ! d.t || ! d.s ) { throw new Error( 'leere Antwort' ); } return d; } );
            }
            get( <?php echo wp_json_encode( rest_url( 'fgr-antispam/v1/token' ) ); ?> )
                .then( function () { out.textContent = '✓ abrufbar (REST-API)'; out.className = 'fgr-as-ok'; } )
                .catch( function ( e ) {
                    return get( <?php echo wp_json_encode( admin_url( 'admin-ajax.php?action=fgr_antispam_token' ) ); ?> )
                        .then( function () { out.textContent = '✓ abrufbar über admin-ajax.php (REST-API für Besucher gesperrt: ' + e.message + ')'; out.className = 'fgr-as-ok'; } );
                } )
                .catch( function ( e ) { out.textContent = '✗ nicht abrufbar (' + e.message + ') – mit aktiver Zeitprüfung würde jede Anfrage abgelehnt. Zeitprüfung auf 0 stellen oder Sperre prüfen.'; out.className = 'fgr-as-warn'; } );
        } )();
        </script>
        </div>
        <?php
    }

    /** Feldnamen aller CF7-Formulare der Seite (Hilfe für die Zuordnung) */
    private static function form_fields(): array {
        if ( ! class_exists( 'WPCF7_ContactForm' ) ) {
            return [];
        }
        $names = [];
        foreach ( WPCF7_ContactForm::find( [ 'posts_per_page' => 50 ] ) as $form ) {
            foreach ( $form->scan_form_tags() as $tag ) {
                if ( '' !== (string) $tag->name ) {
                    $names[ $tag->name ] = true;
                }
            }
        }
        return array_keys( $names );
    }

    /** Text gegen die Regeln prüfen, ohne etwas zu senden */
    private function render_test(): void {
        $text = (string) get_transient( 'fgr_as_test_' . get_current_user_id() );
        ?>
        <div class="fgr-as-box" id="fgr-as-test">
            <h2>Text testen</h2>
            <p class="description">Prüft einen Nachrichtentext gegen Sperrliste, Links, Zeichensätze und Mindestlänge (ohne Zeitprüfung und Honeypot). Es wird nichts gesendet oder gespeichert.</p>
            <form method="post">
                <?php wp_nonce_field( 'fgr_antispam', 'fgr_as_nonce' ); ?>
                <input type="hidden" name="fgr_as_action" value="test">
                <textarea name="test_text" rows="3" class="large-text"><?php echo esc_textarea( $text ); ?></textarea>
                <?php submit_button( 'Prüfen', 'secondary', 'submit', false ); ?>
            </form>
            <?php if ( '' !== $text ) :
                $field = FGR_AS_Config::lines( FGR_AS_Config::get( 'message_fields' ), true )[0] ?? 'your-message';
                $rule  = self::test_rule( $text, $field );
                ?>
                <p><?php echo '' === $rule ? '<strong class="fgr-as-ok">✓ würde durchgehen</strong>' : '<strong class="fgr-as-warn">✗ würde abgelehnt: ' . esc_html( FGR_AS_Log::RULES[ $rule ] ?? $rule ) . '</strong>'; ?>
                    <?php if ( 'blocklist' === $rule ) : ?>(Begriff: <code><?php echo esc_html( FGR_AS_Blocklist::match( $text, FGR_AS_Blocklist::terms() ) ); ?></code>)<?php endif; ?></p>
            <?php endif; ?>
        </div>
        <?php
    }

    private static function test_rule( string $text, string $field ): string {
        return FGR_AS_Rules::evaluate( [ $field => $text ], [], null, [ 'min_seconds' => 0, 'honeypot' => false ] );
    }

    private function render_stats( array $c ): void {
        $to   = gmdate( 'Y-m-d' );
        $from = gmdate( 'Y-m-d', time() - 29 * DAY_IN_SECONDS );
        $rules = FGR_AS_Log::counts( $from, $to, 0, 'rule' );
        $forms = FGR_AS_Log::counts( $from, $to, 0, 'form_id' );
        $total = array_sum( array_column( $rules, 'hits' ) );
        ?>
        <div class="fgr-as-box">
            <h2>Abgewehrt in den letzten 30 Tagen: <?php echo (int) $total; ?></h2>
            <?php if ( ! $c['reporting'] && ! $total ) : ?>
                <p class="fgr-as-muted">Das Protokoll ist aus, deshalb gibt es keine Zahlen.</p>
            <?php else : ?>
                <div style="display:flex;gap:24px;flex-wrap:wrap">
                    <table class="widefat striped" style="max-width:520px"><thead><tr><th>Grund</th><th style="text-align:right">Anzahl</th></tr></thead><tbody>
                        <?php foreach ( $rules as $r ) : ?><tr><td><?php echo esc_html( FGR_AS_Log::RULES[ $r['rule'] ] ?? $r['rule'] ); ?></td><td style="text-align:right"><?php echo (int) $r['hits']; ?></td></tr><?php endforeach; ?>
                    </tbody></table>
                    <table class="widefat striped" style="max-width:420px"><thead><tr><th>Formular</th><th style="text-align:right">Anzahl</th></tr></thead><tbody>
                        <?php foreach ( $forms as $r ) : ?><tr><td><?php echo esc_html( FGR_AS_Log::form_title( (int) $r['form_id'] ) ); ?></td><td style="text-align:right"><?php echo (int) $r['hits']; ?></td></tr><?php endforeach; ?>
                    </tbody></table>
                </div>
            <?php endif; ?>
            <?php if ( $c['reporting'] ) :
                $entries = FGR_AS_Log::entries( gmdate( 'Y-m-d', time() - $c['retention'] * DAY_IN_SECONDS ), $to, 0, 100 );
                ?>
                <h3>Letzte Einträge</h3>
                <?php if ( ! $entries ) : ?><p class="fgr-as-muted">Noch keine.</p><?php else : ?>
                <table class="widefat striped"><thead><tr><th style="width:120px">Zeit</th><th>Formular</th><th>Grund</th><th>Auszug</th><th style="width:90px">IP-Hash</th></tr></thead><tbody>
                    <?php foreach ( $entries as $e ) : ?>
                        <tr><td><?php echo esc_html( self::fmt( strtotime( $e['created_at'] . ' UTC' ) ) ); ?></td>
                            <td><?php echo esc_html( FGR_AS_Log::form_title( (int) $e['form_id'] ) ); ?></td>
                            <td><?php echo esc_html( $e['rule'] ); ?></td>
                            <td class="fgr-as-excerpt"><?php echo esc_html( $e['excerpt'] ); ?></td>
                            <td><code title="gleiche Zeichen = gleiche IP"><?php echo esc_html( substr( $e['ip_hash'], 0, 8 ) ); ?></code></td></tr>
                    <?php endforeach; ?>
                </tbody></table>
                <?php endif; ?>
            <?php endif; ?>
            <p class="description">Auswertung auch per WP-CLI: <code>wp fgr-spam report --from=2026-11-01 --format=csv</code></p>
        </div>
        <?php
    }
}
