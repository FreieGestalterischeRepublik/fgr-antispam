<?php
defined( 'ABSPATH' ) || exit;

/**
 * Backend: FGR Plugins → Antispam, nur für FGR (Administratoren mit @fgr.design-Adresse).
 * Reiter „Auswertung“ (Kennzahlen, Verlauf, Protokoll mit Bewertung, Export, Wortvorschläge) und
 * „Einstellungen“ (Status, Einstellungen, Text testen, Datenschutz-Textbaustein).
 * Andere Administratoren erreichen die Seite über die Plugin-Übersicht, sehen dort aber nur einen Hinweis.
 */
class FGR_AS_Admin {

    const PAGE     = 'fgr-antispam';
    const PER_PAGE = 50;
    const RANGES   = [ 7 => 'letzte 7 Tage', 30 => 'letzte 30 Tage', 90 => 'letzte 90 Tage', 365 => 'letzte 12 Monate', 0 => 'gesamt' ];

    public function __construct() {
        add_action( 'admin_menu', [ $this, 'menu' ], 20 );
        add_action( 'admin_init', [ $this, 'handle' ] );
        add_action( 'admin_init', [ $this, 'export' ] );
        add_filter( 'plugin_action_links_' . plugin_basename( FGR_AS_FILE ), function ( $links ) {
            if ( FGR_AS_Config::can_manage() ) {
                array_unshift( $links, '<a href="' . esc_url( self::url() ) . '">Auswertung</a>' );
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

    // ── Aktionen ─────────────────────────────────────────────────────────────

    public function handle(): void {
        if ( empty( $_POST['fgr_as_action'] ) || ! FGR_AS_Config::can_manage() ) {
            return;
        }
        check_admin_referer( 'fgr_antispam', 'fgr_as_nonce' );
        $action = sanitize_key( $_POST['fgr_as_action'] );
        $back   = [ 'tab' => 'settings' ];
        $hash   = '';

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
            set_transient( 'fgr_as_test_' . get_current_user_id(), sanitize_textarea_field( wp_unslash( $_POST['test_text'] ?? '' ) ), 300 );
            $hash = 'fgr-as-test';
        }
        if ( 'verdict' === $action ) {
            $verdict = sanitize_key( $_POST['verdict'] ?? '' );
            $verdict = 'reset' === $verdict ? '' : $verdict;
            if ( isset( FGR_AS_Log::VERDICTS[ $verdict ] ) ) {
                $n = FGR_AS_Log::set_verdict( (array) ( $_POST['ids'] ?? [] ), $verdict );
                self::notice( $n . ' Eintrag/Einträge: Bewertung „' . FGR_AS_Log::VERDICTS[ $verdict ] . '“.' );
            }
            $back = self::filter_args( wp_unslash( $_POST ) );
            $hash = 'fgr-as-entries';
        }
        if ( in_array( $action, [ 'ignore', 'unignore' ], true ) ) {
            $terms = array_map( 'sanitize_text_field', (array) wp_unslash( $_POST['terms'] ?? [] ) );
            if ( ! $terms ) {
                self::notice( 'Keine Wörter ausgewählt.', 'error' );
            } else {
                $n = FGR_AS_Log::set_ignored( $terms, 'ignore' === $action );
                self::notice( $n . ( 'ignore' === $action ? ' Wort/Wörter ausgeblendet.' : ' Wort/Wörter wieder eingeblendet.' ) );
            }
            $back = self::sugg_args( wp_unslash( $_POST ) ) + [ 'days' => (int) ( $_POST['days'] ?? 30 ) ];
            $hash = 'fgr-as-sugg';
        }
        wp_safe_redirect( self::url( $back ) . ( $hash ? '#' . $hash : '' ) );
        exit;
    }

    /** CSV-Export der gefilterten Einträge (GET mit Nonce) */
    public function export(): void {
        if ( empty( $_GET['fgr_as_export'] ) || self::PAGE !== ( $_GET['page'] ?? '' ) || ! FGR_AS_Config::can_manage() ) { // phpcs:ignore WordPress.Security.NonceVerification
            return;
        }
        check_admin_referer( 'fgr_antispam_export' );
        $rows = FGR_AS_Log::entries( self::filter( wp_unslash( $_GET ) ), 10000 );
        nocache_headers();
        header( 'Content-Type: text/csv; charset=utf-8' );
        header( 'Content-Disposition: attachment; filename="antispam-' . sanitize_file_name( (string) wp_parse_url( home_url(), PHP_URL_HOST ) ) . '-' . gmdate( 'Y-m-d' ) . '.csv"' );
        $out = fopen( 'php://output', 'w' );
        fwrite( $out, "\xEF\xBB\xBF" );
        fputcsv( $out, [ 'Zeit (UTC)', 'Formular', 'Ergebnis', 'Grund', 'Bewertung', 'IP-Hash', 'Sekunden', 'Links', 'Zeichen', 'fremde Zeichen', 'HTML', 'Auszug', 'Anfrage (alle Felder)' ], ';', '"', '' );
        foreach ( $rows as $r ) {
            $s   = (array) json_decode( $r['signals'], true );
            $row = [
                $r['created_at'],
                FGR_AS_Log::form_title( (int) $r['form_id'] ),
                'passed' === $r['result'] ? 'durchgelassen' : 'blockiert',
                $r['rule'],
                FGR_AS_Log::VERDICTS[ $r['verdict'] ] ?? '',
                substr( $r['ip_hash'], 0, 12 ),
                $s['secs'] ?? '',
                $s['links'] ?? '',
                $s['len'] ?? '',
                empty( $s['script'] ) ? '' : 'ja',
                empty( $s['html'] ) ? '' : 'ja',
                $r['excerpt'],
                implode( "\n", array_map( function ( $k, $v ) {
                    return $k . ': ' . $v;
                }, array_keys( FGR_AS_Log::fields_of( $r['fields'] ?? '' ) ), FGR_AS_Log::fields_of( $r['fields'] ?? '' ) ) ),
            ];
            // Schutz vor Formeln beim Öffnen in Excel
            $row = array_map( function ( $v ) {
                $v = (string) $v;
                return preg_match( '/^[=+\-@\t]/', $v ) ? "'" . $v : $v;
            }, $row );
            fputcsv( $out, $row, ';', '"', '' );
        }
        fclose( $out );
        exit;
    }

    /** Filter aus GET/POST (nur bekannte Werte) */
    private static function filter( array $in ): array {
        $days = (int) ( $in['days'] ?? 30 );
        $days = isset( self::RANGES[ $days ] ) ? $days : 30;
        return [
            'days'    => $days,
            'from'    => 0 === $days ? FGR_AS_Log::first_day() : gmdate( 'Y-m-d', time() - ( $days - 1 ) * DAY_IN_SECONDS ),
            'to'      => gmdate( 'Y-m-d' ),
            'form'    => (int) ( $in['form'] ?? 0 ),
            'result'  => in_array( $in['result'] ?? '', [ 'blocked', 'passed' ], true ) ? $in['result'] : '',
            'rule'    => isset( FGR_AS_Log::RULES[ $in['rule'] ?? '' ] ) ? $in['rule'] : '',
            'verdict' => in_array( $in['verdict_filter'] ?? ( $in['verdict'] ?? '' ), [ 'spam', 'ham', 'none' ], true ) ? ( $in['verdict_filter'] ?? $in['verdict'] ) : '',
            'q'       => sanitize_text_field( (string) ( $in['q'] ?? '' ) ),
        ];
    }

    /** Filter als URL-Parameter (ohne Leerwerte) */
    private static function filter_args( array $in ): array {
        // beim Bewerten heißt der Button „verdict“ – der Filter kommt dann aus verdict_filter
        if ( isset( $in['fgr_as_action'] ) ) {
            unset( $in['verdict'] );
        }
        $f = self::filter( $in );
        unset( $f['from'], $f['to'] );
        return array_filter( $f, function ( $v ) {
            return '' !== $v && 0 !== $v;
        } );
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
        $tab    = 'settings' === sanitize_key( $_GET['tab'] ?? '' ) ? 'settings' : 'log'; // phpcs:ignore WordPress.Security.NonceVerification
        $notice = get_transient( 'fgr_as_notice_' . get_current_user_id() );
        if ( $notice ) {
            delete_transient( 'fgr_as_notice_' . get_current_user_id() );
        }
        ?>
        <style>
            .fgr-as .fgr-as-box{background:#fff;border:1px solid #c3c4c7;padding:4px 20px 16px;margin:16px 0}
            .fgr-as .fgr-as-ok{color:#008a20}.fgr-as .fgr-as-warn{color:#b32d2e}.fgr-as .fgr-as-muted{color:#646970}
            .fgr-as table.widefat td,.fgr-as table.widefat th{padding:6px 10px;vertical-align:top}
            .fgr-as .fgr-as-excerpt{max-width:520px;word-break:break-word}
            .fgr-as .fgr-as-kpis{display:flex;gap:12px;flex-wrap:wrap;margin:12px 0}
            .fgr-as .fgr-as-kpi{background:#f6f7f7;border:1px solid #dcdcde;border-radius:4px;padding:10px 16px;min-width:130px}
            .fgr-as .fgr-as-kpi strong{display:block;font-size:22px;line-height:1.3}
            .fgr-as .fgr-as-kpi span{color:#646970;font-size:12px}
            .fgr-as .fgr-as-days{display:flex;align-items:flex-end;gap:2px;height:110px;border-bottom:1px solid #c3c4c7;padding-top:6px}
            .fgr-as .fgr-as-day{flex:1;display:flex;flex-direction:column-reverse;min-width:2px}
            .fgr-as .fgr-as-day i{display:block}
            .fgr-as .b-blocked{background:#d63638}.fgr-as .b-passed{background:#2271b1}
            .fgr-as .fgr-as-legend i{display:inline-block;width:10px;height:10px;margin:0 4px 0 12px;vertical-align:middle}
            .fgr-as .fgr-as-badge{display:inline-block;border-radius:3px;padding:0 6px;font-size:11px;line-height:18px;white-space:nowrap}
            .fgr-as .v-spam{background:#fcf0f1;color:#8a2424}.fgr-as .v-ham{background:#edfaef;color:#00631c}
            .fgr-as .r-blocked{background:#fcf0f1;color:#b32d2e}.fgr-as .r-passed{background:#f0f6fc;color:#2271b1}
            .fgr-as .fgr-as-filters select,.fgr-as .fgr-as-filters input{vertical-align:middle;margin:0 4px 6px 0}
            .fgr-as tr.is-slipped td,.fgr-as tr.is-slipped th{background:#fff8e5}
        </style>
        <h1>FGR Antispam</h1>
        <?php if ( $notice ) : ?><div class="notice notice-<?php echo esc_attr( $notice[1] ); ?> is-dismissible"><p><?php echo esc_html( $notice[0] ); ?></p></div><?php endif; ?>
        <nav class="nav-tab-wrapper">
            <a href="<?php echo esc_url( self::url() ); ?>" class="nav-tab<?php echo 'log' === $tab ? ' nav-tab-active' : ''; ?>">Auswertung</a>
            <a href="<?php echo esc_url( self::url( [ 'tab' => 'settings' ] ) ); ?>" class="nav-tab<?php echo 'settings' === $tab ? ' nav-tab-active' : ''; ?>">Einstellungen</a>
        </nav>
        <?php
        if ( 'settings' === $tab ) {
            $this->render_settings();
        } else {
            $this->render_log();
        }
        echo '</div>';
    }

    // ── Auswertung ───────────────────────────────────────────────────────────

    private function render_log(): void {
        $c     = FGR_AS_Config::all();
        $f     = self::filter( wp_unslash( $_GET ) ); // phpcs:ignore WordPress.Security.NonceVerification
        $page  = max( 1, (int) ( $_GET['paged'] ?? 1 ) ); // phpcs:ignore WordPress.Security.NonceVerification
        $span  = $f['days'] ?: max( 1, (int) floor( ( strtotime( $f['to'] ) - strtotime( $f['from'] ) ) / DAY_IN_SECONDS ) + 1 );
        $days  = self::fill_days( FGR_AS_Log::split( $f['from'], $f['to'], 'day' ), min( $span, 730 ) );
        $forms = FGR_AS_Log::split( $f['from'], $f['to'], 'form_id' );
        $rules = array_filter( FGR_AS_Log::counts( $f['from'], $f['to'], 0, 'rule' ), function ( $r ) {
            return 'passed' !== $r['rule'];
        } );
        $totals  = FGR_AS_Log::split( $f['from'], $f['to'], 'form_id' );
        $blocked = array_sum( array_column( $totals, 'blocked' ) );
        $passed  = array_sum( array_column( $totals, 'passed' ) );
        $total   = $blocked + $passed;
        $verd    = FGR_AS_Log::verdict_counts( $f['from'], $f['to'] );
        $max     = 1;
        foreach ( $days as $d ) {
            $max = max( $max, $d['blocked'] + $d['passed'] );
        }
        $settings_url = self::url( [ 'tab' => 'settings' ] );
        ?>
        <?php if ( ! $c['reporting'] && ! $c['log_passed'] ) : ?>
            <div class="notice notice-warning inline" style="margin-top:16px"><p>Das Protokoll ist aus – es werden keine Einsendungen gezählt. Einschalten unter <a href="<?php echo esc_url( $settings_url ); ?>">Einstellungen</a>.</p></div>
        <?php elseif ( ! $c['log_passed'] ) : ?>
            <div class="notice notice-info inline" style="margin-top:16px"><p>Es werden nur blockierte Einsendungen protokolliert. Um durchgerutschten Spam zu finden, unter <a href="<?php echo esc_url( $settings_url ); ?>">Einstellungen</a> auch durchgelassene Einsendungen protokollieren.</p></div>
        <?php endif; ?>

        <div class="fgr-as-box">
            <form method="get" style="float:right;margin-top:12px">
                <input type="hidden" name="page" value="<?php echo esc_attr( self::PAGE ); ?>">
                <select name="days" onchange="this.form.submit()">
                    <?php foreach ( self::RANGES as $d => $label ) : ?><option value="<?php echo (int) $d; ?>" <?php selected( $f['days'], $d ); ?>><?php echo esc_html( $label ); ?></option><?php endforeach; ?>
                </select>
            </form>
            <h2>Überblick</h2>
            <div class="fgr-as-kpis">
                <div class="fgr-as-kpi"><strong><?php echo (int) $total; ?></strong><span>Einsendungen<?php echo $c['log_passed'] ? '' : ' (nur blockierte gezählt)'; ?></span></div>
                <div class="fgr-as-kpi"><strong class="fgr-as-warn"><?php echo (int) $blocked; ?></strong><span>blockiert<?php echo $total && $passed ? ' · ' . (int) round( 100 * $blocked / $total ) . ' %' : ''; ?></span></div>
                <div class="fgr-as-kpi"><strong style="color:#2271b1"><?php echo (int) $passed; ?></strong><span>durchgelassen</span></div>
                <div class="fgr-as-kpi"><strong><?php echo (int) $verd['open_passed']; ?></strong><span>durchgelassen, nicht bewertet¹</span></div>
                <div class="fgr-as-kpi"><strong><?php echo (int) $verd['slipped']; ?></strong><span>durchgerutschter Spam¹</span></div>
                <div class="fgr-as-kpi"><strong><?php echo (int) $verd['false_positive']; ?></strong><span>Fehlalarme¹</span></div>
            </div>
            <div class="fgr-as-days">
                <?php foreach ( $days as $day => $d ) : ?>
                    <div class="fgr-as-day" title="<?php echo esc_attr( wp_date( 'd.m.Y', strtotime( $day . ' 12:00 UTC' ) ) . ': ' . $d['blocked'] . ' blockiert, ' . $d['passed'] . ' durchgelassen' ); ?>">
                        <i class="b-blocked" style="height:<?php echo (int) round( 100 * $d['blocked'] / $max ); ?>px"></i>
                        <i class="b-passed" style="height:<?php echo (int) round( 100 * $d['passed'] / $max ); ?>px"></i>
                    </div>
                <?php endforeach; ?>
            </div>
            <p class="fgr-as-legend fgr-as-muted" style="font-size:12px">Einsendungen pro Tag (höchstens <?php echo (int) $max; ?><?php echo $span > 730 ? ', Verlauf: letzte 2 Jahre' : ''; ?>)<i class="b-blocked"></i>blockiert<i class="b-passed"></i>durchgelassen · Zahlen dauerhaft gezählt · ¹ aus dem Protokoll (Einzeleinträge)</p>

            <div style="display:flex;gap:24px;flex-wrap:wrap">
                <table class="widefat striped" style="max-width:560px;width:auto;flex:1"><thead><tr><th>Grund der Blockierung</th><th style="text-align:right">Anzahl</th></tr></thead><tbody>
                    <?php if ( ! $rules ) : ?><tr><td colspan="2" class="fgr-as-muted">–</td></tr><?php endif; ?>
                    <?php foreach ( $rules as $r ) : ?><tr><td><a href="<?php echo esc_url( self::url( [ 'days' => $f['days'], 'result' => 'blocked', 'rule' => $r['rule'] ] ) . '#fgr-as-entries' ); ?>"><?php echo esc_html( FGR_AS_Log::RULES[ $r['rule'] ] ?? $r['rule'] ); ?></a></td><td style="text-align:right"><?php echo (int) $r['hits']; ?></td></tr><?php endforeach; ?>
                </tbody></table>
                <table class="widefat striped" style="max-width:520px;width:auto;flex:1"><thead><tr><th>Formular</th><th style="text-align:right">blockiert</th><th style="text-align:right">durchgelassen</th></tr></thead><tbody>
                    <?php if ( ! $forms ) : ?><tr><td colspan="3" class="fgr-as-muted">–</td></tr><?php endif; ?>
                    <?php foreach ( $forms as $id => $r ) : ?><tr><td><a href="<?php echo esc_url( self::url( [ 'days' => $f['days'], 'form' => $id ] ) . '#fgr-as-entries' ); ?>"><?php echo esc_html( FGR_AS_Log::form_title( (int) $id ) ); ?></a></td><td style="text-align:right"><a href="<?php echo esc_url( self::url( [ 'days' => $f['days'], 'form' => $id, 'result' => 'blocked' ] ) . '#fgr-as-entries' ); ?>"><?php echo (int) $r['blocked']; ?></a></td><td style="text-align:right"><a href="<?php echo esc_url( self::url( [ 'days' => $f['days'], 'form' => $id, 'result' => 'passed' ] ) . '#fgr-as-entries' ); ?>"><?php echo (int) $r['passed']; ?></a></td></tr><?php endforeach; ?>
                </tbody></table>
            </div>
        </div>
        <?php
        $this->render_entries( $f, $page, $c );
        $this->render_suggestions();
    }

    /** alle Tage des Zeitraums, auch ohne Einsendungen */
    private static function fill_days( array $split, int $days ): array {
        $out = [];
        for ( $i = $days - 1; $i >= 0; $i-- ) {
            $d         = gmdate( 'Y-m-d', time() - $i * DAY_IN_SECONDS );
            $out[ $d ] = $split[ $d ] ?? [ 'blocked' => 0, 'passed' => 0 ];
        }
        return $out;
    }

    private function render_entries( array $f, int $page, array $c ): void {
        // Werden beide Arten protokolliert, gibt es zwei Reiter: durchgelassen (zum Durchsehen) und blockiert
        $tabs = $c['reporting'] && $c['log_passed'];
        if ( $tabs && '' === $f['result'] ) {
            $f['result'] = '' !== $f['rule'] ? 'blocked' : 'passed';
        }
        if ( 'passed' === $f['result'] ) {
            $f['rule'] = ''; // durchgelassene haben keinen Grund
        }
        $count    = FGR_AS_Log::count_entries( $f );
        $entries  = FGR_AS_Log::entries( $f, self::PER_PAGE, ( $page - 1 ) * self::PER_PAGE );
        $pages    = max( 1, (int) ceil( $count / self::PER_PAGE ) );
        $args     = self::filter_args( $f );
        $form_ids = array_keys( FGR_AS_Log::split( gmdate( 'Y-m-d', time() - 364 * DAY_IN_SECONDS ), gmdate( 'Y-m-d' ), 'form_id' ) );
        ?>
        <div class="fgr-as-box" id="fgr-as-entries">
            <h2>Protokoll <span class="fgr-as-muted" style="font-size:13px;font-weight:400">– Einzeleinträge: blockierte <?php echo (int) $c['retention']; ?> Tage, durchgelassene <?php echo (int) $c['retention_passed']; ?> Tage (IP nach <?php echo (int) $c['retention']; ?> Tagen entfernt)<?php echo $c['store_full'] ? ', durchgelassene vollständig gespeichert' : ''; ?></span></h2>
            <?php if ( $tabs ) : ?>
                <nav class="nav-tab-wrapper" style="margin-bottom:12px">
                    <?php foreach ( [ 'passed' => 'Durchgelassen', 'blocked' => 'Blockiert' ] as $res => $label ) :
                        $tf = array_merge( $f, [ 'result' => $res ], 'passed' === $res ? [ 'rule' => '' ] : [] );
                        $n  = FGR_AS_Log::count_entries( $tf );
                        ?>
                        <a href="<?php echo esc_url( self::url( self::filter_args( $tf ) ) . '#fgr-as-entries' ); ?>" class="nav-tab<?php echo $res === $f['result'] ? ' nav-tab-active' : ''; ?>"><?php echo esc_html( $label ); ?> <span class="count">(<?php echo (int) $n; ?>)</span></a>
                    <?php endforeach; ?>
                </nav>
            <?php endif; ?>
            <form method="get" class="fgr-as-filters">
                <input type="hidden" name="page" value="<?php echo esc_attr( self::PAGE ); ?>">
                <input type="hidden" name="days" value="<?php echo (int) $f['days']; ?>">
                <?php if ( $tabs ) : ?>
                    <input type="hidden" name="result" value="<?php echo esc_attr( $f['result'] ); ?>">
                <?php else : ?>
                    <select name="result"><option value="">alle Ergebnisse</option><option value="passed" <?php selected( $f['result'], 'passed' ); ?>>durchgelassen</option><option value="blocked" <?php selected( $f['result'], 'blocked' ); ?>>blockiert</option></select>
                <?php endif; ?>
                <select name="verdict"><option value="">alle Bewertungen</option><option value="none" <?php selected( $f['verdict'], 'none' ); ?>>nicht bewertet</option><option value="spam" <?php selected( $f['verdict'], 'spam' ); ?>>Spam</option><option value="ham" <?php selected( $f['verdict'], 'ham' ); ?>>kein Spam</option></select>
                <select name="rule"<?php echo 'passed' === $f['result'] ? ' style="display:none"' : ''; ?>><option value="">alle Gründe</option><?php foreach ( FGR_AS_Log::RULES as $k => $l ) : ?><option value="<?php echo esc_attr( $k ); ?>" <?php selected( $f['rule'], $k ); ?>><?php echo esc_html( $k ); ?></option><?php endforeach; ?></select>
                <select name="form"><option value="0">alle Formulare</option><?php foreach ( $form_ids as $id ) : ?><option value="<?php echo (int) $id; ?>" <?php selected( $f['form'], (int) $id ); ?>><?php echo esc_html( FGR_AS_Log::form_title( (int) $id ) ); ?></option><?php endforeach; ?></select>
                <input type="search" name="q" value="<?php echo esc_attr( $f['q'] ); ?>" placeholder="Text suchen">
                <?php submit_button( 'Filtern', 'secondary', '', false ); ?>
                <a href="<?php echo esc_url( self::url( array_filter( [ 'days' => $f['days'], 'result' => $tabs ? $f['result'] : '' ] ) ) . '#fgr-as-entries' ); ?>" style="margin-left:6px">zurücksetzen</a>
                <a href="<?php echo esc_url( wp_nonce_url( self::url( $args + [ 'fgr_as_export' => 1 ] ), 'fgr_antispam_export' ) ); ?>" class="button" style="float:right">CSV exportieren (<?php echo (int) $count; ?>)</a>
            </form>

            <form method="post">
                <?php wp_nonce_field( 'fgr_antispam', 'fgr_as_nonce' ); ?>
                <input type="hidden" name="fgr_as_action" value="verdict">
                <?php foreach ( $args as $k => $v ) : ?><input type="hidden" name="<?php echo esc_attr( 'verdict' === $k ? 'verdict_filter' : $k ); ?>" value="<?php echo esc_attr( (string) $v ); ?>"><?php endforeach; ?>
                <p>
                    <button type="submit" name="verdict" value="spam" class="button">Markierte: Spam</button>
                    <button type="submit" name="verdict" value="ham" class="button">Markierte: kein Spam</button>
                    <button type="submit" name="verdict" value="reset" class="button">Bewertung zurücksetzen</button>
                    <span class="fgr-as-muted" style="margin-left:12px"><?php echo (int) $count; ?> Einträge<?php echo $pages > 1 ? ', Seite ' . (int) $page . ' von ' . (int) $pages : ''; ?></span>
                </p>
                <table class="widefat striped">
                    <thead><tr><td class="check-column"><input type="checkbox" onclick="document.querySelectorAll('.fgr-as-id').forEach(function(c){c.checked=this.checked}.bind(this))"></td><th style="width:115px">Zeit</th><th>Formular</th><th>Ergebnis</th><th>Bewertung</th><th>Auszug</th><th style="width:170px">Messwerte</th><th style="width:60px">IP</th></tr></thead>
                    <tbody>
                    <?php if ( ! $entries ) : ?><tr><td colspan="8" class="fgr-as-muted">Keine Einträge.</td></tr><?php endif; ?>
                    <?php foreach ( $entries as $e ) : ?>
                        <tr<?php echo 'passed' === $e['result'] && 'spam' === $e['verdict'] ? ' class="is-slipped"' : ''; ?>>
                            <th class="check-column"><input type="checkbox" class="fgr-as-id" name="ids[]" value="<?php echo (int) $e['id']; ?>"></th>
                            <td><?php echo esc_html( self::fmt( (int) strtotime( $e['created_at'] . ' UTC' ) ) ); ?></td>
                            <td><?php echo esc_html( FGR_AS_Log::form_title( (int) $e['form_id'] ) ); ?></td>
                            <td><span class="fgr-as-badge r-<?php echo esc_attr( $e['result'] ); ?>"><?php echo 'passed' === $e['result'] ? 'durchgelassen' : 'blockiert'; ?></span>
                                <?php if ( 'blocked' === $e['result'] ) : ?><br><span class="fgr-as-muted" style="font-size:12px" title="<?php echo esc_attr( FGR_AS_Log::RULES[ $e['rule'] ] ?? '' ); ?>"><?php echo esc_html( $e['rule'] ); ?></span><?php endif; ?></td>
                            <td><?php echo '' === $e['verdict'] ? '<span class="fgr-as-muted">–</span>' : '<span class="fgr-as-badge v-' . esc_attr( $e['verdict'] ) . '">' . esc_html( FGR_AS_Log::VERDICTS[ $e['verdict'] ] ?? '' ) . '</span>'; ?></td>
                            <td class="fgr-as-excerpt"><?php echo '' === $e['excerpt'] ? '<span class="fgr-as-muted">(kein Text)</span>' : esc_html( $e['excerpt'] ); ?>
                                <?php $full = FGR_AS_Log::fields_of( $e['fields'] ?? '' ); if ( $full ) : ?>
                                    <details style="margin-top:4px"><summary style="cursor:pointer;color:#2271b1">vollständige Anfrage</summary>
                                        <table class="fgr-as-full" style="margin-top:6px;border-collapse:collapse">
                                            <?php foreach ( $full as $k => $v ) : ?><tr><th style="text-align:left;padding:2px 10px 2px 0;font-weight:600;vertical-align:top;white-space:nowrap"><?php echo esc_html( $k ); ?></th><td style="padding:2px 0;white-space:pre-wrap"><?php echo esc_html( $v ); ?></td></tr><?php endforeach; ?>
                                        </table></details>
                                <?php endif; ?></td>
                            <td style="font-size:12px"><?php echo esc_html( FGR_AS_Log::signals_label( (string) $e['signals'] ) ); ?></td>
                            <td><?php echo '' === $e['ip_hash'] ? '<span class="fgr-as-muted" title="IP-Hash nach der Frist entfernt">–</span>' : '<code title="gleiche Zeichen = gleiche IP">' . esc_html( substr( $e['ip_hash'], 0, 6 ) ) . '</code>'; ?></td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            </form>
            <?php if ( $pages > 1 ) : ?>
                <p><?php for ( $i = 1; $i <= $pages; $i++ ) : ?>
                    <?php if ( $i === $page ) : ?><strong style="margin-right:8px"><?php echo (int) $i; ?></strong><?php else : ?><a style="margin-right:8px" href="<?php echo esc_url( self::url( $args + [ 'paged' => $i ] ) . '#fgr-as-entries' ); ?>"><?php echo (int) $i; ?></a><?php endif; ?>
                <?php endfor; ?></p>
            <?php endif; ?>
            <p class="description">Durchgelassene Einträge, die Spam sind, als „Spam“ markieren – sie zählen dann als durchgerutschter Spam und liefern Wortvorschläge. Blockierte Einträge, die echte Anfragen waren, als „kein Spam“ markieren (Fehlalarm) und die Regel oder Sperrliste prüfen.</p>
        </div>
        <?php
    }

    /** Filter der Wortvorschläge aus GET/POST */
    private static function sugg_filter( array $in ): array {
        return [
            'min'      => max( 1, (int) ( $in['s_min'] ?? 10 ) ),
            'q'        => sanitize_text_field( (string) ( $in['s_q'] ?? '' ) ),
            'type'     => in_array( $in['s_type'] ?? '', [ 'word', 'pair' ], true ) ? $in['s_type'] : 'all',
            'sort'     => in_array( $in['s_sort'] ?? '', [ 'recent', 'alpha' ], true ) ? $in['s_sort'] : 'hits',
            'limit'    => min( 500, max( 10, (int) ( $in['s_limit'] ?? 50 ) ) ),
            'hide_ham' => ! isset( $in['s_ham'] ) || '1' !== (string) $in['s_ham'],
            'ignored'  => ! empty( $in['s_ignored'] ),
        ];
    }

    /** Filter der Wortvorschläge als URL-Parameter (nur abweichende Werte) */
    private static function sugg_args( array $in ): array {
        $f   = self::sugg_filter( $in );
        $out = [];
        if ( 10 !== $f['min'] ) { $out['s_min'] = $f['min']; }
        if ( '' !== $f['q'] ) { $out['s_q'] = $f['q']; }
        if ( 'all' !== $f['type'] ) { $out['s_type'] = $f['type']; }
        if ( 'hits' !== $f['sort'] ) { $out['s_sort'] = $f['sort']; }
        if ( 50 !== $f['limit'] ) { $out['s_limit'] = $f['limit']; }
        if ( ! $f['hide_ham'] ) { $out['s_ham'] = 1; }
        if ( $f['ignored'] ) { $out['s_ignored'] = 1; }
        return $out;
    }

    private function render_suggestions(): void {
        $sf       = self::sugg_filter( wp_unslash( $_GET ) ); // phpcs:ignore WordPress.Security.NonceVerification
        $res      = FGR_AS_Log::suggestions( $sf );
        $days     = (int) ( $_GET['days'] ?? 30 ); // phpcs:ignore WordPress.Security.NonceVerification
        $host     = (string) wp_parse_url( home_url(), PHP_URL_HOST );
        ?>
        <div class="fgr-as-box" id="fgr-as-sugg">
            <h2>Wortvorschläge für die zentrale Liste</h2>
            <p class="description">Wörter und Wortpaare aus Spam dieser Seite (blockiert oder als Spam bewertet), gezählt über 12 Monate. Begriffe, die schon in der Sperrliste stehen, erscheinen nicht. Ausgewählte Wörter mit „kopieren“ in die Zwischenablage holen und auf fgr.design unter FGR Plugins → Antispam-Zentrale einfügen – es gibt bewusst keine Verbindung zwischen den Seiten. Die Liste sucht Wortteile, ein Begriff darf keine harmlosen Wörter treffen.</p>
            <form method="get" class="fgr-as-filters" action="<?php echo esc_url( admin_url( 'admin.php' ) ); ?>#fgr-as-sugg">
                <input type="hidden" name="page" value="<?php echo esc_attr( self::PAGE ); ?>">
                <input type="hidden" name="days" value="<?php echo (int) $days; ?>">
                <label>mindestens <input type="number" name="s_min" min="1" value="<?php echo (int) $sf['min']; ?>" class="small-text"> Treffer</label>
                <input type="search" name="s_q" value="<?php echo esc_attr( $sf['q'] ); ?>" placeholder="enthält …">
                <select name="s_type"><option value="all">Wörter und Wortpaare</option><option value="word" <?php selected( $sf['type'], 'word' ); ?>>nur Wörter</option><option value="pair" <?php selected( $sf['type'], 'pair' ); ?>>nur Wortpaare</option></select>
                <select name="s_sort"><option value="hits">häufigste zuerst</option><option value="recent" <?php selected( $sf['sort'], 'recent' ); ?>>zuletzt gesehen</option><option value="alpha" <?php selected( $sf['sort'], 'alpha' ); ?>>alphabetisch</option></select>
                <select name="s_limit"><?php foreach ( [ 25, 50, 100, 250, 500 ] as $l ) : ?><option value="<?php echo (int) $l; ?>" <?php selected( $sf['limit'], $l ); ?>><?php echo (int) $l; ?> anzeigen</option><?php endforeach; ?></select>
                <label><input type="checkbox" name="s_ham" value="1" <?php checked( ! $sf['hide_ham'] ); ?>> auch Wörter aus echten Anfragen</label>
                <label><input type="checkbox" name="s_ignored" value="1" <?php checked( $sf['ignored'] ); ?>> nur ausgeblendete</label>
                <?php submit_button( 'Filtern', 'secondary', '', false ); ?>
            </form>
            <?php if ( ! $res['rows'] ) : ?>
                <p class="fgr-as-muted"><?php echo $sf['ignored'] ? 'Keine ausgeblendeten Wörter mit diesen Filtern.' : 'Keine Wörter mit mindestens ' . (int) $sf['min'] . ' Treffern – Mindestanzahl senken oder mehr Spam protokollieren.'; ?></p>
            <?php else : ?>
                <form method="post">
                    <?php wp_nonce_field( 'fgr_antispam', 'fgr_as_nonce' ); ?>
                    <input type="hidden" name="days" value="<?php echo (int) $days; ?>">
                    <?php foreach ( self::sugg_args( wp_unslash( $_GET ) ) as $k => $v ) : // phpcs:ignore WordPress.Security.NonceVerification ?><input type="hidden" name="<?php echo esc_attr( $k ); ?>" value="<?php echo esc_attr( (string) $v ); ?>"><?php endforeach; ?>
                    <p>
                        <?php if ( ! $sf['ignored'] ) : ?>
                            <button type="button" class="button button-primary" id="fgr-as-copy" data-source="<?php echo esc_attr( $host ); ?>">Ausgewählte kopieren</button>
                            <button type="submit" name="fgr_as_action" value="ignore" class="button">Ausgewählte ausblenden</button>
                        <?php else : ?>
                            <button type="submit" name="fgr_as_action" value="unignore" class="button">Ausgewählte wieder einblenden</button>
                        <?php endif; ?>
                        <span class="fgr-as-muted" style="margin-left:12px"><?php echo (int) count( $res['rows'] ); ?> von <?php echo (int) $res['total']; ?> angezeigt</span>
                    </p>
                    <table class="widefat striped" style="max-width:900px">
                        <thead><tr><td class="check-column"><input type="checkbox" onclick="document.querySelectorAll('.fgr-as-term').forEach(function(c){c.checked=this.checked}.bind(this))"></td><th>Wort / Wortpaar</th><th style="text-align:right">Treffer</th><th>zuletzt</th><th>Hinweis</th></tr></thead>
                        <tbody>
                        <?php foreach ( $res['rows'] as $r ) : ?>
                            <tr>
                                <th class="check-column"><input type="checkbox" class="fgr-as-term" name="terms[]" value="<?php echo esc_attr( $r['term'] ); ?>" data-hits="<?php echo (int) $r['hits']; ?>"></th>
                                <td><code><?php echo esc_html( $r['term'] ); ?></code></td>
                                <td style="text-align:right"><strong><?php echo (int) $r['hits']; ?></strong></td>
                                <td><?php echo esc_html( wp_date( 'd.m.Y', (int) strtotime( $r['last_seen'] . ' 12:00 UTC' ) ) ); ?></td>
                                <td style="font-size:12px">
                                    <?php if ( $r['ham'] ) : ?><span class="fgr-as-warn">auch in <?php echo (int) $r['ham']; ?> echten Anfrage(n)</span><?php endif; ?>
                                    <?php if ( ( function_exists( 'mb_strlen' ) ? mb_strlen( $r['term'] ) : strlen( $r['term'] ) ) < 5 ) : ?><span class="fgr-as-warn">kurz – trifft leicht harmlose Wörter</span><?php endif; ?>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                        </tbody>
                    </table>
                </form>
                <div id="fgr-as-copied" style="display:none;margin-top:12px">
                    <p class="fgr-as-ok" id="fgr-as-copied-msg"></p>
                    <textarea readonly rows="6" class="large-text code" onclick="this.select()"></textarea>
                </div>
                <script>
                ( function () {
                    var btn = document.getElementById( 'fgr-as-copy' );
                    if ( ! btn ) { return; }
                    btn.addEventListener( 'click', function () {
                        var lines = [];
                        document.querySelectorAll( '.fgr-as-term:checked' ).forEach( function ( c ) {
                            lines.push( c.value + '\t' + c.getAttribute( 'data-hits' ) );
                        } );
                        var box = document.getElementById( 'fgr-as-copied' ), area = box.querySelector( 'textarea' ), msg = document.getElementById( 'fgr-as-copied-msg' );
                        if ( ! lines.length ) {
                            box.style.display = 'block'; msg.className = 'fgr-as-warn'; msg.textContent = 'Keine Wörter ausgewählt.'; area.value = '';
                            return;
                        }
                        // erste Zeile: Seite, damit die Zentrale die Treffer zuordnen kann
                        var text = '# Seite: ' + btn.getAttribute( 'data-source' ) + '\n' + lines.join( '\n' );
                        area.value = text;
                        box.style.display = 'block';
                        msg.className = 'fgr-as-muted';
                        msg.textContent = lines.length + ' Wort/Wörter – Text unten markieren und kopieren, falls die Zwischenablage nicht reagiert. Auf fgr.design unter FGR Plugins → Antispam-Zentrale einfügen.';
                        var done = function ( ok ) {
                            msg.className = ok ? 'fgr-as-ok' : 'fgr-as-muted';
                            msg.textContent = ( ok ? '✓ ' + lines.length + ' Wort/Wörter in die Zwischenablage kopiert. ' : 'Bitte den Text unten markieren und kopieren. ' ) + 'Auf fgr.design unter FGR Plugins → Antispam-Zentrale einfügen.';
                        };
                        if ( navigator.clipboard && window.isSecureContext ) {
                            navigator.clipboard.writeText( text ).then( function () { done( true ); }, function () { area.select(); done( false ); } );
                        } else {
                            area.select();
                            done( document.execCommand && document.execCommand( 'copy' ) );
                        }
                    } );
                } )();
                </script>
            <?php endif; ?>
        </div>
        <?php
    }

    // ── Einstellungen ────────────────────────────────────────────────────────

    private function render_settings(): void {
        $c       = FGR_AS_Config::all();
        $central = FGR_AS_Blocklist::central();
        $lock    = function ( string $key ): string {
            return FGR_AS_Config::locked( $key ) ? ' disabled title="festgelegt in der wp-config.php (' . esc_attr( FGR_AS_Config::constant( $key ) ) . ')"' : '';
        };
        $logging = array_filter( [ $c['reporting'] ? 'blockierte' : '', $c['log_passed'] ? 'durchgelassene' : '' ] );
        ?>
        <p>Schützt die Contact-Form-7-Formulare und auf Wunsch Kommentare, Registrierungen, die WooCommerce-Kasse und GiveWP-Spendenformulare dieser Seite vor Spam und Missbrauch, komplett auf diesem Server, ohne externe Dienste. Diese Seite sehen nur Administratoren mit einer @fgr.design-Adresse.</p>

        <div class="fgr-as-box">
            <h2>Status</h2>
            <p><?php echo defined( 'WPCF7_VERSION' ) ? '<span class="fgr-as-ok">✓ Contact Form 7 ' . esc_html( WPCF7_VERSION ) . ' aktiv</span>' : '<span class="fgr-as-warn">✗ Contact Form 7 ist nicht aktiv – die Formularprüfung ruht. Die zentrale Liste gilt trotzdem für Kommentare.</span>'; ?>
                · Schutz <?php echo $c['enabled'] ? '<span class="fgr-as-ok">an</span>' : '<span class="fgr-as-warn">aus</span>'; ?>
                · Protokoll <?php echo $logging ? '<span class="fgr-as-ok">an</span> (' . esc_html( implode( ' + ', $logging ) ) . ( $c['store_full'] && $c['log_passed'] ? ', vollständig' : '' ) . ')' : '<span class="fgr-as-muted">aus</span>'; ?></p>
            <p>Zentrale Liste: <?php if ( ! $c['central'] ) : ?><span class="fgr-as-muted">ausgeschaltet</span><?php else : ?><strong><?php echo count( $central['terms'] ); ?> Begriffe</strong>, zuletzt geladen <?php echo esc_html( self::fmt( (int) $central['fetched'] ) ); ?><?php endif; ?>
                <?php if ( $c['central'] && '' !== $central['error'] ) : ?><br><span class="fgr-as-warn">Letzter Abruf (<?php echo esc_html( self::fmt( (int) $central['checked'] ) ); ?>) fehlgeschlagen: <?php echo esc_html( rtrim( $central['error'], '.' ) ); ?>. Es gilt die zuletzt geladene Liste.</span><?php endif; ?></p>
            <p>Kommentare: <?php
                if ( ! $c['comments'] ) {
                    echo '<span class="fgr-as-muted">nicht geprüft</span>' . ( '1' === (string) get_option( 'default_comment_status' ) || 'open' === get_option( 'default_comment_status' ) ? ' <span class="description">(Kommentare sind auf dieser Seite für neue Beiträge offen – Prüfung unten einschalten?)</span>' : '' );
                } else {
                    echo '<span class="fgr-as-ok">werden geprüft</span>' . ( $c['comment_reviews'] ? ' (mit Produktbewertungen)' : '' ) . ' · Treffer im Inhalt: ' . ( 'reject' === $c['comment_action'] ? 'abweisen' : 'Spam-Ordner' );
                    $sample = FGR_AS_Comments::sample_post();
                    echo '<br>Kommentarformular: ' . ( $sample ? '<span id="fgr-as-cselftest" class="fgr-as-muted" data-url="' . esc_url( get_permalink( $sample ) ) . '">wird geprüft …</span>' : '<span class="fgr-as-muted">kein veröffentlichter Beitrag mit offenen Kommentaren zum Prüfen</span>' );
                }
            ?></p>
            <p>Registrierung: <?php
                $reg_forms = FGR_AS_Woo::registration_forms();
                if ( ! $c['registration'] ) {
                    echo '<span class="fgr-as-muted">nicht geprüft</span>' . ( $reg_forms ? ' <span class="description">(offen: ' . esc_html( implode( ', ', array_keys( $reg_forms ) ) ) . ' – Prüfung unten einschalten?)</span>' : '' );
                } else {
                    echo '<span class="fgr-as-ok">wird geprüft</span>' . ( $c['disposable'] ? ' · Wegwerf-Adressen gesperrt' : '' ) . ' · ' . ( $c['register_limit'] ? 'höchstens ' . (int) $c['register_limit'] . ' Konten pro IP und Stunde' : 'ohne Mengengrenze' );
                    if ( ! $reg_forms ) {
                        echo '<br><span class="fgr-as-muted">Auf dieser Seite ist keine Registrierung offen (WooCommerce „Mein Konto“ und WordPress-Registrierung aus).</span>';
                    }
                    foreach ( $reg_forms as $label => $url ) {
                        echo '<br>' . esc_html( $label ) . ': <span class="fgr-as-rselftest fgr-as-muted" data-url="' . esc_url( $url ) . '">wird geprüft …</span>';
                    }
                }
            ?></p>
            <p>WooCommerce-Kasse: <?php
                if ( ! class_exists( 'WooCommerce' ) ) {
                    echo '<span class="fgr-as-muted">WooCommerce ist nicht aktiv</span>';
                } elseif ( ! $c['wc_checkout'] ) {
                    echo '<span class="fgr-as-muted">nicht geschützt</span>';
                } else {
                    $limits = array_filter( [
                        $c['checkout_attempts'] ? 'höchstens ' . (int) $c['checkout_attempts'] . ' Bestellversuche' : '',
                        $c['checkout_failed'] ? 'höchstens ' . (int) $c['checkout_failed'] . ' fehlgeschlagene Zahlungen' : '',
                    ] );
                    echo $limits ? '<span class="fgr-as-ok">geschützt</span> · ' . esc_html( implode( ' und ', $limits ) ) . ' pro IP und Stunde' : '<span class="fgr-as-warn">eingeschaltet, aber beide Grenzen stehen auf 0</span>';
                }
            ?></p>
            <?php if ( FGR_AS_Give::available() || $c['givewp'] ) : ?>
            <p>Spendenformulare: <?php
                if ( ! FGR_AS_Give::available() ) {
                    echo '<span class="fgr-as-warn">eingeschaltet, aber GiveWP ist nicht aktiv</span>';
                } else {
                    $give_forms = FGR_AS_Give::form_counts();
                    if ( ! $c['givewp'] ) {
                        echo '<span class="fgr-as-muted">nicht geprüft</span> <span class="description">(GiveWP ist aktiv – Prüfung unten einschalten?)</span>';
                    } else {
                        $give_rules = array_filter( [
                            $c['block_ua'] ? 'Browserkennung' : '',
                            $c['givewp_min_seconds'] ? 'mindestens ' . (int) $c['givewp_min_seconds'] . ' Sekunden' : '',
                        ] );
                        echo $give_rules ? '<span class="fgr-as-ok">werden geprüft</span> · ' . esc_html( implode( ' und ', $give_rules ) ) : '<span class="fgr-as-warn">eingeschaltet, aber Browserkennung und Mindestzeit sind aus</span>';
                        if ( $give_forms['v3'] && ! FGR_AS_Give::v3_supported() ) {
                            echo '<br><span class="fgr-as-warn">✗ ' . (int) $give_forms['v3'] . ' Formular(e) aus dem Visual Form Builder sind NICHT geschützt – dafür ist GiveWP ab ' . esc_html( FGR_AS_Give::V3_MIN ) . ' nötig (installiert: ' . esc_html( GIVE_VERSION ) . ').</span>';
                        }
                    }
                    echo '<br><span class="description">veröffentlicht: ' . (int) $give_forms['classic'] . ' klassische(s) Formular(e), ' . (int) $give_forms['v3'] . ' aus dem Visual Form Builder</span>';
                }
            ?></p>
            <?php endif; ?>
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
                <tr><th>Links</th><td>höchstens <input type="number" name="max_links" min="0" value="<?php echo (int) $c['max_links']; ?>" class="small-text"<?php echo $lock( 'max_links' ); ?>> Link(s) in der Nachricht <span class="description">(0 = keine Links erlaubt, z. B. für Reservierungsformulare; gilt für alle Formulare der Seite)</span></td></tr>
                <tr><th>Zeichensätze</th><td><label><input type="checkbox" name="block_scripts" value="1" <?php checked( $c['block_scripts'] ); echo $lock( 'block_scripts' ); ?>> kyrillische und chinesische Zeichen sperren</label></td></tr>
                <tr><th>HTML</th><td><label><input type="checkbox" name="block_html" value="1" <?php checked( $c['block_html'] ); echo $lock( 'block_html' ); ?>> Nachrichten mit HTML oder BBCode sperren</label>
                    <p class="description">HTML-Tags wie <code>&lt;a href=…&gt;</code>, <code>&lt;img&gt;</code>, <code>&lt;script&gt;</code> oder BBCode wie <code>[url=…]</code> in einem beliebigen Feld. Zeichen wie „&lt;3“ oder „a &lt; b“ zählen nicht.</p></td></tr>
                <tr><th>Buchstabensalat</th><td><label><input type="checkbox" name="block_gibberish" value="1" <?php checked( $c['block_gibberish'] ); echo $lock( 'block_gibberish' ); ?>> zufällige Buchstabenfolgen sperren</label>
                    <p class="description">Nur wenn mindestens zwei Textfelder aus je einem einzigen Wort wie <code>tPFBnMZQlNvTedfwhpI</code> bestehen (ab 12 Buchstaben, mehrfach wechselnde Groß- und Kleinschreibung).</p></td></tr>
                <tr><th>Browserkennung</th><td><label><input type="checkbox" name="block_ua" value="1" <?php checked( $c['block_ua'] ); echo $lock( 'block_ua' ); ?>> Einsendungen ohne oder mit defekter Browserkennung sperren</label>
                    <p class="description">Echte Browser schicken immer eine Kennung und setzen sie nie in Anführungszeichen, manche Bots schon. Die Kennung wird nur geprüft, nicht gespeichert.</p></td></tr>
                <tr><th>Mindestlänge</th><td><input type="number" name="min_length" min="0" value="<?php echo (int) $c['min_length']; ?>" class="small-text"<?php echo $lock( 'min_length' ); ?>> Zeichen in der Nachricht <span class="description">(0 = aus; eine leere Nachricht blockt nicht)</span></td></tr>
                <tr><th>Zeitprüfung</th><td>frühestens nach <input type="number" name="min_seconds" min="0" value="<?php echo (int) $c['min_seconds']; ?>" class="small-text"<?php echo $lock( 'min_seconds' ); ?>> Sekunden absenden <span class="description">(0 = aus)</span>
                    <p class="description">Ohne gültigen Zeitstempel (Formular nicht geladen, z. B. ein Bot sendet direkt) wird die Einsendung ebenfalls abgelehnt.</p></td></tr>
                <tr><th>Honeypot</th><td><label><input type="checkbox" name="honeypot" value="1" <?php checked( $c['honeypot'] ); echo $lock( 'honeypot' ); ?>> unsichtbares Feld in jedes Formular einfügen</label>
                    <p class="description">Ausschalten, wenn auf dieser Seite schon ein anderes Honeypot-Plugin läuft.</p></td></tr>
                <tr><th>Name- und Nachrichtenfelder</th><td>
                    <p class="description" style="margin-top:0">Drei Prüfungen gelten nur für bestimmte Felder: <strong>Mindestlänge</strong> und <strong>höchstens … Links</strong> nur für die Nachricht (sonst wären „PLZ 50968“ oder ein Link im Feld „Ihre Website“ schon Spam), <strong>Internetadresse</strong> nur im Namen (im Feld „Website“ ist sie normal). Aus der Nachricht stammt auch der Auszug im Protokoll. Alle anderen Prüfungen laufen über alle Felder.</p>
                    <table class="fgr-as-fieldcfg" style="margin:8px 0">
                        <tr><td style="padding:4px 10px 4px 0"><strong>Name</strong></td>
                            <td style="padding:4px 10px 4px 0"><input type="text" name="name_fields" value="<?php echo esc_attr( $c['name_fields'] ); ?>" class="regular-text code" placeholder="automatisch: Textfelder mit „name“"<?php echo $lock( 'name_fields' ); ?>></td>
                            <td style="padding:4px 0">ausnehmen <input type="text" name="name_exclude" value="<?php echo esc_attr( $c['name_exclude'] ); ?>" class="regular-text code" placeholder="z. B. dateiname"<?php echo $lock( 'name_exclude' ); ?>></td></tr>
                        <tr><td style="padding:4px 10px 4px 0"><strong>Nachricht</strong></td>
                            <td style="padding:4px 10px 4px 0"><input type="text" name="message_fields" value="<?php echo esc_attr( $c['message_fields'] ); ?>" class="regular-text code" placeholder="automatisch: alle [textarea]-Felder"<?php echo $lock( 'message_fields' ); ?>></td>
                            <td style="padding:4px 0">ausnehmen <input type="text" name="message_exclude" value="<?php echo esc_attr( $c['message_exclude'] ); ?>" class="regular-text code" placeholder="z. B. kuendigungsgrund"<?php echo $lock( 'message_exclude' ); ?>></td></tr>
                    </table>
                    <p class="description">Normalerweise <strong>leer lassen</strong> – dann erkennt das Plugin die Felder selbst. Feldnamen mit Komma trennen; der Feldname ist das Wort am Ende des Formular-Tags: <code>[textarea anfrage]</code> → <code>anfrage</code>.<br>
                        <strong>Ausnehmen</strong>, wenn ein großes Textfeld auch kurze, gültige Antworten bekommt (z. B. „Kündigungsgrund: Umzug“ – sonst blockiert die Mindestlänge). Eine <strong>feste Liste</strong> statt der Automatik nur, wenn ein Feld nicht erkannt wird.</p>
                    <?php $detect = self::detected_fields(); if ( $detect ) : ?>
                        <table class="widefat striped" style="max-width:900px;margin-top:8px"><thead><tr><th>Formular</th><th>gilt als Name</th><th>gilt als Nachricht</th><th>übrige Felder</th></tr></thead><tbody>
                            <?php foreach ( $detect as $d ) : ?>
                                <tr><td><?php echo esc_html( $d['title'] ); ?></td>
                                    <td><code><?php echo esc_html( implode( ', ', $d['names'] ) ?: '–' ); ?></code></td>
                                    <td><code><?php echo esc_html( implode( ', ', $d['messages'] ) ?: '–' ); ?></code></td>
                                    <td style="font-size:12px;color:#646970"><?php echo esc_html( implode( ', ', $d['other'] ) ?: '–' ); ?></td></tr>
                            <?php endforeach; ?>
                        </tbody></table>
                        <p class="description">So werden die Formulare dieser Seite mit den gespeicherten Einstellungen geprüft. Fehlt in einem Formular ein Name- oder Nachrichtenfeld, entfällt dort nur die jeweilige Prüfung.</p>
                    <?php endif; ?></td></tr>
                <tr><th><label for="fgr-as-msg">Hinweis bei Ablehnung</label></th><td><textarea id="fgr-as-msg" name="message" rows="2" class="large-text"<?php echo $lock( 'message' ); ?> placeholder="leer = Spam-Meldung des Formulars"><?php echo esc_textarea( $c['message'] ); ?></textarea>
                    <p class="description">Sollte einen anderen Kontaktweg nennen, z. B. „Ihre Nachricht konnte nicht gesendet werden. Bitte schreiben Sie uns an info@… oder rufen Sie an.“</p></td></tr>
                <tr><th>Protokoll</th><td>
                    <p style="margin-top:0"><label><input type="checkbox" name="reporting" value="1" <?php checked( $c['reporting'] ); echo $lock( 'reporting' ); ?>> <strong>blockierte Einsendungen</strong> protokollieren</label>
                        – <input type="number" name="retention" min="1" max="30" value="<?php echo (int) $c['retention']; ?>" class="small-text"<?php echo $lock( 'retention' ); ?>> Tage aufbewahren (1–30)</p>
                    <p><label><input type="checkbox" name="log_passed" value="1" <?php checked( $c['log_passed'] ); echo $lock( 'log_passed' ); ?>> <strong>durchgelassene Einsendungen</strong> protokollieren</label>
                        – <input type="number" name="retention_passed" min="1" max="730" value="<?php echo (int) $c['retention_passed']; ?>" class="small-text"<?php echo $lock( 'retention_passed' ); ?>> Tage aufbewahren (1–730)</p>
                    <p style="margin-left:24px"><label><input type="checkbox" name="store_full" value="1" <?php checked( $c['store_full'] ); echo $lock( 'store_full' ); ?>> <strong>vollständige Anfragen speichern</strong> (alle Formularfelder – ersetzt Flamingo)</label></p>
                    <p class="description">Blockierte Einträge: Zeit, Formular, Grund, IP nur als Hash, Messwerte und höchstens 200 Zeichen Text ohne E-Mail-Adressen und Telefonnummern. Durchgelassene Einträge: dasselbe, ohne Namen oder andere Felder – mit „vollständige Anfragen speichern“ zusätzlich alle Felder wie in der Anfrage (Name, E-Mail, Telefon, Nachricht …), ansehbar im Protokoll und im CSV-Export. Bei durchgelassenen Einträgen wird der IP-Hash nach der Frist der blockierten (<?php echo (int) $c['retention']; ?> Tage) entfernt. Ohne Haken wird nichts gespeichert. Die Zahlen im Überblick zählen dauerhaft (ohne Personenbezug).</p>
                    <p class="description"><strong>Durchgelassene Einsendungen sind echte Anfragen</strong>, vollständig gespeichert mit allen Kontaktdaten: vor dem Einschalten mit dem Datenschutzbeauftragten abstimmen und die Datenschutzerklärung anpassen (Textbaustein unten). Ältere Einträge werden täglich automatisch gelöscht.</p></td></tr>
                <tr><th>Kommentare</th><td>
                    <p style="margin-top:0"><label><input type="checkbox" name="comments" value="1" <?php checked( $c['comments'] ); echo $lock( 'comments' ); ?>> <strong>Blog-Kommentare prüfen</strong></label>
                        &nbsp; <label><input type="checkbox" name="comment_reviews" value="1" <?php checked( $c['comment_reviews'] ); echo $lock( 'comment_reviews' ); ?>> auch WooCommerce-Produktbewertungen</label></p>
                    <p>höchstens <input type="number" name="comment_max_links" min="0" value="<?php echo (int) $c['comment_max_links']; ?>" class="small-text"<?php echo $lock( 'comment_max_links' ); ?>> Link(s) im Kommentar <span class="description">(das Feld „Website“ zählt nicht)</span>
                        &nbsp; Mindestlänge <input type="number" name="comment_min_length" min="0" value="<?php echo (int) $c['comment_min_length']; ?>" class="small-text"<?php echo $lock( 'comment_min_length' ); ?>> Zeichen <span class="description">(0 = aus)</span></p>
                    <p>Treffer im Inhalt (Links, HTML, Zeichensatz, Sperrliste, Adresse im Namen):
                        <select name="comment_action"<?php echo $lock( 'comment_action' ); ?>>
                            <option value="spam" <?php selected( $c['comment_action'], 'spam' ); ?>>in den Spam-Ordner legen</option>
                            <option value="reject" <?php selected( $c['comment_action'], 'reject' ); ?>>abweisen</option>
                        </select></p>
                    <p><label><input type="checkbox" name="block_pings" value="1" <?php checked( $c['block_pings'] ); echo $lock( 'block_pings' ); ?>> Pingbacks und Trackbacks ablehnen</label></p>
                    <p class="description">Es gelten Zeitprüfung, Honeypot, Zeichensätze, Sperrliste und „Hinweis bei Ablehnung“ von oben. HTML zählt bei Kommentaren nur mit Links, Bildern oder Skripten (<code>&lt;b&gt;</code> oder <code>&lt;em&gt;</code> sind erlaubt). Bot-Merkmale (Honeypot, kein Zeitstempel, zu schnell) werden immer abgewiesen. Im <strong>Spam-Ordner</strong> (Kommentare → Spam) lassen sich Fehlalarme wiederherstellen. Eingeloggte Benutzer werden nicht geprüft.<br>
                        Nach dem Einschalten den Status oben prüfen: Gibt das Theme das Kommentarformular nicht über <code>comment_form()</code> aus (z. B. wpDiscuz), fehlen die versteckten Felder und jeder Kommentar würde abgewiesen – dann Zeitprüfung auf 0 stellen oder die Prüfung hier aus lassen.</p></td></tr>
                <tr><th>Registrierung</th><td>
                    <p style="margin-top:0"><label><input type="checkbox" name="registration" value="1" <?php checked( $c['registration'] ); echo $lock( 'registration' ); ?>> <strong>Registrierung neuer Konten prüfen</strong></label> <span class="description">(WooCommerce „Mein Konto“ und WordPress-Registrierung)</span></p>
                    <p><label><input type="checkbox" name="disposable" value="1" <?php checked( $c['disposable'] ); echo $lock( 'disposable' ); ?>> Wegwerf-E-Mail-Adressen ablehnen</label> <span class="description">(z. B. mailinator.com, 10minutemail.com, trashmail.de)</span></p>
                    <p>höchstens <input type="number" name="register_limit" min="0" max="99" value="<?php echo (int) $c['register_limit']; ?>" class="small-text"<?php echo $lock( 'register_limit' ); ?>> neue Konten pro IP-Adresse und Stunde <span class="description">(0 = unbegrenzt)</span></p>
                    <p class="description">Es gelten Zeitprüfung, Honeypot und „Hinweis bei Ablehnung“ von oben, dazu „Adresse im Namen“, falls das Formular Vor- und Nachname abfragt. Keine Sperrliste und keine Zeichensatzprüfung, dafür sind E-Mail-Adresse und Benutzername zu kurz. Kundenkonten, die beim Bestellen an der Kasse angelegt werden, prüft diese Einstellung nicht.<br>
                        Nach dem Einschalten den Status oben prüfen: Gibt ein Seitenbaukasten oder Plugin das Registrierungsformular ohne die Aktion <code>woocommerce_register_form</code> bzw. <code>register_form</code> aus, fehlen die versteckten Felder und jede Registrierung würde abgewiesen.</p></td></tr>
                <tr><th>WooCommerce-Kasse</th><td>
                    <?php if ( ! class_exists( 'WooCommerce' ) ) : ?><p class="description" style="margin-top:0">WooCommerce ist auf dieser Seite nicht aktiv – die Einstellung wirkt erst, wenn es aktiviert wird.</p><?php endif; ?>
                    <p style="margin-top:0"><label><input type="checkbox" name="wc_checkout" value="1" <?php checked( $c['wc_checkout'] ); echo $lock( 'wc_checkout' ); ?>> <strong>Kasse vor Kartentests schützen</strong></label></p>
                    <p>höchstens <input type="number" name="checkout_attempts" min="0" max="99" value="<?php echo (int) $c['checkout_attempts']; ?>" class="small-text"<?php echo $lock( 'checkout_attempts' ); ?>> Bestellversuche und
                        höchstens <input type="number" name="checkout_failed" min="0" max="99" value="<?php echo (int) $c['checkout_failed']; ?>" class="small-text"<?php echo $lock( 'checkout_failed' ); ?>> fehlgeschlagene Zahlungen pro IP-Adresse und Stunde <span class="description">(0 = unbegrenzt)</span></p>
                    <p class="description">Bei einem <strong>Kartentest</strong> probieren Bots gestohlene Kreditkarten mit vielen kleinen Bestellungen aus. Der Shop zahlt dafür Gebühren, und der Zahlungsanbieter kann das Konto sperren. Hier wird deshalb nur gezählt: Bestellversuche (klassische Kasse und Block-Checkout) und Bestellungen mit Status „Fehlgeschlagen“. Ist eine Grenze erreicht, lehnt die Kasse von dieser IP-Adresse eine Stunde lang neue Versuche mit einem Hinweis ab. Keine versteckten Felder und keine Inhaltsprüfung, damit Express-Zahlungen (Apple Pay, PayPal-Buttons) und Checkout-Plugins weiter funktionieren. Administratoren und Shop-Manager werden nie gebremst.<br>
                        Wurde ein echter Kunde gesperrt: <code>wp fgr-spam unblock &lt;IP-Adresse&gt;</code> oder eine Stunde warten. Liegt die Seite hinter einem Proxy oder CDN (z. B. Cloudflare), sehen alle Besucher gleich aus – dann nicht einschalten oder die echte IP über den Filter <code>fgr_antispam_client_ip</code> liefern.</p></td></tr>
                <tr><th>GiveWP-Spenden</th><td>
                    <?php if ( ! FGR_AS_Give::available() ) : ?><p class="description" style="margin-top:0">GiveWP ist auf dieser Seite nicht aktiv – die Einstellung wirkt erst, wenn es aktiviert wird.</p><?php endif; ?>
                    <p style="margin-top:0"><label><input type="checkbox" name="givewp" value="1" <?php checked( $c['givewp'] ); echo $lock( 'givewp' ); ?>> <strong>GiveWP-Spendenformulare prüfen</strong></label></p>
                    <p>frühestens nach <input type="number" name="givewp_min_seconds" min="0" max="60" value="<?php echo (int) $c['givewp_min_seconds']; ?>" class="small-text"<?php echo $lock( 'givewp_min_seconds' ); ?>> Sekunden absenden <span class="description">(0 = aus, höchstens 60)</span></p>
                    <p class="description">Gegen Bots, die das Formular mit dem voreingestellten Betrag abschicken und offene Spenden hinterlassen. Geprüft werden nur die <strong>Browserkennung</strong> (Schalter oben) und die <strong>Mindestzeit</strong>. Im Zweifel geht die Spende durch: Fehlt der Zeitstempel (z. B. ohne JavaScript), wird nicht gesperrt. Wer zu schnell war, wird gebeten, kurz zu warten und noch einmal zu klicken. Keine Inhaltsprüfung, keine Sperrliste, keine Sperre nach IP-Adresse.<br>
                        Gilt für klassische Formulare und für Formulare aus dem Visual Form Builder (ab GiveWP <?php echo esc_html( FGR_AS_Give::V3_MIN ); ?>). Im Protokoll stehen abgelehnte Versuche als „Spendenformulare“, ohne Namen, E-Mail-Adresse oder Betrag.</p></td></tr>
            </table>
            <?php submit_button( 'Einstellungen speichern' ); ?>
        </form>

        <?php $this->render_test(); ?>

        <div class="fgr-as-box">
            <h2>Textbaustein für die Datenschutzerklärung</h2>
            <p class="description">Vorschlag passend zu den aktuellen Einstellungen, keine Rechtsberatung – die endgültige Fassung prüft der Datenschutzbeauftragte.</p>
            <textarea readonly rows="8" class="large-text" onclick="this.select()"><?php echo esc_textarea( self::privacy_text( $c ) ); ?></textarea>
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

            // Kommentarformular: stehen die versteckten Felder im HTML eines Beitrags?
            var need = <?php echo wp_json_encode( array_values( array_filter( [ $c['min_seconds'] > 0 ? FGR_AS_Rules::F_TIME : '', $c['honeypot'] ? FGR_AS_Rules::F_HONEY : '' ] ) ) ); ?>;
            var cout = document.getElementById( 'fgr-as-cselftest' );
            if ( cout ) {
                fetch( cout.getAttribute( 'data-url' ), { credentials: 'same-origin', cache: 'no-store' } )
                    .then( function ( r ) { if ( ! r.ok ) { throw new Error( 'HTTP ' + r.status ); } return r.text(); } )
                    .then( function ( html ) {
                        if ( ! /<form[^>]+(id="commentform"|class="[^"]*comment-form)/i.test( html ) ) {
                            cout.textContent = '? kein Standard-Kommentarformular gefunden (anderes Kommentar-Plugin?) – mit Zeitprüfung würden Kommentare abgewiesen';
                            cout.className = 'fgr-as-warn';
                            return;
                        }
                        var missing = need.filter( function ( n ) { return html.indexOf( 'name="' + n + '"' ) < 0; } );
                        cout.textContent = missing.length ? '✗ versteckte Felder fehlen (' + missing.join( ', ' ) + ') – Kommentare würden abgewiesen. Zeitprüfung auf 0 stellen oder Kommentarprüfung ausschalten.' : '✓ versteckte Felder vorhanden';
                        cout.className = missing.length ? 'fgr-as-warn' : 'fgr-as-ok';
                    } )
                    .catch( function ( e ) { cout.textContent = 'konnte nicht geprüft werden (' + e.message + ')'; } );
            }

            // Registrierungsformulare: als Besucher (ohne Anmeldung) laden und die versteckten Felder suchen
            document.querySelectorAll( '.fgr-as-rselftest' ).forEach( function ( rout ) {
                fetch( rout.getAttribute( 'data-url' ), { credentials: 'omit', cache: 'no-store' } )
                    .then( function ( r ) { if ( ! r.ok ) { throw new Error( 'HTTP ' + r.status ); } return r.text(); } )
                    .then( function ( html ) {
                        if ( ! /<form[^>]+(id="registerform"|class="[^"]*woocommerce-form-register)/i.test( html ) ) {
                            rout.textContent = '? kein Registrierungsformular gefunden (Seitenbaukasten, Passwortschutz oder Wartungsmodus?) – bitte von Hand testen';
                            rout.className = 'fgr-as-rselftest fgr-as-warn';
                            return;
                        }
                        var missing = need.filter( function ( n ) { return html.indexOf( 'name="' + n + '"' ) < 0; } );
                        rout.textContent = missing.length ? '✗ versteckte Felder fehlen (' + missing.join( ', ' ) + ') – Registrierungen würden abgewiesen. Zeitprüfung auf 0 stellen oder Registrierungsprüfung ausschalten.' : '✓ versteckte Felder vorhanden';
                        rout.className = 'fgr-as-rselftest ' + ( missing.length ? 'fgr-as-warn' : 'fgr-as-ok' );
                    } )
                    .catch( function ( e ) { rout.textContent = 'konnte nicht geprüft werden (' + e.message + ')'; } );
            } );
        } )();
        </script>
        <?php
    }

    private static function privacy_text( array $c ): string {
        $where = array_filter( [ 'in Kontaktformularen', $c['comments'] ? 'in Kommentaren' : '', $c['registration'] ? 'bei der Registrierung' : '', $c['wc_checkout'] ? 'im Bestellprozess' : '', $c['givewp'] ? 'in Spendenformularen' : '' ] );
        $last  = array_pop( $where );
        $text  = 'Schutz vor Spam' . ( $where ? ' ' . implode( ', ', $where ) . ' und ' : ' ' ) . $last . "\nZum Schutz vor missbräuchlicher Nutzung unserer Kontaktformulare (Spam) prüfen wir eingehende Nachrichten automatisiert auf typische Spam-Merkmale, z. B. Links, HTML, bestimmte Begriffe, die Ausfüllzeit und ein für Menschen unsichtbares Prüffeld. Die Prüfung findet ausschließlich auf unserem eigenen Server statt; es werden keine Daten an Dritte übermittelt.";
        if ( $c['comments'] ) {
            $text .= ' Dasselbe gilt für Kommentare; als Spam erkannte Kommentare werden abgewiesen oder als Spam markiert und nicht veröffentlicht.';
        }
        if ( $c['registration'] ) {
            $text .= ' Bei der Registrierung eines Kundenkontos prüfen wir ebenfalls die Ausfüllzeit und das unsichtbare Prüffeld' . ( $c['disposable'] ? ', lehnen Adressen bekannter Wegwerf-E-Mail-Dienste ab' : '' ) . ( $c['register_limit'] ? ' und begrenzen die Zahl neuer Konten je IP-Adresse' : '' ) . '.';
        }
        if ( $c['wc_checkout'] && class_exists( 'WooCommerce' ) ) {
            $text .= ' Zum Schutz vor Missbrauch der Bezahlfunktion (Ausprobieren gestohlener Zahlungsdaten) zählen wir Bestellversuche und fehlgeschlagene Zahlungen je IP-Adresse. Dafür speichern wir die IP-Adresse nur als nicht rückrechenbaren Hash für höchstens eine Stunde sowie diesen Hash an der jeweiligen Bestellung.';
        }
        if ( $c['givewp'] && FGR_AS_Give::available() ) {
            $text .= ' Bei Spendenformularen prüfen wir zum Schutz vor automatisierten Einsendungen nur die Browserkennung und die Ausfüllzeit; die Browserkennung speichern wir dabei nicht.';
        }
        if ( $c['reporting'] ) {
            $text .= ' Als Spam abgewiesene Einsendungen protokollieren wir zur Kontrolle der Prüfregeln für ' . (int) $c['retention'] . ' Tage in gekürzter Form (Zeitpunkt, Formular, Prüfergebnis, technische Merkmale wie die Ausfüllzeit, IP-Adresse nur als nicht rückrechenbarer Hash und ein Auszug des Textes von höchstens 200 Zeichen ohne E-Mail-Adressen und Telefonnummern) und löschen sie danach automatisch.';
        }
        if ( $c['log_passed'] ) {
            $text .= $c['store_full']
                ? ' Angenommene Anfragen speichern wir mit allen Angaben aus dem Formular für ' . (int) $c['retention_passed'] . ' Tage, um sie bei Bedarf nachvollziehen zu können und durchgerutschten Spam zu erkennen; die IP-Adresse (nur als nicht rückrechenbarer Hash) entfernen wir bereits nach ' . (int) $c['retention'] . ' Tagen. Danach werden die Einträge automatisch gelöscht.'
                : ' Angenommene Anfragen protokollieren wir zur Erkennung durchgerutschten Spams für ' . (int) $c['retention_passed'] . ' Tage in gekürzter Form (Zeitpunkt, Formular, technische Merkmale und ein Auszug des Nachrichtentextes von höchstens 200 Zeichen ohne E-Mail-Adressen und Telefonnummern); die IP-Adresse (nur als nicht rückrechenbarer Hash) entfernen wir bereits nach ' . (int) $c['retention'] . ' Tagen. Danach werden die Einträge automatisch gelöscht.';
        }
        return $text . ' Rechtsgrundlage ist unser berechtigtes Interesse am Schutz vor missbräuchlicher Nutzung' . ( $c['log_passed'] && $c['store_full'] ? ' und an der Nachvollziehbarkeit eingegangener Anfragen' : '' ) . ' (Art. 6 Abs. 1 lit. f DSGVO).';
    }

    /** je CF7-Formular: welche Felder als Name und Nachricht gelten (mit den gespeicherten Einstellungen) */
    private static function detected_fields(): array {
        if ( ! class_exists( 'WPCF7_ContactForm' ) ) {
            return [];
        }
        $out = [];
        foreach ( WPCF7_ContactForm::find( [ 'posts_per_page' => 50 ] ) as $form ) {
            $tags = FGR_AS_Rules::form_tags( $form ) ?: [];
            $f    = FGR_AS_Rules::fields( [], $tags );
            $skip = [ 'submit', 'acceptance', 'quiz', 'honeypot', 'recaptcha', 'hidden' ];
            $out[] = [
                'title'    => $form->title() . ' (#' . $form->id() . ')',
                'names'    => $f['names'],
                'messages' => $f['messages'],
                'other'    => array_values( array_filter( array_keys( $tags ), function ( $k ) use ( $f, $tags, $skip ) {
                    return ! in_array( $k, $f['names'], true ) && ! in_array( $k, $f['messages'], true ) && ! in_array( $tags[ $k ], $skip, true );
                } ) ),
            ];
        }
        return $out;
    }

    /** Text gegen die Regeln prüfen, ohne etwas zu senden */
    private function render_test(): void {
        $text = (string) get_transient( 'fgr_as_test_' . get_current_user_id() );
        ?>
        <div class="fgr-as-box" id="fgr-as-test">
            <h2>Text testen</h2>
            <p class="description">Prüft einen Nachrichtentext gegen Sperrliste, HTML, Links, Zeichensätze und Mindestlänge (ohne Zeitprüfung und Honeypot). Es wird nichts gesendet oder gespeichert.</p>
            <form method="post">
                <?php wp_nonce_field( 'fgr_antispam', 'fgr_as_nonce' ); ?>
                <input type="hidden" name="fgr_as_action" value="test">
                <textarea name="test_text" rows="3" class="large-text"><?php echo esc_textarea( $text ); ?></textarea>
                <?php submit_button( 'Prüfen', 'secondary', 'submit', false ); ?>
            </form>
            <?php if ( '' !== $text ) :
                $rule  = FGR_AS_Rules::evaluate( [ 'nachricht' => $text ], [], null, [ 'min_seconds' => 0, 'honeypot' => false, 'block_ua' => false, 'message_fields' => 'nachricht', 'message_exclude' => '' ], [ 'nachricht' => 'textarea' ] );
                ?>
                <p><?php echo '' === $rule ? '<strong class="fgr-as-ok">✓ würde durchgehen</strong>' : '<strong class="fgr-as-warn">✗ würde abgelehnt: ' . esc_html( FGR_AS_Log::RULES[ $rule ] ?? $rule ) . '</strong>'; ?>
                    <?php if ( 'blocklist' === $rule ) : ?>(Begriff: <code><?php echo esc_html( FGR_AS_Blocklist::match( $text, FGR_AS_Blocklist::terms() ) ); ?></code>)<?php endif; ?></p>
            <?php endif; ?>
        </div>
        <?php
    }
}
