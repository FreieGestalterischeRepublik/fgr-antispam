<?php
defined( 'ABSPATH' ) || exit;

/**
 * Zentrale für die gemeinsame Wortliste – nur auf fgr.design aktiv (define( 'FGR_ANTISPAM_HUB', true );).
 *
 * - Bewusst ohne Schnittstelle: Auf der Kundenseite werden Wortvorschläge mit ihren Trefferzahlen kopiert und hier
 *   von Hand eingefügt (als Vorschlag oder direkt freigegeben). Es gibt keine Verbindung zwischen den Seiten.
 * - Im Backend (FGR Plugins → Antispam-Zentrale, nur @fgr.design-Administratoren) werden Vorschläge
 *   freigegeben oder abgelehnt, die freigegebene Liste gepflegt und von Hand ergänzt.
 * - Veröffentlicht wird die freigegebene Liste von einem Cronjob auf dem Server (wp fgr-spam hub-export →
 *   fgr-plugins-api.fgr.design/antispam/blocklist.txt), von dort laden alle Seiten.
 */
class FGR_AS_Hub {

    const PAGE       = 'fgr-antispam-hub';
    const DB_VERSION = '1';
    const DB_OPTION  = 'fgr_antispam_hub_db';
    const MAX_LINES  = 1000;  // je Einfügen
    const STATUSES   = [ 'pending' => 'Vorschläge', 'approved' => 'Freigegeben', 'rejected' => 'Abgelehnt' ];

    public static function enabled(): bool {
        return defined( 'FGR_ANTISPAM_HUB' ) && FGR_ANTISPAM_HUB;
    }

    public static function init(): void {
        if ( ! self::enabled() ) {
            return;
        }
        add_action( 'plugins_loaded', function () {
            if ( get_option( self::DB_OPTION ) !== self::DB_VERSION ) {
                self::install();
            }
        } );
        if ( is_admin() ) {
            add_action( 'admin_menu', [ __CLASS__, 'menu' ], 21 );
            add_action( 'admin_init', [ __CLASS__, 'handle' ] );
        }
    }

    public static function table(): string {
        global $wpdb;
        return $wpdb->prefix . 'fgr_spamhub';
    }

    public static function install(): void {
        global $wpdb;
        require_once ABSPATH . 'wp-admin/includes/upgrade.php';
        dbDelta( 'CREATE TABLE ' . self::table() . " (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  term varchar(100) NOT NULL,
  status varchar(10) NOT NULL DEFAULT 'pending',
  grp varchar(100) NOT NULL DEFAULT '',
  hits int(10) unsigned NOT NULL DEFAULT 0,
  sites smallint(5) unsigned NOT NULL DEFAULT 0,
  sources text NOT NULL,
  created_at datetime NOT NULL,
  updated_at datetime NOT NULL,
  decided_at datetime NULL,
  decided_by varchar(100) NOT NULL DEFAULT '',
  PRIMARY KEY  (id),
  UNIQUE KEY term (term),
  KEY status_hits (status,hits)
) " . $wpdb->get_charset_collate() . ';' );
        update_option( self::DB_OPTION, self::DB_VERSION, false );
    }

    // ── Begriffe ─────────────────────────────────────────────────────────────

    /** Begriff wie in der Statistik der Seiten: klein, Buchstaben/Ziffern, ein Wort oder Wortpaar */
    public static function clean_term( $term ): string {
        $term = trim( preg_replace( '/\s+/u', ' ', (string) $term ) );
        $term = function_exists( 'mb_strtolower' ) ? mb_strtolower( $term, 'UTF-8' ) : strtolower( $term );
        $len  = function_exists( 'mb_strlen' ) ? mb_strlen( $term, 'UTF-8' ) : strlen( $term );
        return ( $len >= 3 && $len <= 100 && preg_match( '/^[\p{L}\p{N}][\p{L}\p{N}\-\'.]*( [\p{L}\p{N}][\p{L}\p{N}\-\'.]*)?$/u', $term ) ) ? $term : '';
    }

    /** Begriff von Hand oder aus dem Import: bis zu 6 Wörter, beliebige Zeichen außer Zeilenumbruch, 3–100 Zeichen */
    public static function clean_manual( $term ): string {
        $term = trim( preg_replace( '/\s+/u', ' ', wp_strip_all_tags( (string) $term ) ) );
        $term = function_exists( 'mb_strtolower' ) ? mb_strtolower( $term, 'UTF-8' ) : strtolower( $term );
        $len  = function_exists( 'mb_strlen' ) ? mb_strlen( $term, 'UTF-8' ) : strlen( $term );
        return ( $len >= 3 && $len <= 100 && '#' !== $term[0] && substr_count( $term, ' ' ) <= 5 ) ? $term : '';
    }

    /** Vorschlag einer Seite eintragen oder ihre Trefferzahl aktualisieren (je Seite zählt die neueste Zahl) */
    private static function add_proposal( string $term, string $source, int $hits ): string {
        global $wpdb;
        $now = current_time( 'mysql', true );
        $row = $wpdb->get_row( $wpdb->prepare( 'SELECT id, status, sources FROM ' . self::table() . ' WHERE term = %s', $term ), ARRAY_A );
        $src = $row ? (array) json_decode( (string) $row['sources'], true ) : [];
        $src[ $source ] = $hits;
        arsort( $src );
        $data = [ 'hits' => array_sum( $src ), 'sites' => count( $src ), 'sources' => wp_json_encode( $src ), 'updated_at' => $now ];
        if ( ! $row ) {
            $wpdb->insert( self::table(), $data + [ 'term' => $term, 'status' => 'pending', 'created_at' => $now ] );
            return 'new';
        }
        $wpdb->update( self::table(), $data, [ 'id' => (int) $row['id'] ] );
        return 'approved' === $row['status'] ? 'known' : 'updated';
    }

    // ── Liste ────────────────────────────────────────────────────────────────

    /**
     * Eingefügten Text übernehmen – Format der Kopie von einer Kundenseite:
     *   # Seite: kunde.de
     *   wort<Tab>Treffer
     * Trennzeichen zwischen Wort und Zahl auch „;“ oder „|“, die Zahl ist optional. Mit Seite und Zahl wird
     * die Trefferzahl dieser Seite eingetragen (je Seite zählt die neueste Zahl).
     *
     * @return array{done:int,bad:string[],source:string,approved:bool}
     */
    public static function paste( string $text, string $source, bool $approve, string $group = '' ): array {
        global $wpdb;
        $bad  = [];
        $done = 0;
        $now  = current_time( 'mysql', true );
        $user = wp_get_current_user()->user_login;
        foreach ( array_slice( preg_split( '/\r\n|\r|\n/', $text ), 0, self::MAX_LINES ) as $line ) {
            $line = trim( $line );
            if ( '' === $line ) {
                continue;
            }
            if ( preg_match( '/^#\s*Seite:\s*(\S+)/iu', $line, $m ) ) {
                $source = '' !== $source ? $source : $m[1];
                continue;
            }
            if ( '#' === $line[0] ) {
                continue;
            }
            $hits = 0;
            if ( preg_match( '/^(.+?)\s*(?:\t|;|\|)\s*([\d.]+)\s*$/u', $line, $m ) ) {
                $line = $m[1];
                $hits = (int) str_replace( '.', '', $m[2] );
            }
            $term = self::clean_manual( $line );
            if ( '' === $term ) {
                $bad[] = sanitize_text_field( $line );
                continue;
            }
            $source = strtolower( preg_replace( '/[^a-z0-9.-]/i', '', $source ) );
            if ( $hits > 0 && '' !== $source ) {
                self::add_proposal( $term, $source, min( $hits, 10000000 ) );
            } elseif ( ! $wpdb->get_var( $wpdb->prepare( 'SELECT id FROM ' . self::table() . ' WHERE term = %s', $term ) ) ) {
                $wpdb->insert( self::table(), [ 'term' => $term, 'status' => 'pending', 'grp' => '', 'hits' => 0, 'sites' => 0, 'sources' => '{}', 'created_at' => $now, 'updated_at' => $now ] );
            }
            if ( $approve ) {
                $id = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT id FROM ' . self::table() . ' WHERE term = %s', $term ) );
                self::decide( [ $id ], 'approved', $group );
            }
            $done++;
        }
        return [ 'done' => $done, 'bad' => $bad, 'source' => $source, 'approved' => $approve ];
    }

    /** freigegebene Liste als Text für blocklist.txt (Gruppen als Kommentare) */
    public static function export(): string {
        global $wpdb;
        $rows   = $wpdb->get_results( 'SELECT term, grp FROM ' . self::table() . " WHERE status = 'approved' ORDER BY grp = '', grp, term", ARRAY_A );
        $out    = [
            '# FGR Antispam – zentrale Wortliste',
            '# Gepflegt in der Antispam-Zentrale auf fgr.design, nicht hier von Hand ändern (wird überschrieben).',
            '# Stand: ' . gmdate( 'Y-m-d H:i' ) . ' UTC, ' . count( $rows ) . ' Begriffe',
        ];
        $group = null;
        foreach ( $rows as $r ) {
            if ( $r['grp'] !== $group ) {
                $group = $r['grp'];
                $out[] = '';
                $out[] = '# ' . ( '' === $group ? 'weitere' : $group );
            }
            $out[] = $r['term'];
        }
        return implode( "\n", $out ) . "\n";
    }

    /** Liste importieren (z. B. die bisherige blocklist.txt): Kommentar-Überschriften werden zu Gruppen */
    public static function import( string $text, string $user = 'Import' ): array {
        global $wpdb;
        $now     = current_time( 'mysql', true );
        $pending = null;
        $group   = '';
        $count   = [ 'new' => 0, 'approved' => 0, 'invalid' => 0 ];
        foreach ( preg_split( '/\r\n|\r|\n/', $text ) as $line ) {
            $line = trim( $line );
            if ( '' === $line ) {
                continue;
            }
            if ( '#' === $line[0] ) {
                $pending = trim( ltrim( $line, '#' ) );
                continue;
            }
            if ( null !== $pending ) {
                $group   = substr( $pending, 0, 100 );
                $pending = null;
            }
            $term = self::clean_manual( $line );
            if ( '' === $term ) {
                $count['invalid']++;
                continue;
            }
            $row = $wpdb->get_row( $wpdb->prepare( 'SELECT id, status FROM ' . self::table() . ' WHERE term = %s', $term ), ARRAY_A );
            if ( $row ) {
                $wpdb->update( self::table(), [ 'status' => 'approved', 'grp' => $group, 'decided_at' => $now, 'decided_by' => $user, 'updated_at' => $now ], [ 'id' => (int) $row['id'] ] );
                $count['approved']++;
            } else {
                $wpdb->insert( self::table(), [ 'term' => $term, 'status' => 'approved', 'grp' => $group, 'hits' => 0, 'sites' => 0, 'sources' => '{}', 'created_at' => $now, 'updated_at' => $now, 'decided_at' => $now, 'decided_by' => $user ] );
                $count['new']++;
            }
        }
        return $count;
    }

    /** Status für ausgewählte Einträge setzen (freigeben, ablehnen, zurück zu Vorschlägen) oder löschen */
    private static function decide( array $ids, string $status, string $group = '' ): int {
        global $wpdb;
        $ids = array_values( array_filter( array_map( 'intval', $ids ) ) );
        if ( ! $ids ) {
            return 0;
        }
        $in = implode( ',', $ids );
        if ( 'delete' === $status ) {
            // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
            return (int) $wpdb->query( 'DELETE FROM ' . self::table() . " WHERE id IN ($in)" );
        }
        if ( ! isset( self::STATUSES[ $status ] ) ) {
            return 0;
        }
        $set = $wpdb->prepare( 'status = %s, decided_at = %s, decided_by = %s', $status, current_time( 'mysql', true ), wp_get_current_user()->user_login );
        if ( 'approved' === $status && '' !== $group ) {
            $set .= $wpdb->prepare( ', grp = %s', $group );
        }
        // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
        return (int) $wpdb->query( 'UPDATE ' . self::table() . " SET $set WHERE id IN ($in)" );
    }

    private static function groups(): array {
        global $wpdb;
        return $wpdb->get_col( 'SELECT DISTINCT grp FROM ' . self::table() . " WHERE grp <> '' ORDER BY grp" );
    }

    // ── Backend ──────────────────────────────────────────────────────────────

    private static function url( array $args = [] ): string {
        return add_query_arg( array_merge( [ 'page' => self::PAGE ], $args ), admin_url( 'admin.php' ) );
    }

    public static function menu(): void {
        if ( ! FGR_AS_Config::can_manage() ) {
            return;
        }
        global $admin_page_hooks;
        $parent = isset( $admin_page_hooks['fgr-plugins'] ) ? 'fgr-plugins' : 'options-general.php';
        add_submenu_page( $parent, 'Antispam-Zentrale', 'Antispam-Zentrale', 'manage_options', self::PAGE, [ __CLASS__, 'render' ] );
    }

    private static function filter( array $in ): array {
        return [
            'status'    => isset( self::STATUSES[ $in['status'] ?? '' ] ) ? $in['status'] : 'pending',
            'min_hits'  => max( 0, (int) ( $in['min_hits'] ?? 0 ) ),
            'min_sites' => max( 0, (int) ( $in['min_sites'] ?? 0 ) ),
            'q'         => sanitize_text_field( (string) ( $in['q'] ?? '' ) ),
            'grp'       => sanitize_text_field( (string) ( $in['grp'] ?? '' ) ),
            'sort'      => in_array( $in['sort'] ?? '', [ 'sites', 'new', 'alpha' ], true ) ? $in['sort'] : 'hits',
        ];
    }

    private static function filter_args( array $f ): array {
        return array_filter( $f, function ( $v, $k ) {
            return ! ( '' === $v || 0 === $v || ( 'sort' === $k && 'hits' === $v ) );
        }, ARRAY_FILTER_USE_BOTH );
    }

    public static function handle(): void {
        if ( empty( $_POST['fgr_as_hub'] ) || ! FGR_AS_Config::can_manage() ) {
            return;
        }
        check_admin_referer( 'fgr_antispam_hub', 'fgr_as_hub_nonce' );
        $action = sanitize_key( $_POST['fgr_as_hub'] );
        $back   = self::filter_args( self::filter( wp_unslash( $_POST ) ) );
        $msg    = '';
        if ( 'decide' === $action ) {
            $to    = sanitize_key( $_POST['to'] ?? '' );
            $group = sanitize_text_field( wp_unslash( $_POST['new_grp'] ?? '' ) ) ?: sanitize_text_field( wp_unslash( $_POST['set_grp'] ?? '' ) );
            $n     = self::decide( (array) ( $_POST['ids'] ?? [] ), $to, $group );
            $msg   = $n . ' Begriff(e): ' . ( 'delete' === $to ? 'gelöscht' : ( self::STATUSES[ $to ] ?? $to ) ) . '.';
        }
        if ( 'add' === $action ) {
            $res  = self::paste(
                (string) wp_unslash( $_POST['terms'] ?? '' ),
                sanitize_text_field( wp_unslash( $_POST['source'] ?? '' ) ),
                'approved' === ( $_POST['target'] ?? '' ),
                sanitize_text_field( wp_unslash( $_POST['new_grp'] ?? '' ) ) ?: sanitize_text_field( wp_unslash( $_POST['set_grp'] ?? '' ) )
            );
            $msg  = $res['done'] . ' Begriff(e) ' . ( $res['approved'] ? 'freigegeben' : 'als Vorschlag eingetragen' ) . ( '' !== $res['source'] ? ' (Seite ' . $res['source'] . ')' : '' ) . '.'
                . ( $res['bad'] ? ' Nicht übernommen (3–100 Zeichen, höchstens 6 Wörter): ' . implode( ', ', $res['bad'] ) : '' );
            $back = [ 'status' => $res['approved'] ? 'approved' : 'pending' ];
        }
        set_transient( 'fgr_as_hub_notice_' . get_current_user_id(), $msg, 60 );
        wp_safe_redirect( self::url( $back ) );
        exit;
    }

    public static function render(): void {
        if ( ! FGR_AS_Config::can_manage() ) {
            wp_die( 'Keine Berechtigung.' );
        }
        global $wpdb;
        $f      = self::filter( wp_unslash( $_GET ) ); // phpcs:ignore WordPress.Security.NonceVerification
        $notice = get_transient( 'fgr_as_hub_notice_' . get_current_user_id() );
        if ( $notice ) {
            delete_transient( 'fgr_as_hub_notice_' . get_current_user_id() );
        }
        $w = [ $wpdb->prepare( 'status = %s', $f['status'] ) ];
        if ( $f['min_hits'] ) {
            $w[] = $wpdb->prepare( 'hits >= %d', $f['min_hits'] );
        }
        if ( $f['min_sites'] ) {
            $w[] = $wpdb->prepare( 'sites >= %d', $f['min_sites'] );
        }
        if ( '' !== $f['q'] ) {
            $w[] = $wpdb->prepare( 'term LIKE %s', '%' . $wpdb->esc_like( $f['q'] ) . '%' );
        }
        if ( '' !== $f['grp'] ) {
            $w[] = $wpdb->prepare( 'grp = %s', '-' === $f['grp'] ? '' : $f['grp'] );
        }
        $order  = [ 'sites' => 'sites DESC, hits DESC', 'new' => 'updated_at DESC', 'alpha' => 'term ASC' ][ $f['sort'] ] ?? 'hits DESC, sites DESC';
        // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
        $rows   = $wpdb->get_results( 'SELECT * FROM ' . self::table() . ' WHERE ' . implode( ' AND ', $w ) . " ORDER BY $order LIMIT 500", ARRAY_A );
        $counts = [];
        foreach ( $wpdb->get_results( 'SELECT status, COUNT(*) n FROM ' . self::table() . ' GROUP BY status', ARRAY_A ) as $r ) {
            $counts[ $r['status'] ] = (int) $r['n'];
        }
        $groups = self::groups();
        $pub    = self::publication();
        ?>
        <div class="wrap fgr-as">
        <style>
            .fgr-as .fgr-as-box{background:#fff;border:1px solid #c3c4c7;padding:4px 20px 16px;margin:16px 0}
            .fgr-as .fgr-as-ok{color:#008a20}.fgr-as .fgr-as-warn{color:#b32d2e}.fgr-as .fgr-as-muted{color:#646970}
            .fgr-as table.widefat td,.fgr-as table.widefat th{padding:6px 10px;vertical-align:top}
            .fgr-as .fgr-as-filters select,.fgr-as .fgr-as-filters input{vertical-align:middle;margin:0 4px 6px 0}
            .fgr-as .fgr-as-src{font-size:12px;color:#50575e}
        </style>
        <h1>Antispam-Zentrale</h1>
        <?php if ( $notice ) : ?><div class="notice notice-success is-dismissible"><p><?php echo esc_html( $notice ); ?></p></div><?php endif; ?>
        <p>Zentrale Wortliste für FGR Antispam auf allen Seiten. Wortvorschläge der Seiten werden dort kopiert und unten eingefügt (keine Verbindung zwischen den Seiten), aufgenommen wird nur, was hier freigegeben ist.
            <?php if ( $pub['ok'] ) : ?><span class="fgr-as-ok">✓ Veröffentlicht: <?php echo (int) $pub['public']; ?> Begriffe öffentlich, entspricht der Freigabe.</span>
            <?php else : ?><span class="fgr-as-warn">Öffentliche Liste: <?php echo esc_html( $pub['public_label'] ); ?>, freigegeben: <?php echo (int) $pub['approved']; ?> – wird spätestens nach 10 Minuten vom Server übernommen.</span><?php endif; ?></p>

        <nav class="nav-tab-wrapper">
            <?php foreach ( self::STATUSES as $st => $label ) : ?>
                <a href="<?php echo esc_url( self::url( [ 'status' => $st ] ) ); ?>" class="nav-tab<?php echo $st === $f['status'] ? ' nav-tab-active' : ''; ?>"><?php echo esc_html( $label ); ?> <span class="count">(<?php echo (int) ( $counts[ $st ] ?? 0 ); ?>)</span></a>
            <?php endforeach; ?>
        </nav>

        <div class="fgr-as-box">
            <form method="get" class="fgr-as-filters" style="margin-top:12px">
                <input type="hidden" name="page" value="<?php echo esc_attr( self::PAGE ); ?>">
                <input type="hidden" name="status" value="<?php echo esc_attr( $f['status'] ); ?>">
                <label>mindestens <input type="number" name="min_hits" min="0" value="<?php echo (int) $f['min_hits']; ?>" class="small-text"> Treffer</label>
                <label>auf mindestens <input type="number" name="min_sites" min="0" value="<?php echo (int) $f['min_sites']; ?>" class="small-text"> Seiten</label>
                <input type="search" name="q" value="<?php echo esc_attr( $f['q'] ); ?>" placeholder="enthält …">
                <select name="grp"><option value="">alle Gruppen</option><option value="-" <?php selected( $f['grp'], '-' ); ?>>ohne Gruppe</option><?php foreach ( $groups as $g ) : ?><option value="<?php echo esc_attr( $g ); ?>" <?php selected( $f['grp'], $g ); ?>><?php echo esc_html( $g ); ?></option><?php endforeach; ?></select>
                <select name="sort"><option value="hits">meiste Treffer</option><option value="sites" <?php selected( $f['sort'], 'sites' ); ?>>meiste Seiten</option><option value="new" <?php selected( $f['sort'], 'new' ); ?>>neueste</option><option value="alpha" <?php selected( $f['sort'], 'alpha' ); ?>>alphabetisch</option></select>
                <?php submit_button( 'Filtern', 'secondary', '', false ); ?>
            </form>

            <form method="post">
                <?php wp_nonce_field( 'fgr_antispam_hub', 'fgr_as_hub_nonce' ); ?>
                <input type="hidden" name="fgr_as_hub" value="decide">
                <?php foreach ( self::filter_args( $f ) as $k => $v ) : ?><input type="hidden" name="<?php echo esc_attr( $k ); ?>" value="<?php echo esc_attr( (string) $v ); ?>"><?php endforeach; ?>
                <p>
                    <?php if ( 'approved' !== $f['status'] ) : ?>
                        Gruppe <select name="set_grp"><option value="">–</option><?php foreach ( $groups as $g ) : ?><option value="<?php echo esc_attr( $g ); ?>"><?php echo esc_html( $g ); ?></option><?php endforeach; ?></select>
                        <input type="text" name="new_grp" placeholder="oder neue Gruppe" class="regular-text" style="width:160px">
                        <button type="submit" name="to" value="approved" class="button button-primary">Ausgewählte freigeben</button>
                    <?php endif; ?>
                    <?php if ( 'rejected' !== $f['status'] ) : ?><button type="submit" name="to" value="rejected" class="button"><?php echo 'approved' === $f['status'] ? 'Ausgewählte aus der Liste nehmen' : 'Ausgewählte ablehnen'; ?></button><?php endif; ?>
                    <?php if ( 'pending' !== $f['status'] ) : ?><button type="submit" name="to" value="pending" class="button">zurück zu Vorschlägen</button><?php endif; ?>
                    <?php if ( 'rejected' === $f['status'] ) : ?><button type="submit" name="to" value="delete" class="button-link" style="color:#b32d2e;margin-left:8px">endgültig löschen</button><?php endif; ?>
                    <span class="fgr-as-muted" style="margin-left:12px"><?php echo (int) count( $rows ); ?> angezeigt<?php echo count( $rows ) >= 500 ? ' (höchstens 500, Filter verwenden)' : ''; ?></span>
                </p>
                <table class="widefat striped">
                    <thead><tr><td class="check-column"><input type="checkbox" onclick="document.querySelectorAll('.fgr-as-hid').forEach(function(c){c.checked=this.checked}.bind(this))"></td><th>Begriff</th><th style="text-align:right">Treffer gesamt</th><th style="text-align:right">Seiten</th><th>Treffer je Seite</th><th>Gruppe</th><th><?php echo 'pending' === $f['status'] ? 'zuletzt vorgeschlagen' : 'entschieden'; ?></th></tr></thead>
                    <tbody>
                    <?php if ( ! $rows ) : ?><tr><td colspan="7" class="fgr-as-muted">Keine Einträge.</td></tr><?php endif; ?>
                    <?php foreach ( $rows as $r ) :
                        $src = (array) json_decode( (string) $r['sources'], true );
                        $len = function_exists( 'mb_strlen' ) ? mb_strlen( $r['term'], 'UTF-8' ) : strlen( $r['term'] );
                        ?>
                        <tr>
                            <th class="check-column"><input type="checkbox" class="fgr-as-hid" name="ids[]" value="<?php echo (int) $r['id']; ?>"></th>
                            <td><code><?php echo esc_html( $r['term'] ); ?></code><?php echo $len < 5 ? ' <span class="fgr-as-warn" style="font-size:12px">kurz – trifft leicht harmlose Wörter</span>' : ''; ?></td>
                            <td style="text-align:right"><strong><?php echo esc_html( number_format_i18n( (int) $r['hits'] ) ); ?></strong></td>
                            <td style="text-align:right"><?php echo (int) $r['sites']; ?></td>
                            <td class="fgr-as-src"><?php
                                $parts = [];
                                foreach ( array_slice( $src, 0, 6, true ) as $host => $n ) {
                                    $parts[] = esc_html( $host ) . ': ' . esc_html( number_format_i18n( (int) $n ) );
                                }
                                echo $parts ? implode( ' · ', $parts ) . ( count( $src ) > 6 ? ' · …' : '' ) : '<span class="fgr-as-muted">–</span>'; // phpcs:ignore WordPress.Security.EscapeOutput
                            ?></td>
                            <td><?php echo esc_html( $r['grp'] ?: '–' ); ?></td>
                            <td style="font-size:12px"><?php echo esc_html( wp_date( 'd.m.Y H:i', (int) strtotime( ( 'pending' === $f['status'] ? $r['updated_at'] : ( $r['decided_at'] ?: $r['updated_at'] ) ) . ' UTC' ) ) ); ?><?php echo 'pending' !== $f['status'] && $r['decided_by'] ? '<br>' . esc_html( $r['decided_by'] ) : ''; ?></td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            </form>
        </div>

        <form method="post" class="fgr-as-box" id="fgr-as-paste">
            <?php wp_nonce_field( 'fgr_antispam_hub', 'fgr_as_hub_nonce' ); ?>
            <input type="hidden" name="fgr_as_hub" value="add">
            <h2>Begriffe einfügen</h2>
            <p class="description">Auf der Kundenseite unter FGR Antispam → Auswertung → Wortvorschläge die Wörter auswählen, „kopieren“ und hier einfügen – mit Seite und Trefferzahlen. Oder Begriffe von Hand eintragen: ein Begriff pro Zeile, höchstens 6 Wörter, optional mit Trefferzahl nach Tab, „;“ oder „|“. Die Liste sucht Wortteile – ein Begriff darf keine harmlosen Wörter treffen (z. B. „cialis“ steckt in „specialist“).</p>
            <textarea name="terms" rows="8" class="large-text code" placeholder="# Seite: kunde.de&#10;bookkeeping outsourcing&#9;840&#10;cheap rates&#9;312"></textarea>
            <p><label>Seite <input type="text" name="source" class="regular-text" style="width:200px" placeholder="aus „# Seite:“ oder z. B. kunde.de"></label>
                <label style="margin-left:12px"><input type="radio" name="target" value="pending" checked> als Vorschlag</label>
                <label style="margin-left:8px"><input type="radio" name="target" value="approved"> direkt freigeben</label>
                <span style="margin-left:12px">Gruppe <select name="set_grp"><option value="">–</option><?php foreach ( $groups as $g ) : ?><option value="<?php echo esc_attr( $g ); ?>"><?php echo esc_html( $g ); ?></option><?php endforeach; ?></select>
                <input type="text" name="new_grp" placeholder="oder neue Gruppe" class="regular-text" style="width:160px"></span>
                <?php submit_button( 'Übernehmen', 'primary', 'submit', false ); ?></p>
        </form>
        </div>
        <?php
    }

    /** Vergleich der freigegebenen mit der öffentlichen Liste */
    private static function publication(): array {
        global $wpdb;
        $approved = (int) $wpdb->get_var( 'SELECT COUNT(*) FROM ' . self::table() . " WHERE status = 'approved'" );
        $cached   = get_transient( 'fgr_as_hub_public' );
        if ( false === $cached ) {
            $res    = wp_safe_remote_get( FGR_AS_Config::get( 'central_url' ), [ 'timeout' => 5 ] );
            $cached = ( ! is_wp_error( $res ) && 200 === (int) wp_remote_retrieve_response_code( $res ) ) ? FGR_AS_Blocklist::parse( (string) wp_remote_retrieve_body( $res ) ) : null;
            set_transient( 'fgr_as_hub_public', $cached, MINUTE_IN_SECONDS );
        }
        $mine = array_map( 'strtolower', $wpdb->get_col( 'SELECT term FROM ' . self::table() . " WHERE status = 'approved'" ) );
        $ok   = is_array( $cached ) && ! array_diff( $mine, array_map( 'strtolower', $cached ) ) && ! array_diff( array_map( 'strtolower', $cached ), $mine );
        return [
            'ok'           => $ok,
            'approved'     => $approved,
            'public'       => is_array( $cached ) ? count( $cached ) : 0,
            'public_label' => is_array( $cached ) ? count( $cached ) . ' Begriffe' : 'nicht abrufbar',
        ];
    }
}
