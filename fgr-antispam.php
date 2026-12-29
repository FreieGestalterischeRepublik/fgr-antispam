<?php
/**
 * Plugin Name:  FGR Antispam
 * Description:  Ein Plugin der Freien Gestalterischen Republik. Schützt Contact-Form-7-Formulare und auf Wunsch Blog-Kommentare, Registrierungen, die WooCommerce-Kasse und GiveWP-Spendenformulare vor Spam und Missbrauch, komplett lokal ohne externe Dienste: zentrale Wortliste, Link-, Zeichensatz-, Längen- und Zeitprüfung, Honeypot, optionales Spam-Protokoll.
 * Version:      1.11.0
 * Author:       Freie Gestalterische Republik
 * Author URI:   https://fgr.design
 * License:      GPL-2.0-or-later
 * Requires PHP: 7.4
 * Requires at least: 6.0
 * Text Domain:  fgr-antispam
 */

defined( 'ABSPATH' ) || exit;

define( 'FGR_AS_VERSION', '1.11.0' );
define( 'FGR_AS_FILE', __FILE__ );
define( 'FGR_AS_DIR', plugin_dir_path( __FILE__ ) );
define( 'FGR_AS_URL', plugin_dir_url( __FILE__ ) );

// Update-Checker: fragt die zentrale FGR-Update-API ab (nicht direkt GitHub)
require_once FGR_AS_DIR . 'lib/plugin-update-checker/plugin-update-checker.php';
$fgr_as_updater = YahnisElsts\PluginUpdateChecker\v5\PucFactory::buildUpdateChecker(
    'https://fgr-plugins-api.fgr.design/fgr-antispam.json',
    __FILE__,
    'fgr-antispam'
);

// Auto-Update: WordPress' täglicher Update-Cron installiert neue Versionen
// dieses Plugins automatisch, kein manueller Klick auf jeder Seite nötig.
add_filter( 'auto_update_plugin', function ( $update, $item ) {
    if ( isset( $item->slug ) && $item->slug === 'fgr-antispam' ) {
        return true;
    }
    return $update;
}, 10, 2 );

// "Details anzeigen" und "Nach Update suchen" erscheinen in der Pluginliste auch wenn ein Update verfügbar ist.
add_filter( 'plugin_row_meta', function ( array $links, string $plugin_file ): array {
    if ( plugin_basename( __FILE__ ) !== $plugin_file || ! current_user_can( 'update_plugins' ) ) {
        return $links;
    }
    $has_details = false;
    $has_check   = false;
    foreach ( $links as $link ) {
        if ( strpos( $link, 'open-plugin-details-modal' ) !== false ) $has_details = true;
        if ( strpos( $link, 'puc_check_for_updates' )     !== false ) $has_check   = true;
    }
    if ( ! $has_details ) {
        $url     = network_admin_url( 'plugin-install.php?tab=plugin-information&plugin=fgr-antispam&TB_iframe=true&width=600&height=550' );
        $links[] = '<a href="' . esc_url( $url ) . '" class="thickbox open-plugin-details-modal">Details anzeigen</a>';
    }
    if ( ! $has_check ) {
        $url     = wp_nonce_url(
            add_query_arg( [ 'puc_check_for_updates' => 1, 'puc_slug' => 'fgr-antispam' ], self_admin_url( 'plugins.php' ) ),
            'puc_check_for_updates'
        );
        $links[] = '<a href="' . esc_url( $url ) . '">Nach Update suchen</a>';
    }
    return $links;
}, 20, 2 );

// Link "Einstellungen" in der Pluginliste
add_filter( 'plugin_action_links_' . plugin_basename( __FILE__ ), function ( array $links ): array {
    array_unshift( $links, '<a href="' . esc_url( admin_url( 'admin.php?page=fgr-antispam' ) ) . '">Einstellungen</a>' );
    return $links;
} );

// ── MU-Plugin-Sync ────────────────────────────────────────────────────────────
// Installiert/aktualisiert das MU-Plugin "FGR Plugin-Übersicht" von GitHub
// (function_exists-Guard: MU-Plugin und andere FGR-Plugins definieren dieselbe Funktion)

if ( ! function_exists( 'fgr_mu_sync' ) ) {
    function fgr_mu_sync(): void {
        // An den jeweils aktuellen GitHub-Release gepinnt statt an den beweglichen main-Branch.
        $release = wp_remote_get(
            'https://api.github.com/repos/FreieGestalterischeRepublik/fgr-plugin-overview/releases/latest',
            [
                'timeout'    => 10,
                'user-agent' => 'WordPress/' . get_bloginfo( 'version' ) . '; ' . home_url(),
            ]
        );
        if ( is_wp_error( $release ) || 200 !== wp_remote_retrieve_response_code( $release ) ) return;
        $release_data = json_decode( wp_remote_retrieve_body( $release ), true );
        $tag          = (string) ( $release_data['tag_name'] ?? '' );
        if ( '' === $tag || ! preg_match( '/^v?[\d.]+$/', $tag ) ) return;

        $url      = 'https://raw.githubusercontent.com/FreieGestalterischeRepublik/fgr-plugin-overview/' . rawurlencode( $tag ) . '/fgr-plugin-overview.php';
        $dest_dir = WPMU_PLUGIN_DIR;
        $dest     = $dest_dir . '/fgr-plugin-overview.php';

        $response = wp_remote_get( $url, [
            'timeout'    => 15,
            'user-agent' => 'WordPress/' . get_bloginfo( 'version' ) . '; ' . home_url(),
        ] );

        if ( is_wp_error( $response ) ) return;
        if ( 200 !== wp_remote_retrieve_response_code( $response ) ) return;

        $remote_content = wp_remote_retrieve_body( $response );
        if ( empty( $remote_content ) ) return;

        preg_match( '/\*\s+Version:\s+([\d.]+)/i', $remote_content, $matches );
        $remote_version = $matches[1] ?? '0';

        $installed_version = '0';
        if ( file_exists( $dest ) ) {
            $contents = file_get_contents( $dest );
            preg_match( '/\*\s+Version:\s+([\d.]+)/i', $contents, $m );
            $installed_version = $m[1] ?? '0';
        }

        if ( ! file_exists( $dest ) || version_compare( $remote_version, $installed_version, '>' ) ) {
            if ( ! is_dir( $dest_dir ) ) {
                wp_mkdir_p( $dest_dir );
            }
            file_put_contents( $dest, $remote_content );
            delete_transient( 'fgr_mu_update_info' );
        }
    }
}

// MU-Plugin bei Plugin-Aktivierung installieren/aktualisieren
register_activation_hook( __FILE__, 'fgr_mu_sync' );

// MU-Plugin nach Update dieses Plugins aktualisieren
add_action( 'upgrader_process_complete', function ( $upgrader, array $hook_extra ): void {
    if ( ( $hook_extra['type'] ?? '' ) !== 'plugin' ) return;
    if ( ( $hook_extra['action'] ?? '' ) !== 'update' ) return;

    $updated = array_merge(
        isset( $hook_extra['plugin'] )  ? (array) $hook_extra['plugin']  : [],
        isset( $hook_extra['plugins'] ) ? (array) $hook_extra['plugins'] : []
    );
    if ( in_array( plugin_basename( __FILE__ ), $updated, true ) ) {
        fgr_mu_sync();
    }
}, 10, 2 );

// Warnung wenn Plugin im falschen Ordner installiert ist (GitHub-Archiv "…-main")
if ( is_admin() && substr( untrailingslashit( plugin_dir_path( __FILE__ ) ), -5 ) === '-main' ) {
    add_action( 'admin_notices', function () {
        echo '<div class="notice notice-error"><p>'
            . '<strong>FGR Antispam:</strong> Das Plugin ist im falschen Ordner installiert '
            . '(<code>' . esc_html( basename( plugin_dir_path( __FILE__ ) ) ) . '</code>). '
            . 'Bitte das Plugin <strong>deaktivieren → löschen → neu installieren</strong>.'
            . '</p></div>';
    } );
}

require_once FGR_AS_DIR . 'includes/class-fgr-as-config.php';
require_once FGR_AS_DIR . 'includes/class-fgr-as-blocklist.php';
require_once FGR_AS_DIR . 'includes/class-fgr-as-log.php';
require_once FGR_AS_DIR . 'includes/class-fgr-as-rules.php';
require_once FGR_AS_DIR . 'includes/class-fgr-as-comments.php';
require_once FGR_AS_DIR . 'includes/class-fgr-as-woo.php';
require_once FGR_AS_DIR . 'includes/class-fgr-as-give.php';
require_once FGR_AS_DIR . 'includes/class-fgr-as-hub.php';

register_activation_hook( __FILE__, [ 'FGR_AS_Log', 'install' ] );
register_deactivation_hook( __FILE__, function () {
    wp_clear_scheduled_hook( FGR_AS_Log::CRON );
    wp_clear_scheduled_hook( FGR_AS_Blocklist::CRON );
} );

FGR_AS_Blocklist::init(); // zentrale Liste an die WP-Sperrliste hängen (auch ohne CF7: gilt für Kommentare)
FGR_AS_Log::init();       // Tabellen bei Updates nachziehen, tägliches Aufräumen
FGR_AS_Hub::init();       // Zentrale der Wortliste – nur mit define( 'FGR_ANTISPAM_HUB', true ) (fgr.design)

add_action( 'plugins_loaded', function () {
    // Prüfungen nur, wenn Contact Form 7 aktiv ist
    if ( defined( 'WPCF7_VERSION' ) ) {
        FGR_AS_Rules::init();
    }
    // Kommentare – nur mit Einstellung „comments“ (Standard aus)
    FGR_AS_Comments::init();
    // Registrierung und WooCommerce-Kasse – nur mit „registration“ bzw. „wc_checkout“ (Standard aus)
    FGR_AS_Woo::init();
    // GiveWP-Spendenformulare – nur mit „givewp“ (Standard aus) und aktivem GiveWP
    FGR_AS_Give::init();
    if ( is_admin() ) {
        require_once FGR_AS_DIR . 'includes/class-fgr-as-admin.php';
        new FGR_AS_Admin();
    }
}, 20 );

if ( defined( 'WP_CLI' ) && WP_CLI ) {
    require_once FGR_AS_DIR . 'includes/class-fgr-as-cli.php';
    WP_CLI::add_command( 'fgr-spam', 'FGR_AS_CLI' );
}
