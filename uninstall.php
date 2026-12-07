<?php
defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

global $wpdb;
$wpdb->query( "DROP TABLE IF EXISTS {$wpdb->prefix}fgr_spamlog" );   // phpcs:ignore WordPress.DB.DirectDatabaseQuery.SchemaChange
$wpdb->query( "DROP TABLE IF EXISTS {$wpdb->prefix}fgr_spamcount" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.SchemaChange
$wpdb->query( "DROP TABLE IF EXISTS {$wpdb->prefix}fgr_spamterms" );  // phpcs:ignore WordPress.DB.DirectDatabaseQuery.SchemaChange
// Die Zentrale (fgr.design) behält ihre Wortliste, damit eine Deinstallation sie nicht versehentlich löscht
if ( ! defined( 'FGR_ANTISPAM_HUB' ) || ! FGR_ANTISPAM_HUB ) {
    $wpdb->query( "DROP TABLE IF EXISTS {$wpdb->prefix}fgr_spamhub" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.SchemaChange
    delete_option( 'fgr_antispam_hub_db' );
}
foreach ( [ 'fgr_antispam', 'fgr_antispam_secret', 'fgr_antispam_central', 'fgr_antispam_db', 'fgr_antispam_ignored', 'fgr_antispam_proposed', 'fgr_antispam_cf7_checked', 'external_updates-fgr-antispam' ] as $option ) {
    delete_option( $option );
}
$wpdb->query( "DELETE FROM {$wpdb->options} WHERE option_name LIKE '\\_transient\\_fgr\\_as\\_%' OR option_name LIKE '\\_transient\\_timeout\\_fgr\\_as\\_%'" );
// IP-Hash an Bestellungen (Kartentest-Schutz, ab v1.8.0) – klassische Bestellungen und HPOS
$wpdb->query( "DELETE FROM {$wpdb->postmeta} WHERE meta_key = '_fgr_as_ip'" );
if ( $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->prefix . 'wc_orders_meta' ) ) ) {
    $wpdb->query( "DELETE FROM {$wpdb->prefix}wc_orders_meta WHERE meta_key = '_fgr_as_ip'" );
}
wp_clear_scheduled_hook( 'fgr_antispam_daily' );
wp_clear_scheduled_hook( 'fgr_antispam_refresh' );
