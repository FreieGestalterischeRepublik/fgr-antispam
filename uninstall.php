<?php
defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

global $wpdb;
$wpdb->query( "DROP TABLE IF EXISTS {$wpdb->prefix}fgr_spamlog" );   // phpcs:ignore WordPress.DB.DirectDatabaseQuery.SchemaChange
$wpdb->query( "DROP TABLE IF EXISTS {$wpdb->prefix}fgr_spamcount" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.SchemaChange
foreach ( [ 'fgr_antispam', 'fgr_antispam_secret', 'fgr_antispam_central', 'fgr_antispam_db', 'external_updates-fgr-antispam' ] as $option ) {
    delete_option( $option );
}
$wpdb->query( "DELETE FROM {$wpdb->options} WHERE option_name LIKE '\\_transient\\_fgr\\_as\\_%' OR option_name LIKE '\\_transient\\_timeout\\_fgr\\_as\\_%'" );
wp_clear_scheduled_hook( 'fgr_antispam_daily' );
wp_clear_scheduled_hook( 'fgr_antispam_refresh' );
