<?php
// Pre-flight check for the built image. Never prints secret values.

require __DIR__ . '/../bootstrap.php';
require __DIR__ . '/../config.php';

$failed = false;
function report( string $label, bool $ok, string $note = '', bool $required = true ): void {
	global $failed;
	if( !$ok && $required ) { $failed = true; }
	echo ( $ok ? 'OK    ' : ( $required ? 'FAIL  ' : 'WARN  ' ) ) . $label . ( $note === '' ? '' : " - $note" ) . "\n";
}

report( 'PHP', true, PHP_VERSION );
report( 'TOOL_DATA_DIR', getenv( 'TOOL_DATA_DIR' ) !== false, IPCHECK_DATA );
report( 'APCu', extension_loaded( 'apcu' ) );
report( 'webhostconfig.php readable', is_readable( IPCHECK_DATA . '/webhostconfig.php' ) );
report( 'whitelist.php readable', is_readable( IPCHECK_DATA . '/whitelist.php' ), '', false );
foreach( [ 'OAUTH_CONSUMER_KEY', 'OAUTH_CONSUMER_SECRET', 'TOOL_TOOLSDB_USER', 'TOOL_TOOLSDB_PASSWORD',
	'TOOL_REPLICA_USER', 'TOOL_REPLICA_PASSWORD' ] as $name ) {
	report( $name, ipcheckEnv( $name ) !== '' );
}
foreach( [ 'PROXYCHECK_KEY', 'VPNAPI_KEY', 'IPHUNTER_KEY', 'IPHUB_KEY', 'IPQS_KEY', 'IPSTACK_KEY',
	'GETIPINTEL_EMAIL' ] as $name ) {
	report( $name, ipcheckEnv( $name ) !== '', '', false );
}
$db = @ipcheckToolsDb();
$ok = !$db->connect_errno && $db->select_db( ipcheckEnv( 'TOOL_TOOLSDB_USER' ) . $intdbname );
report( 'ToolsDB', $ok, $ok ? '' : 'error ' . ( $db->connect_errno ?: $db->errno ) );
foreach( [ 'aws', 'google', 'azure', 'oracle', 'digitalocean', 'linode', 'vultr', 'icloud' ] as $cloud ) {
	$res = $ok ? $db->query( "SELECT src_fetched FROM cloud_sources WHERE src_provider = '$cloud'" ) : false;
	$fetched = $res ? $res->fetch_column() : false;
	report( "$cloud ranges", $fetched !== false && $fetched > time() - 14 * 86400,
		$fetched === false ? 'run update-ranges first' : ipcheckAgo( '@' . $fetched ), false );
}
$db = @ipcheckMetaDb();
report( 'meta_p replica', !$db->connect_errno, $db->connect_errno ? 'error ' . $db->connect_errno : '' );

exit( $failed ? 1 : 0 );
