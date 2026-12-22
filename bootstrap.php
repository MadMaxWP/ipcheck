<?php
// Shared setup for the Toolforge build service image.
// Secrets come from `toolforge envvars`, lookups are cached in APCu and
// counters live in ToolsDB. NFS is only read, never written.

require_once __DIR__ . '/vendor/autoload.php';

// Tool home on NFS (needs --mount=all). Falls back to the repo for local use.
define( 'IPCHECK_DATA', rtrim( getenv( 'TOOL_DATA_DIR' ) ?: __DIR__, '/' ) );

// PHP 8.1+ throws mysqli_sql_exception by default; keep the old behavior.
mysqli_report( MYSQLI_REPORT_OFF );

// Cache lifetimes in seconds.
const IPCHECK_TTL_GENERAL = 86400;
const IPCHECK_TTL_SHORT = 3600; // Proxycheck, Wikimedia blocks and failed lookups

// Shared by all PHP workers of the web service, emptied by a restart.
function ipcheckCache(): \Psr\Cache\CacheItemPoolInterface {
	static $cache = null;
	return $cache ??= \Symfony\Component\Cache\Adapter\ApcuAdapter::isSupported()
		? new \Symfony\Component\Cache\Adapter\ApcuAdapter( 'ipcheck' )
		: new \Symfony\Component\Cache\Adapter\ArrayAdapter();
}

function ipcheckPause( string $service, int $seconds ): void {
	$item = ipcheckCache()->getItem( "pause.$service" );
	$item->set( time() + $seconds );
	$item->expiresAfter( $seconds );
	ipcheckCache()->save( $item );
}

function ipcheckEnv( string $name, string $default = '' ): string {
	$value = getenv( $name );
	return $value === false || trim( $value ) === '' ? $default : trim( $value );
}

function ipcheckToolsDb( string $database = '' ): mysqli {
	return new mysqli(
		'tools.db.svc.wikimedia.cloud',
		ipcheckEnv( 'TOOL_TOOLSDB_USER' ),
		ipcheckEnv( 'TOOL_TOOLSDB_PASSWORD' ),
		$database
	);
}

function ipcheckMetaDb(): mysqli {
	return new mysqli(
		'meta.web.db.svc.wikimedia.cloud',
		ipcheckEnv( 'TOOL_REPLICA_USER' ),
		ipcheckEnv( 'TOOL_REPLICA_PASSWORD' ),
		'meta_p'
	);
}

// The session holds the OAuth token, so keep its cookie away from scripts and plain HTTP.
function ipcheckSessionSetup(): void {
	session_name( 'IPCheck' );
	session_set_cookie_params( [
		'lifetime' => 0, 'path' => '/', 'secure' => true, 'httponly' => true, 'samesite' => 'Lax',
	] );
}

function ipcheckTwig(): \Twig\Environment {
	$twig = new \Twig\Environment( new \Twig\Loader\FilesystemLoader( __DIR__ . '/views' ) );
	$twig->addFilter( new \Twig\TwigFilter( 'ago', 'ipcheckAgo' ) );
	return $twig;
}

function ipcheckAgo( string $date ): string {
	$seconds = max( 0, time() - (int)strtotime( $date ) );
	return match( true ) {
		$seconds < 60 => 'just now',
		$seconds < 3600 => intdiv( $seconds, 60 ) . ' min ago',
		$seconds < 86400 => intdiv( $seconds, 3600 ) . ' h ago',
		default => intdiv( $seconds, 86400 ) . ' d ago',
	};
}

// Short commit hash, or an empty string if the image has no .git directory.
function ipcheckVersion(): string {
	$head = trim( (string)@file_get_contents( __DIR__ . '/.git/HEAD' ) );
	if( str_starts_with( $head, 'ref: ' ) ) {
		$head = trim( (string)@file_get_contents( __DIR__ . '/.git/' . substr( $head, 5 ) ) );
	}
	return preg_match( '/^[0-9a-f]{40}$/D', $head ) ? substr( $head, 0, 7 ) : '';
}
