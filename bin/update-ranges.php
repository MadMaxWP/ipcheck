<?php
// Loads the official AWS, Google Cloud and Azure IP ranges into ToolsDB.
// Run daily as a scheduled job. A failed provider keeps its previous data.

require __DIR__ . '/../bootstrap.php';
require __DIR__ . '/../config.php';

ini_set( 'memory_limit', '400M' );

const AWS_URL = 'https://ip-ranges.amazonaws.com/ip-ranges.json';
const GOOGLE_URL = 'https://www.gstatic.com/ipranges/cloud.json';
// Azure publishes a new file name every week, linked from this page.
const AZURE_PAGE = 'https://www.microsoft.com/en-us/download/details.aspx?id=56519';
const AZURE_FILE = '#https://download\.microsoft\.com/download/[^"\'\s<>\\\\]+/ServiceTags_Public_\d{8}\.json#i';

function fetch( string $url ): string {
	$ch = curl_init( $url );
	curl_setopt_array( $ch, [
		CURLOPT_RETURNTRANSFER => true, CURLOPT_FOLLOWLOCATION => true, CURLOPT_MAXREDIRS => 3,
		CURLOPT_CONNECTTIMEOUT => 10, CURLOPT_TIMEOUT => 120, CURLOPT_ENCODING => '',
		CURLOPT_USERAGENT => 'IPCheck/1.0 (https://ipcheck.toolforge.org/)',
	] );
	$body = curl_exec( $ch );
	$status = curl_getinfo( $ch, CURLINFO_RESPONSE_CODE );
	if( !is_string( $body ) || $status !== 200 ) {
		throw new RuntimeException( "HTTP $status " . curl_error( $ch ) );
	}
	return $body;
}

function fetchJson( string $url ): array {
	return json_decode( fetch( $url ), true, 32, JSON_THROW_ON_ERROR );
}

function awsRanges(): array {
	$data = fetchJson( AWS_URL );
	return array_merge( array_column( $data['prefixes'], 'ip_prefix' ), array_column( $data['ipv6_prefixes'], 'ipv6_prefix' ) );
}

function googleRanges(): array {
	$prefixes = fetchJson( GOOGLE_URL )['prefixes'];
	return array_merge( array_column( $prefixes, 'ipv4Prefix' ), array_column( $prefixes, 'ipv6Prefix' ) );
}

function azureRanges(): array {
	if( !preg_match( AZURE_FILE, fetch( AZURE_PAGE ), $match ) ) {
		throw new RuntimeException( 'download link not found' );
	}
	foreach( fetchJson( $match[0] )['values'] as $tag ) {
		if( $tag['name'] === 'AzureCloud' ) { return $tag['properties']['addressPrefixes']; }
	}
	throw new RuntimeException( 'AzureCloud tag not found' );
}

// Turn CIDRs into sorted [ start, end ] hex pairs per family, merging overlaps.
function intervals( array $cidrs ): array {
	$out = [ 4 => [], 6 => [] ];
	foreach( $cidrs as $cidr ) {
		[ $net, $bits ] = explode( '/', $cidr ) + [ 1 => '' ];
		$start = @inet_pton( $net );
		if( $start === false || !ctype_digit( $bits ) || $bits > strlen( $start ) * 8 ) {
			throw new RuntimeException( 'unexpected range format' );
		}
		$mask = '';
		for( $i = 0; $i < strlen( $start ); $i++ ) {
			$mask .= chr( 0xff & ( 0xff00 >> max( 0, min( 8, $bits - 8 * $i ) ) ) );
		}
		$start &= $mask;
		$out[strlen( $start ) === 4 ? 4 : 6][] = [ bin2hex( $start ), bin2hex( $start | ~$mask ) ];
	}
	foreach( $out as &$list ) {
		usort( $list, fn( $a, $b ) => strcmp( $a[0], $b[0] ) );
		$merged = [];
		foreach( $list as [ $start, $end ] ) {
			$last = count( $merged ) - 1;
			if( $last >= 0 && strcmp( $start, $merged[$last][1] ) <= 0 ) {
				if( strcmp( $end, $merged[$last][1] ) > 0 ) { $merged[$last][1] = $end; }
			} else {
				$merged[] = [ $start, $end ];
			}
		}
		$list = $merged;
	}
	return $out;
}

$db = ipcheckToolsDb( ipcheckEnv( 'TOOL_TOOLSDB_USER' ) . $intdbname );
if( $db->connect_errno ) {
	fwrite( STDERR, "ToolsDB connection failed ({$db->connect_errno})\n" );
	exit( 1 );
}
mysqli_report( MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT );
$db->query( 'CREATE TABLE IF NOT EXISTS cloud_ranges (
	range_provider varchar(16) NOT NULL,
	range_family tinyint NOT NULL,
	range_start varbinary(16) NOT NULL,
	range_end varbinary(16) NOT NULL,
	PRIMARY KEY ( range_provider, range_family, range_start )
) ENGINE=InnoDB' );
$db->query( 'CREATE TABLE IF NOT EXISTS cloud_sources (
	src_provider varchar(16) NOT NULL PRIMARY KEY,
	src_fetched int unsigned NOT NULL
) ENGINE=InnoDB' );

$failed = false;
foreach( [ 'aws' => awsRanges( ... ), 'google' => googleRanges( ... ), 'azure' => azureRanges( ... ) ] as $provider => $load ) {
	try {
		$rows = [];
		foreach( intervals( $load() ) as $family => $list ) {
			if( count( $list ) < 10 ) { throw new RuntimeException( "too few IPv$family ranges" ); }
			foreach( $list as [ $start, $end ] ) { $rows[] = "( '$provider', $family, x'$start', x'$end' )"; }
		}
		$db->begin_transaction();
		$db->query( "DELETE FROM cloud_ranges WHERE range_provider = '$provider'" );
		foreach( array_chunk( $rows, 1000 ) as $chunk ) {
			$db->query( 'INSERT INTO cloud_ranges VALUES ' . implode( ',', $chunk ) );
		}
		$db->query( "REPLACE INTO cloud_sources VALUES ( '$provider', " . time() . ' )' );
		$db->commit();
		echo "$provider: " . count( $rows ) . " ranges\n";
	} catch( Throwable $e ) {
		try { $db->rollback(); } catch( Throwable ) {}
		fwrite( STDERR, "$provider: failed, " . $e->getMessage() . "\n" );
		$failed = true;
	}
}
exit( $failed ? 1 : 0 );
