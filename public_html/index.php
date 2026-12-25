<?php
/*
MIT License

Copyright (c) 2018 SQL at the English Wikipedia ( https://en.wikipedia.org/wiki/User:SQL )

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE. */

require_once __DIR__ . '/../bootstrap.php';
require_once __DIR__ . '/../config.php';
require_once __DIR__ . '/../location.php';

$email = ipcheckEnv( 'GETIPINTEL_EMAIL' );
$iphubkey = ipcheckEnv( 'IPHUB_KEY' );
$ipqualityscorekey = ipcheckEnv( 'IPQS_KEY' );
$purl = ipcheckEnv( 'PORTSCAN_URL' );
$auth = urlencode( ipcheckEnv( 'PORTSCAN_AUTH' ) );

ipcheckSessionSetup();
$dbname = ipcheckEnv( 'TOOL_TOOLSDB_USER' ) . $intdbname;
$mysqli = ipcheckToolsDb();
if( $mysqli->connect_errno ) {
	error_log( 'IPCheck ToolsDB connection failed (' . $mysqli->connect_errno . ')' );
	http_response_code( 503 );
	exit( 'The IPCheck database is temporarily unavailable. Please try again shortly.' );
}
mysqli_query ( $mysqli, "CREATE DATABASE IF NOT EXISTS $dbname;" );
mysqli_select_db( $mysqli, $dbname );

// Run provider lookups at the same time. Each task is a fiber that pauses in
// ipcheckExec() while its request is running, so the lookup code stays sequential.
function ipcheckExec( $ch ) {
	return Fiber::getCurrent() ? Fiber::suspend( $ch ) : curl_exec( $ch );
}

function ipcheckParallel( array $tasks ): void {
	$multi = curl_multi_init();
	$waiting = new SplObjectStorage();
	$next = function( Fiber $fiber, $ch ) use ( $multi, $waiting ) {
		if( $fiber->isTerminated() ) { return; }
		curl_multi_add_handle( $multi, $ch );
		$waiting[$ch] = $fiber;
	};
	foreach( $tasks as $task ) {
		$fiber = new Fiber( $task );
		$next( $fiber, $fiber->start() );
	}
	while( count( $waiting ) ) {
		$status = curl_multi_exec( $multi, $running );
		$done = [];
		while( $info = curl_multi_info_read( $multi ) ) {
			$done[] = [ $info['handle'], $info['result'] === CURLE_OK ];
		}
		if( $status !== CURLM_OK ) {
			$done = [];
			foreach( $waiting as $ch ) { $done[] = [ $ch, false ]; }
		}
		foreach( $done as [ $ch, $ok ] ) {
			$fiber = $waiting[$ch];
			unset( $waiting[$ch] );
			$body = $ok ? (string)curl_multi_getcontent( $ch ) : false;
			curl_multi_remove_handle( $multi, $ch );
			$next( $fiber, $fiber->resume( $body ) );
		}
		if( !$done && curl_multi_select( $multi, 1 ) === -1 ) { usleep( 10000 ); }
	}
}

/**
 * Fetch a URL and decode JSON. Returns an array, or null on any failure.
 */
function fetchJson( $url, $headers = '' ) {
	$context = stream_context_create( array( 'http' => array( 'timeout' => 8, 'header' => $headers ) ) );
	$raw = @file_get_contents( $url, false, $context );
	if( $raw === false ) { return null; }
	$data = json_decode( $raw, TRUE );
	return is_array( $data ) ? $data : null;
}

// IPCheck provider adapters v1. Keep URLs, credentials and remote errors private.
function ipcheckProviderLookup( $provider, $ip, $key, $count = true ) {
	if( !is_string( $key ) || trim( $key ) === '' ) {
		return [ 'error' => 'API key is not configured.' ];
	}
	$key = trim( $key );
	if( preg_match( '/[\x00-\x20\x7f]/', $key ) ) {
		return [ 'error' => 'Invalid API key format.' ];
	}
	if( !function_exists( 'curl_init' ) ) {
		return [ 'error' => 'PHP cURL is unavailable.' ];
	}
	if( !is_string( $ip ) || @inet_pton( $ip ) === false ) {
		return [ 'error' => 'Invalid IP address.' ];
	}
	$headers = [ 'Accept: application/json' ];
	if( $provider === 'vpnapi' ) {
		$bucket = 'vpnapi';
		$url = 'https://vpnapi.io/api/' . $ip . '?key=' . rawurlencode( $key );
	} elseif( $provider === 'iphunter' ) {
		$bucket = 'iphunter';
		$url = 'https://www.iphunter.info:8082/v1/ip/' . $ip;
		$headers[] = 'X-Key: ' . $key;
	} else {
		return [ 'error' => 'Unknown provider.' ];
	}
	if( $count && reportHit( $bucket ) ) {
		return [ 'error' => 'IPCheck local query limit reached.' ];
	}
	try {
		$ch = curl_init( $url );
		if( !$ch || !curl_setopt_array( $ch, [
			CURLOPT_RETURNTRANSFER => true,
			CURLOPT_HTTPHEADER => $headers,
			CURLOPT_USERAGENT => 'IPCheck/1.0 (https://ipcheck.toolforge.org/)',
			CURLOPT_CONNECTTIMEOUT => 3,
			CURLOPT_TIMEOUT => 7,
			CURLOPT_FOLLOWLOCATION => false,
			CURLOPT_SSL_VERIFYPEER => true,
			CURLOPT_SSL_VERIFYHOST => 2,
		] ) ) {
			return [ 'error' => 'Could not initialize provider request.' ];
		}
		$raw = ipcheckExec( $ch );
		$http = (int)curl_getinfo( $ch, CURLINFO_HTTP_CODE );
		$errno = curl_errno( $ch );
		unset( $ch );
	} catch( Throwable $e ) {
		return [ 'error' => 'Provider request failed.' ];
	}
	if( $raw === false || $errno !== 0 ) {
		$reason = match( $errno ) {
			5, 6 => 'DNS lookup failed',
			7 => 'Could not connect to provider',
			28 => 'Provider timed out',
			35, 51, 58, 60, 77, 83, 90 => 'TLS connection or certificate error',
			default => 'Provider connection failed',
		};
		return [ 'error' => "$reason (cURL $errno)." ];
	}
	return ipcheckProviderResult( $provider, $ip, $http, $raw );
}

function ipcheckProviderResult( $provider, $ip, $http, $raw ) {
	if( $http === 429 ) {
		return [ 'error' => 'Provider rate limit reached (HTTP 429).' ];
	}
	if( in_array( $http, [ 401, 402, 403 ], true ) ) {
		return [ 'error' => "Access denied (HTTP $http). Check API key and plan." ];
	}
	if( $http >= 500 ) {
		return [ 'error' => "Provider unavailable (HTTP $http)." ];
	}
	// IPHunter documents IPv4 only and answers IPv6 with HTTP 400.
	if( $provider === 'iphunter' && $http === 400 && str_contains( $ip, ':' ) ) {
		return [ 'result' => [ 'notice' => 'IPHunter did not accept this IPv6 address.' ] ];
	}
	$body = json_decode( $raw, true, 32 );
	// Some services send an error in an HTTP 200 JSON response. Only
	// display fixed local descriptions, never the remote body or URL.
	$code = $body['code'] ?? $body['message'] ?? $body['error'] ?? '';
	$isError = $http !== 200 || ( $body['status'] ?? '' ) === 'error'
		|| !empty( $body['error'] )
		|| ( $provider === 'vpnapi' && !isset( $body['security'] ) && $code !== '' );
	if( $isError ) {
		$code = is_string( $code ) ? strtolower( trim( $code ) ) : '';
		if( $code === 'bad ip range' || $code === 'invalid ip' ) {
			return [ 'error' => "Provider rejected this IP range (HTTP $http)." ];
		}
		if( $code === 'bad params' ) {
			return [ 'error' => "Provider rejected the request parameters (HTTP $http)." ];
		}
		if( preg_match( '/rate limit|quota|request limit|limit exceeded|too many requests/', $code ) ) {
			return [ 'error' => "Provider query limit reached (HTTP $http)." ];
		}
		if( preg_match( '/api[-_ ]?key|bad key|invalid key|unauthori[sz]ed|subscription|expired plan/', $code ) ) {
			return [ 'error' => "Check API key and plan (HTTP $http)." ];
		}
		return [ 'error' => "Provider rejected the request (HTTP $http)." ];
	}
	if( !is_array( $body ) ) {
		return [ 'error' => 'Invalid JSON response (HTTP 200).' ];
	}
	$returned = $provider === 'vpnapi' ? ( $body['ip'] ?? null ) : ( $body['data']['ip'] ?? null );
	if( !is_string( $returned ) || @inet_pton( $returned ) !== @inet_pton( $ip ) ) {
		return [ 'error' => 'Missing or mismatched IP in provider response.' ];
	}
	if( $provider === 'vpnapi' ) {
		$security = $body['security'] ?? null;
		$result = [];
		$labels = [];
		foreach( [ 'vpn' => 'VPN', 'proxy' => 'Proxy', 'tor' => 'Tor', 'relay' => 'Relay' ] as $name => $label ) {
			if( !is_bool( $security[$name] ?? null ) ) {
				return [ 'error' => "Missing or invalid VPNAPI security flag ($name)." ];
			}
			$result[$name] = $security[$name];
			if( $security[$name] ) { $labels[] = $label; }
		}
		$result['vpnOrProxy'] = $result['vpn'] || $result['proxy'];
		$result['type'] = $labels ? implode( ', ', $labels ) : 'None flagged';
		foreach( [ 'city', 'region', 'country' ] as $field ) {
			$value = $body['location'][$field] ?? null;
			if( is_string( $value ) && trim( $value ) !== '' ) { $result['location'][$field] = trim( $value ); }
		}
		$place = ipcheckLocation( $body['location'] ?? [] );
		if( $place ) { $result['coordinates'] = $place; }
		return [ 'result' => $result ];
	}
	$block = $body['data']['block'] ?? null;
	if( ( $body['status'] ?? '' ) !== 'success' || !in_array( $block, [ 0, 1, 2, '0', '1', '2' ], true ) ) {
		return [ 'error' => 'Unexpected IPHunter status or block value.' ];
	}
	$result = [ 'block' => (int)$block ];
	if( is_string( $body['data']['isp'] ?? null ) ) {
		$result['isp'] = $body['data']['isp'];
	}
	return [ 'result' => $result ];
}

function getGlobalEdits( $user ) {
	$res = array( 'edits' => 0, 'age' => 0 );
	if( !$user ) { return( $res ); }
	$userSanitized = urlencode( $user );
	$api = "https://en.wikipedia.org/w/api.php?action=query&format=json&meta=globaluserinfo&guiuser=$userSanitized&guiprop=editcount";
	// Wikimedia APIs expect a User-Agent
	$apiResult = fetchJson( $api, "User-Agent: IPCheck/1.0 (Toolforge tool ipcheck)\r\n" );
	$info = $apiResult['query']['globaluserinfo'] ?? null;
	if( !is_array( $info ) ) { return( $res ); }
	$res['edits'] = (int)( $info['editcount'] ?? 0 );
	if( isset( $info['registration'] ) ) {
		$res['age'] = time() - strtotime( $info['registration'] );
	}
	return( $res );
}

function updateRes( $mysqli, $column, $value ) {
	global $res_id;
	$date = time();
	$column = mysqli_real_escape_string( $mysqli, (string)$column );
	$value = mysqli_real_escape_string( $mysqli, (string)$value );
	$query = "UPDATE results set res_date = '$date', $column = '$value' where res_id = '$res_id';";	
	$res = mysqli_query( $mysqli, $query );
}

// IPCheck results v4
function ipcheckASN( $value ) {
	if( !( is_int( $value ) || is_string( $value ) )
		|| !preg_match( '/^(?:AS)?([0-9]{1,10})$/iD', trim( (string)$value ), $m ) ) { return null; }
	$id = (int)$m[1];
	return $id > 0 && $id < 4294967295 ? "AS$id" : null;
}

function checkWebhost( $pc, $ripe ) {
	$asn = ipcheckASN( $pc['result']['network']['asn'] ?? $ripe['result']['asns'][0]['asn'] ?? null );
	if( $asn === null ) {
		return [ 'notice'=>'Hosting list not checked. No ASN found for this IP.' ];
	}
	foreach( getWebhosts() as $name => $asns ) {
		if( in_array( (int)substr( $asn, 2 ), $asns, true ) ) {
			return [ 'webhost'=>$name, 'asn'=>$asn ];
		}
	}
	$note = "$asn is absent from the local hosting list.";
	if( ( $pc['result']['detections']['hosting'] ?? null ) === true ) {
		$note .= ' Proxycheck flags this IP as hosting.';
	}
	return [ 'webhost'=>false, 'asn'=>$asn, 'notice'=>$note ];
}

// Handle logout before OAuth so it works even when the session is not authorized.
if( ( $_GET['logout'] ?? '' ) === "true" ) {
	if( session_status() !== PHP_SESSION_ACTIVE ) { session_start(); }
	session_destroy();
	header( 'Location: index.php' );
	exit;
}

function ipcheckApiError( $status, $message ) {
	http_response_code( $status );
	header( 'Content-Type: application/json; charset=utf-8' );
	exit( json_encode( [ 'error' => $message ] ) );
}

$apimode = $_GET['api'] ?? '';
if( $apimode !== "true" ) {
	if( isset( $_GET['ip'] ) ) {
		$persist_ip = $_GET['ip'];
	}
	include( "oauth.php" );
} else {
	$key = mysqli_real_escape_string( $mysqli, (string)( $_GET['key'] ?? '' ) );
	$apiq = "select api_user from api where api_key = '$key';";
	$apires = mysqli_query( $mysqli, $apiq );
	if( !$apires || mysqli_num_rows( $apires ) == 0 ) { ipcheckApiError( 403, 'Invalid API Key' ); }
	$row = mysqli_fetch_assoc( $apires );
	$username = $row['api_user'];
	$editcount = 999;
	$age = 99999999;
}


$username = $username ?? '';
$editcount = $editcount ?? 0;
$registration = $registration ?? '';

if( in_array( $username, getWhitelist(), true ) ) {
	$editcount = 999;
	$age = 99999999;
}
$fail = FALSE;
if( !isset( $age ) ) {
	$age = ( $registration !== '' ) ? time() - strtotime( $registration ) : 0;
}
$ageDays = round( $age / 86400, 2 );
if( $editcount < 500 || $age < 2592000 ) { $fail = TRUE; }

if( $fail === TRUE ) {
	$globalEdits = getGlobalEdits( $username );
	if( $globalEdits['edits'] < 500 || $globalEdits['age'] < 2592000 ) {
		$globalAgeDays = round( $globalEdits['age'] / 86400, 2 );
		$globalEditCount = $globalEdits['edits'];
		die( "The requirements to use this tool are more than 500 edits, and your account being over 30 days old. Your account has $editcount locally ($globalEditCount globally), and is only $ageDays old locally ($globalAgeDays globally).\n" );
	}
}

$wikiurl = "https://en.wikipedia.org";
if( isset( $_GET['wiki'] ) ) {
	$meta = ipcheckMetaDb();
	$wname = mysqli_real_escape_string( $meta, $_GET['wiki'] );
	$query = "select url from wiki where is_closed = 0 and dbname = '$wname' limit 1;";
	$r = mysqli_query( $meta, $query );
	$row = $r ? mysqli_fetch_assoc( $r ) : null;
	if( $row && !empty( $row['url'] ) ) { $wikiurl = $row['url']; }
}

//Set up local SQL tables

mysqli_query( $mysqli, "CREATE TABLE IF NOT EXISTS `logging` (
	`log_id` bigint NOT NULL AUTO_INCREMENT,
	`log_user` varchar(512) NOT NULL,
	`log_user_hash` varchar(512) NOT NULL,
	`log_user_ua` varchar(512) NOT NULL,
	`log_search` varchar(512) NOT NULL,
	`log_method` varchar(512) NOT NULL,
	`log_timestamp` varchar(512) NOT NULL,
	`log_cached` bool NOT NULL,
	PRIMARY KEY (`log_id`)
);");

mysqli_query( $mysqli, "CREATE TABLE IF NOT EXISTS `api` (
	`api_id` int(255) NOT NULL AUTO_INCREMENT,
	`api_key` varchar(255) NOT NULL,
	`api_user` varchar(512) NOT NULL,
	PRIMARY KEY (`api_id`)
);" );

mysqli_query( $mysqli, "CREATE TABLE IF NOT EXISTS `results` (
	`res_id` bigint NOT NULL AUTO_INCREMENT,
	`res_ip` varchar(512) NOT NULL,
	`res_date` varchar(512) NOT NULL,
	`res_asn` int(20) NOT NULL,
	`res_asn_wh` int(2) NOT NULL,
	`res_proxycheck` int(2) NOT NULL,
	`res_getipintel` float(20) NOT NULL,
	`res_ipqs_isp` varchar(512) NOT NULL,
	`res_ipqs_proxy` int(2) NOT NULL,
	`res_ipqs_vpn` int(2) NOT NULL,
	`res_ipqs_mobile` int(2) NOT NULL,
	`res_ipqs_recent_abuse` int(2) NOT NULL,
	`res_ipqs_tor` int(2) NOT NULL,
	`res_ipqs_bot` int(2) NOT NULL,
	`res_ipqs_fraudscore` int(10) NOT NULL,
	`res_ipqs_org` varchar(512) NOT NULL,
	`res_iphub_res` int(2) NOT NULL,
	`res_teoh_hosting` int(2) NOT NULL,
	`res_teoh_vpnproxy` int(2) NOT NULL,
	`res_teoh_risk` int(10) NOT NULL,
	`res_teoh_type` varchar(512) NOT NULL,
	`res_iphunter` int(2) NOT NULL,
	`res_ipstack_country` varchar(512) NOT NULL,
	`res_stopforumspam_listed` varchar(512) NOT NULL,
	`res_stopforumspam_freq` varchar(512) NOT NULL,
	`res_stopforumspam_lastseen` varchar(512) NOT NULL,
	`res_stopforumspam_confidence` varchar(512) NOT NULL,
	`res_stopforumspam_country` varchar(512) NOT NULL,
	`res_stopforumspam_delegated` varchar(512) NOT NULL,
	`res_tor` int(2) NOT NULL,
	`res_sorbs` int(2) NOT NULL,
	`res_spamhaus` int(2) NOT NULL,
	`res_spamcop` int(2) NOT NULL,
	PRIMARY KEY (`res_id`)
);");

mysqli_query( $mysqli, "CREATE TABLE IF NOT EXISTS `opinions` (
	`op_id` int(100) auto_increment NOT NULL,
	`op_user_id` varchar(100) NOT NULL,
	`op_opinion` varchar(1000) NOT NULL,
	`op_rationale` blob(2048) NULL,
	`op_date` int(100) NOT NULL,
	PRIMARY KEY( `op_id` )
);" );

mysqli_query( $mysqli, "CREATE TABLE IF NOT EXISTS `api_hits` (
	`hit_service` varchar(64) NOT NULL,
	`hit_type` varchar(8) NOT NULL,
	`hit_period` varchar(16) NOT NULL,
	`hit_count` int unsigned NOT NULL,
	PRIMARY KEY (`hit_service`, `hit_type`, `hit_period`)
);" );

$musername = mysqli_real_escape_string( $mysqli, (string)$username );
$apiq = "select api_key from api where api_user = '$musername';";

$res = mysqli_query( $mysqli, $apiq );
if( !$res || mysqli_num_rows( $res ) == 0 ) {
	$apikey = md5( password_hash( rand() . $username . time(), PASSWORD_DEFAULT ) );
	$ins = "INSERT INTO api( api_key, api_user ) VALUES ( '$apikey', '$musername' );";
	mysqli_query( $mysqli, $ins );
} else {
	$row = mysqli_fetch_assoc( $res );
	$apikey = $row['api_key'];
}

$twig = ipcheckTwig();

$currentver = ipcheckVersion();

function logit( $user, $search, $method, $cached, $mysqli ) {
	$hash = md5( ( $_SERVER['HTTP_ACCEPT_LANGUAGE'] ?? '' ) . ( $_SERVER['HTTP_ACCEPT_ENCODING'] ?? '' ) . ( $_SERVER['HTTP_ACCEPT'] ?? '' ) . ( $_SERVER['HTTP_USER_AGENT'] ?? '' ) . ( $_SERVER['HTTP_DNT'] ?? '' ) );
	$ua = mysqli_real_escape_string( $mysqli, $_SERVER['HTTP_USER_AGENT'] ?? '' );
	$user = mysqli_real_escape_string( $mysqli, (string)$user );
	$search = mysqli_real_escape_string( $mysqli, (string)$search );
	$method = mysqli_real_escape_string( $mysqli, (string)$method );
	$cached = (int)$cached;
	$timestamp = time();
	$insert = "INSERT INTO logging( log_user, log_user_hash, log_user_ua, log_search, log_method, log_timestamp, log_cached ) values ( '$user', '$hash', '$ua', '$search', '$method', '$timestamp', $cached );";
	mysqli_query( $mysqli, $insert );
}

function reportHit( $service ) {
	//Record how many hits to each API service we're using, in ToolsDB.
	global $mysqli;
	$periods = array( 'min' => date( 'Y-m-d H:i' ), 'day' => date( 'Y-m-d' ), 'month' => date( 'Y-m' ) );
	$name = mysqli_real_escape_string( $mysqli, $service );
	$hits = array( 'min' => 0, 'day' => 0, 'month' => 0 );
	$res = mysqli_query( $mysqli, "SELECT hit_type, hit_count FROM api_hits WHERE hit_service = '$name' AND ( ( hit_type = 'min' AND hit_period = '{$periods['min']}' ) OR ( hit_type = 'day' AND hit_period = '{$periods['day']}' ) OR ( hit_type = 'month' AND hit_period = '{$periods['month']}' ) );" );
	while( $res && $row = mysqli_fetch_assoc( $res ) ) { $hits[$row['hit_type']] = (int)$row['hit_count']; }

	$lservice = getLimits();
	$lim = $lservice[$service] ?? array();

	//Check both limits
	foreach( array( array( 'type', 'limit' ), array( 'type2', 'limit2' ) ) as list( $t, $l ) ) {
		$type = $lim[$t] ?? null;
		if( isset( $hits[$type] ) && isset( $lim[$l] ) && $hits[$type] >= $lim[$l] ) { return TRUE; }
	}

	mysqli_query( $mysqli, "INSERT INTO api_hits( hit_service, hit_type, hit_period, hit_count ) VALUES ( '$name', 'min', '{$periods['min']}', 1 ), ( '$name', 'day', '{$periods['day']}', 1 ), ( '$name', 'month', '{$periods['month']}', 1 ) ON DUPLICATE KEY UPDATE hit_count = hit_count + 1;" );
	//Per-minute rows are only needed for the current minute.
	if( mt_rand( 1, 100 ) === 1 ) {
		mysqli_query( $mysqli, "DELETE FROM api_hits WHERE hit_type = 'min' AND hit_period < '{$periods['day']}';" );
	}
	return( FALSE );
}

// IPCheck Wikimedia blocks v1
function ipcheckWmDate( $text ) {
	if( !is_string( $text ) ) { return null; }
	$date = DateTimeImmutable::createFromFormat( '!Y-m-d\TH:i:s\Z', $text, new DateTimeZone( 'UTC' ) );
	return $date && $date->format( 'Y-m-d\TH:i:s\Z' ) === $text ? $date : null;
}

function ipcheckWmDuration( $start, $end ) {
	if( $end === null ) { return 'Indefinite'; }
	$diff = $start->diff( $end );
	$parts = [];
	foreach( [ 'y'=>'year', 'm'=>'month', 'd'=>'day', 'h'=>'hour', 'i'=>'minute', 's'=>'second' ] as $key=>$unit ) {
		$n = $diff->$key;
		if( $n ) { $parts[] = "$n $unit" . ( $n === 1 ? '' : 's' ); }
	}
	return implode( ', ', array_slice( $parts, 0, 2 ) );
}

// Validate the target as an IP or a covering CIDR. Compare the packed bytes
// so compressed and expanded IPv6 forms of the same address are equivalent.
function ipcheckWmTarget( $ip, $target ) {
	if( !is_string( $target ) ) { return null; }
	$parts = explode( '/', trim( $target ), 2 );
	$net = @inet_pton( $parts[0] );
	$addr = @inet_pton( $ip );
	if( $net === false || $addr === false || strlen( $net ) !== strlen( $addr ) ) { return null; }
	if( count( $parts ) === 1 ) { return $net === $addr ? 'ip' : null; }
	if( !preg_match( '/^[0-9]{1,3}$/D', $parts[1] ) ) { return null; }
	$bits = (int)$parts[1];
	if( $bits > strlen( $net ) * 8 ) { return null; }
	$whole = intdiv( $bits, 8 );
	$rest = $bits % 8;
	if( substr( $net, 0, $whole ) !== substr( $addr, 0, $whole ) ) { return null; }
	if( $rest && ( ( ord( $net[$whole] ) ^ ord( $addr[$whole] ) ) >> ( 8 - $rest ) ) !== 0 ) { return null; }
	return $bits === strlen( $net ) * 8 ? 'ip' : 'range';
}

function ipcheckWmBlock( $ip, $item, $now ) {
	if( !is_object( $item ) ) { return null; }
	$target = $item->target ?? $item->address ?? null;
	$kind = ipcheckWmTarget( $ip, $target );
	$id = $item->id ?? null;
	$start = ipcheckWmDate( $item->timestamp ?? null );
	$rawEnd = $item->expiry ?? null;
	$forever = in_array( $rawEnd, [ 'infinity', 'infinite', 'indefinite', 'never' ], true );
	$end = $forever ? null : ipcheckWmDate( $rawEnd );
	if( $kind === null || !( is_string( $id ) || is_int( $id ) )
		|| !preg_match( '/^[1-9][0-9]{0,19}$/D', (string)$id )
		|| !$start || ( !$forever && ( !$end || $end <= $start ) ) ) { return null; }
	if( $end && $end->getTimestamp() <= $now ) { return false; }
	$block = [
		'id'=>(string)$id, 'target'=>trim( $target ), 'kind'=>$kind,
		'by'=>is_string( $item->by ?? null ) ? trim( $item->by ) : '',
		'bywiki'=>is_string( $item->bywiki ?? null ) ? trim( $item->bywiki ) : '',
		'reason'=>is_string( $item->reason ?? null ) ? trim( $item->reason ) : '',
		'timestamp'=>$item->timestamp, 'expiry'=>$forever ? 'infinity' : $rawEnd,
		'start_utc'=>$start->format( 'Y-m-d H:i:s' ) . ' UTC',
		'end_utc'=>$forever ? null : $end->format( 'Y-m-d H:i:s' ) . ' UTC',
		'duration'=>ipcheckWmDuration( $start, $end ),
		'flags'=>[],
	];
	$flags = [ 'anononly'=>'Anonymous users only', 'account-creation-disabled'=>'Account creation disabled', 'block-email'=>'Email disabled' ];
	foreach( $flags as $property=>$label ) {
		if( ( $item->$property ?? null ) === true ) { $block['flags'][] = $label; }
	}
	return $block;
}

function ipcheckWmRequest( $url, $timeoutMs ) {
	try {
		$ch = curl_init( $url );
		if( !$ch || !curl_setopt_array( $ch, [
			CURLOPT_RETURNTRANSFER=>true, CURLOPT_FOLLOWLOCATION=>false,
			CURLOPT_SSL_VERIFYHOST=>2, CURLOPT_SSL_VERIFYPEER=>true,
			CURLOPT_CONNECTTIMEOUT_MS=>min( 5000, $timeoutMs ), CURLOPT_TIMEOUT_MS=>$timeoutMs,
			CURLOPT_HTTPHEADER=>[ 'Accept: application/json' ],
			CURLOPT_USERAGENT=>'IPCheck/4.1 (https://toolsadmin.wikimedia.org/tools/id/ipcheck) PHP-cURL',
		] ) ) { return [ 'error'=>'Could not start the Wikimedia lookup.' ]; }
		$raw = ipcheckExec( $ch );
		$http = (int)curl_getinfo( $ch, CURLINFO_HTTP_CODE );
		$errno = curl_errno( $ch );
		if( $raw === false || $errno ) {
			return [ 'error'=>$errno === 28 ? 'Wikimedia lookup timed out.' : 'Wikimedia connection failed.' ];
		}
		if( $http !== 200 ) { return [ 'error'=>"Wikimedia request failed (HTTP $http)." ]; }
		$body = json_decode( $raw, false, 32 );
		if( !is_object( $body ) || isset( $body->error ) || isset( $body->errors ) || isset( $body->warnings ) ) {
			return [ 'error'=>'Wikimedia did not return a valid block response.' ];
		}
		return [ 'body'=>$body ];
	} catch( Throwable $e ) { return [ 'error'=>'Could not complete the Wikimedia lookup.' ]; }
}

function ipcheckWmFetch( $ip ) {
	$params = [
		'action'=>'query', 'format'=>'json', 'formatversion'=>2, 'list'=>'globalblocks',
		'bgip'=>$ip, 'bglimit'=>'max',
		'bgprop'=>'id|target|by|timestamp|expiry|reason|range',
	];
	$byId = [];
	$next = [];
	$complete = false;
	$warning = null;
	$deadline = microtime( true ) + 6.5;
	for( $page = 0; $page < 3; $page++ ) {
		$remaining = (int)( 1000 * ( $deadline - microtime( true ) ) );
		if( $remaining < 1 ) { break; }
		$url = 'https://meta.wikimedia.org/w/api.php?' . http_build_query( $params + $next, '', '&', PHP_QUERY_RFC3986 );
		$response = ipcheckWmRequest( $url, $remaining );
		if( isset( $response['error'] ) ) {
			if( !$byId ) { return $response; }
			break;
		}
		$body = $response['body'];
		$items = $body->query->globalblocks ?? null;
		if( !is_array( $items ) ) { break; }
		foreach( $items as $item ) {
			$block = ipcheckWmBlock( $ip, $item, time() );
			if( $block === false ) { continue; }
			if( $block === null ) { $warning = 'Some block details could not be verified.'; continue; }
			$byId[$block['id']] = $block;
		}
		if( !property_exists( $body, 'continue' ) ) {
			$complete = ( $body->batchcomplete ?? false ) === true;
			break;
		}
		if( !is_object( $body->continue ) ) { break; }
		$more = (array)$body->continue;
		if( !is_string( $more['bgstart'] ?? null ) || !is_string( $more['continue'] ?? null ) ) { break; }
		$cursor = [ 'continue'=>$more['continue'], 'bgstart'=>$more['bgstart'] ];
		if( $cursor === $next ) { break; }
		$next = $cursor;
	}
	if( !$complete ) { $warning = 'Wikimedia returned an incomplete list of blocks.'; }
	$now = time();
	$until = $now + ( $warning ? 10 : IPCHECK_TTL_SHORT );
	$blocks = [];
	foreach( $byId as $block ) {
		if( $block['expiry'] !== 'infinity' ) {
			$expires = ipcheckWmDate( $block['expiry'] )->getTimestamp();
			if( $expires <= $now ) { continue; }
			$until = min( $until, $expires );
		}
		$blocks[] = $block;
	}
	if( !$blocks && $warning ) { return [ 'error'=>$warning ]; }
	$result = [ 'blocked'=>(bool)$blocks, 'blocks'=>$blocks ];
	if( $warning ) { $result['warning'] = $warning; }
	return [ 'result'=>$result, 'expires_at'=>$until ];
}

// Wiki database names and their URLs
function ipcheckWikiUrls(): array {
	$item = ipcheckCache()->getItem( 'wikis' );
	if( $item->isHit() ) { return $item->get(); }
	$urls = [];
	$meta = ipcheckMetaDb();
	$res = $meta->connect_errno ? false : mysqli_query( $meta, 'select dbname, url from wiki where url is not null;' );
	while( $res && $row = mysqli_fetch_assoc( $res ) ) { $urls[$row['dbname']] = $row['url']; }
	if( $urls ) {
		$item->set( $urls );
		$item->expiresAfter( IPCHECK_TTL_GENERAL );
		ipcheckCache()->save( $item );
	}
	return $urls;
}

// Shorter form of an IPv6 target such as 2A03:B0C0:0:0:0:0:0:0/32
function ipcheckWmTidy( string $target ): string {
	$parts = explode( '/', $target, 2 );
	$parts[0] = inet_ntop( inet_pton( $parts[0] ) );
	return implode( '/', $parts );
}

// Active blocks only say whether they are partial or anonymous only. The other flags are in the
// log entry that set the block, so use the newest one if it still describes the same block.
function ipcheckLocalFlags( $block, array $events ): array {
	$flags = [];
	foreach( [ 'partial'=>'Partial block', 'anononly'=>'Anonymous users only' ] as $property=>$label ) {
		if( ( $block->$property ?? false ) === true ) { $flags[] = $label; }
	}
	foreach( $events as $event ) {
		if( $event->wiki !== $block->wiki || $event->target !== $block->target ) { continue; }
		$ends = [ $event->expiry ?? '', $block->expiry ];
		$same = $ends[0] === $ends[1] || ( !in_array( 'infinity', $ends, true ) && abs( strtotime( $ends[0] ) - strtotime( $ends[1] ) ) <= 5 );
		if( $event->action === 'unblock' || !$same || ( $event->anononly ?? false ) !== ( $block->anononly ?? false ) ) { break; }
		foreach( [ 'nocreate'=>'Account creation disabled', 'noemail'=>'Email disabled', 'nousertalk'=>'Talk page access disabled' ] as $property=>$label ) {
			if( ( $event->$property ?? false ) === true ) { $flags[] = $label; }
		}
		break;
	}
	return $flags;
}

// Local blocks and block history on every public wiki, from https://multiuserinfo.toolforge.org/
function ipcheckLocalBlocks( $ip ) {
	$response = ipcheckWmRequest( 'https://multiuserinfo.toolforge.org/ipinfo?' . http_build_query( [
		'ips'=>$ip, 'detail'=>'blocks|blockhistory|globalblockhistory', 'include_historic_wide_ranges'=>'false',
	], '', '&', PHP_QUERY_RFC3986 ), 8000 );
	if( isset( $response['error'] ) ) { return $response; }
	$data = $response['body']->ips->$ip ?? null;
	if( !is_object( $data ) ) { return [ 'error'=>'Wikimedia did not return a valid block response.' ]; }

	$urls = ipcheckWikiUrls();
	$log = fn( $wiki, $type, $target ) => isset( $urls[$wiki] )
		? $urls[$wiki] . '/w/index.php?' . http_build_query( [ 'title'=>'Special:Log', 'type'=>$type, 'page'=>"User:$target" ] ) : null;
	$date = fn( $text ) => DateTimeImmutable::createFromFormat( '!YmdHis', (string)$text, new DateTimeZone( 'UTC' ) ) ?: null;
	$now = time();
	$until = $now + ( $urls ? IPCHECK_TTL_SHORT : 60 );
	$blocks = $history = $global = [];
	foreach( $data->localblocks ?? [] as $item ) {
		$kind = ipcheckWmTarget( $ip, $item->target ?? null );
		$start = $date( $item->timestamp ?? '' );
		$end = ( $item->expiry ?? '' ) === 'infinity' ? null : $date( $item->expiry ?? '' );
		if( !$kind || !$start || ( !$end && $item->expiry !== 'infinity' ) ) { return [ 'error'=>'Some block details could not be verified.' ]; }
		if( $end ) {
			if( $end->getTimestamp() <= $now ) { continue; }
			$until = min( $until, $end->getTimestamp() );
		}
		$blocks[] = [
			'wiki'=>$item->wiki, 'target'=>ipcheckWmTidy( $item->target ), 'kind'=>$kind,
			'by'=>$item->by ?? '', 'reason'=>$item->reason ?? '',
			'timestamp'=>$start->format( 'Y-m-d\TH:i:s\Z' ), 'expiry'=>$end ? $end->format( 'Y-m-d\TH:i:s\Z' ) : 'infinity',
			'flags'=>ipcheckLocalFlags( $item, $data->blockhistory ?? [] ),
			'log'=>$log( $item->wiki, 'block', $item->target ),
		];
	}
	$active = array_flip( array_column( $blocks, 'wiki' ) );
	// Events are sorted newest first within each wiki.
	foreach( $data->blockhistory ?? [] as $event ) {
		if( !ipcheckWmTarget( $ip, $event->target ?? null ) || !$start = $date( $event->timestamp ?? '' ) ) { continue; }
		$history[$event->wiki] ??= [
			'wiki'=>$event->wiki, 'active'=>isset( $active[$event->wiki] ), 'events'=>0,
			'last_action'=>$event->action, 'last_date'=>$start->format( 'Y-m-d' ), 'targets'=>[],
		];
		$history[$event->wiki]['events']++;
		$history[$event->wiki]['targets'][$event->target] = [ 'target'=>ipcheckWmTidy( $event->target ), 'log'=>$log( $event->wiki, 'block', $event->target ) ];
	}
	foreach( $data->globalblockhistory ?? [] as $event ) {
		if( !ipcheckWmTarget( $ip, $event->target ?? null ) ) { continue; }
		$global[$event->target] = [ 'target'=>ipcheckWmTidy( $event->target ), 'log'=>$log( 'metawiki', 'gblblock', $event->target ) ];
	}
	foreach( $history as &$entry ) { $entry['targets'] = array_values( $entry['targets'] ); }
	unset( $entry );
	$order = fn( $a, $b ) => [ $a['wiki'] !== 'enwiki', $a['wiki'] ] <=> [ $b['wiki'] !== 'enwiki', $b['wiki'] ];
	usort( $blocks, $order );
	usort( $history, $order );
	return [
		'result'=>[ 'blocked'=>(bool)$blocks, 'blocks'=>$blocks, 'history'=>$history, 'globalhistory'=>array_values( $global ) ],
		'expires_at'=>$until,
	];
}

function ipcheckWmRow( $ip, $scope, $force ) {
	$title = $scope === 'global' ? 'Wikimedia global blocks' : 'Blocks on all projects';
	$addr = @inet_pton( $ip );
	if( $addr === false ) { return [ 'title'=>$title, 'error'=>'Invalid IP address.' ]; }
	$ip = inet_ntop( $addr );
	$item = ipcheckCache()->getItem( "wm.$scope." . bin2hex( $addr ) );
	if( !$force && $item->isHit() ) { return $item->get(); }
	$row = [ 'title'=>$title, 'ip'=>$ip ] + ( $scope === 'global' ? ipcheckWmFetch( $ip ) : ipcheckLocalBlocks( $ip ) );
	$row['checked_at'] = gmdate( 'Y-m-d H:i:s' ) . ' UTC';
	$row['expires_at'] ??= time() + 10;
	$item->set( $row );
	$item->expiresAfter( max( 1, $row['expires_at'] - time() ) );
	ipcheckCache()->save( $item );
	return $row;
}

// IPCheck Proxycheck v3
function ipcheckPCParse( $ip, $http, $json ) {
	if( $http !== 200 ) {
		$message = match( $http ) {
			401, 403 => 'Access denied. Check the Proxycheck key and account.',
			429 => 'Proxycheck query or rate limit reached.',
			400 => 'Proxycheck rejected this lookup.',
			default => 'Proxycheck request failed.',
		};
		return [ 'error' => $message . " (HTTP $http)" ];
	}
	$body = json_decode( $json, true, 48 );
	$status = $body['status'] ?? '';
	if( !in_array( $status, [ 'ok', 'warning' ], true ) ) {
		return [ 'error' => 'No valid success response from Proxycheck.' ];
	}
	// The API may return an equivalent, differently compressed IPv6 address.
	$entry = null;
	$packed = @inet_pton( $ip );
	foreach( $body as $addr => $value ) {
		if( $packed !== false && is_string( $addr ) && @inet_pton( $addr ) === $packed ) {
			$entry = $value;
			break;
		}
	}
	$d = $entry['detections'] ?? null;
	if( !is_array( $d ) || !is_bool( $d['anonymous'] ?? null ) ) {
		return [ 'error' => 'Missing or invalid v3 detections for the requested IP.' ];
	}
	$r = [ 'detections' => [], 'operators' => [], 'services' => [] ];
	$r['network'] = [];
	$net = $entry['network'] ?? null;
	if( is_array( $net ) ) {
		foreach( [ 'provider', 'organisation', 'type' ] as $field ) {
			$value = $net[$field] ?? null;
			if( is_string( $value ) && strlen( $value ) <= 255 && trim( $value ) !== ''
				&& !in_array( strtolower( trim( $value ) ), [ 'unknown', 'null' ], true ) ) {
				$r['network'][$field] = trim( $value );
			}
		}
		$asn = ipcheckASN( $net['asn'] ?? null );
		if( $asn !== null ) { $r['network']['asn'] = $asn; }
	}
	$place = ipcheckLocation( $entry['location'] ?? [] );
	if( $place ) { $r['coordinates'] = $place; }
	$labels = [];
	foreach( [ 'anonymous'=>'Anonymous', 'proxy'=>'Proxy', 'vpn'=>'VPN', 'tor'=>'Tor',
			'hosting'=>'Hosting', 'scraper'=>'Scraper', 'compromised'=>'Compromised' ] as $name=>$label ) {
		$flag = $d[$name] ?? null;
		if( $flag === null ) { continue; }
		if( !is_bool( $flag ) ) { return [ 'error' => 'Unexpected Proxycheck detection type.' ]; }
		$r['detections'][$name] = $flag;
		if( $flag && $name !== 'anonymous' ) { $labels[] = $label; }
	}
	// Keep the old combined flag for API clients. The page displays each v3 flag independently.
	$combined = [ $d['proxy'] ?? null, $d['vpn'] ?? null, $d['tor'] ?? null ];
	if( in_array( true, $combined, true ) || !in_array( null, $combined, true ) ) {
		$r['proxy'] = in_array( true, $combined, true );
	}
	if( $labels ) { $r['pctype'] = implode( ', ', $labels ); }
	foreach( [ 'risk'=>'riska', 'confidence'=>'confidence' ] as $field=>$key ) {
		$value = $d[$field] ?? null;
		if( is_int( $value ) && $value >= 0 && $value <= 100 ) { $r[$key] = $value; }
	}
	$seen = $d['last_seen'] ?? null;
	if( is_string( $seen ) && strtotime( $seen ) !== false ) {
		$r['seen'] = gmdate( 'Y-m-d H:i:s', strtotime( $seen ) ) . ' UTC';
	}
	$op = $entry['operator'] ?? null;
	if( is_array( $op ) ) {
		$others = $op['additional_operators'] ?? [];
		$others = is_array( $others ) ? $others : [];
		foreach( array_merge( [ $op ], array_values( $others ) ) as $item ) {
			$name = is_string( $item ) ? $item : ( $item['name'] ?? null );
			if( is_string( $name ) && trim( $name ) !== '' && strlen( $name ) <= 180 && !in_array( strtolower( trim( $name ) ), [ 'unknown', 'null' ], true ) ) {
				$r['operators'][] = trim( $name );
			}
		}
		$r['operators'] = array_values( array_unique( $r['operators'] ) );
		foreach( (array)( $op['services'] ?? [] ) as $service ) {
			if( is_string( $service ) && preg_match( '/^[a-zA-Z0-9 _-]{1,80}$/D', $service ) ) {
				$r['services'][] = str_replace( '_', ' ', $service );
			}
		}
	}
	$now = time();
	$end = $now + IPCHECK_TTL_SHORT;
	$delist = $entry['detection_history']['delist_datetime'] ?? null;
	if( $d['anonymous'] && is_string( $delist ) && ( $dt = strtotime( $delist ) ) !== false ) {
		$end = min( $end, $dt );
	}
	$row = [ 'result'=>$r, 'checked_at'=>gmdate( 'Y-m-d H:i:s', $now ) . ' UTC', 'expires_at'=>$end ];
	if( $status === 'warning' ) { $row['warning'] = 'Proxycheck returned a warning. Check the account dashboard.'; }
	return $row;
}

function ipcheckPCFetch( $ip, $key ) {
	if( !is_string( $ip ) || @inet_pton( $ip ) === false ) { return [ 'error'=>'Invalid IP address.' ]; }
	if( !is_string( $key ) || trim( $key ) === '' ) { return [ 'error'=>'Proxycheck API key is missing.' ]; }
	$url = 'https://proxycheck.io/v3/' . $ip . '?key=' . rawurlencode( trim( $key ) ) . '&ver=24-June-2026&p=0';
	try {
		$ch = curl_init( $url );
		if( !$ch || !curl_setopt_array( $ch, [
			CURLOPT_RETURNTRANSFER=>true, CURLOPT_FOLLOWLOCATION=>false,
			CURLOPT_CONNECTTIMEOUT=>3, CURLOPT_TIMEOUT=>7,
			CURLOPT_SSL_VERIFYPEER=>true, CURLOPT_SSL_VERIFYHOST=>2,
			CURLOPT_HTTPHEADER=>[ 'Accept: application/json' ],
			CURLOPT_USERAGENT=>'IPCheck/1.0 (https://toolsadmin.wikimedia.org/tools/id/ipcheck)',
		] ) ) { return [ 'error'=>'Could not initialize Proxycheck request.' ]; }
		$raw = ipcheckExec( $ch );
		$http = (int)curl_getinfo( $ch, CURLINFO_HTTP_CODE );
		$errno = curl_errno( $ch );
		unset( $ch );
		if( $raw === false || $errno ) { return [ 'error'=>"Proxycheck connection failed (cURL $errno)." ]; }
		return ipcheckPCParse( $ip, $http, $raw );
	} catch( Throwable $e ) {
		return [ 'error'=>'Proxycheck request could not be completed.' ];
	}
}

// Do not extend the shared cache for all other providers when one result expires.
function ipcheckPCRow( $ip, $key, $mysqli, $force ) {
	$title = [ 'title'=>'proxycheck.io', 'version'=>3 ];
	$addr = @inet_pton( $ip );
	if( $addr === false ) { return $title + [ 'error'=>'Invalid IP address.' ]; }
	$item = ipcheckCache()->getItem( 'pc.' . bin2hex( $addr ) );
	if( !$force && $item->isHit() ) { return $item->get(); }
	if( !is_string( $key ) || trim( $key ) === '' ) { return $title + [ 'error'=>'Proxycheck API key is missing.' ]; }
	if( reportHit( 'proxycheck-io' ) ) {
		$row = $title + [ 'error'=>'IPCheck local query limit reached.' ];
	} else {
		$row = $title + ipcheckPCFetch( $ip, $key );
	}
	if( isset( $row['result']['proxy'] ) ) {
		updateRes( $mysqli, 'res_proxycheck', (int)$row['result']['proxy'] );
	}
	if( !isset( $row['expires_at'] ) ) { $row['expires_at'] = time() + 60; }
	$item->set( $row );
	$item->expiresAfter( max( 1, $row['expires_at'] - time() ) );
	ipcheckCache()->save( $item );
	return $row;
}

// IPCheck lookup status v2
function ipcheckSourceJson( $source, $ip, $key = '' ) {
	if( !is_string( $ip ) || @inet_pton( $ip ) === false ) {
		return [ 'error' => 'Invalid IP address.' ];
	}
	if( $source === 'ipstack' ) {
		if( !is_string( $key ) || trim( $key ) === '' ) {
			return [ 'error' => 'ipstack API key is not configured.' ];
		}
		$url = 'https://api.ipstack.com/' . $ip . '?access_key=' . rawurlencode( trim( $key ) );
	} elseif( $source === 'stopforumspam' ) {
		$url = 'https://api.stopforumspam.org/api?ip=' . rawurlencode( $ip ) . '&json';
	} elseif( $source === 'dshield' ) {
		$url = 'https://isc.sans.edu/api/ip/' . $ip . '?json';
		if( ipcheckCache()->getItem( 'pause.dshield' )->isHit() ) {
			return [ 'error' => 'DShield rate limit reached. Try again in five minutes.' ];
		}
	} else {
		return [ 'error' => 'Unknown service.' ];
	}
	try {
		$ch = curl_init( $url );
		if( !$ch || !curl_setopt_array( $ch, [
			CURLOPT_RETURNTRANSFER => true, CURLOPT_FOLLOWLOCATION => false,
			CURLOPT_CONNECTTIMEOUT => 3, CURLOPT_TIMEOUT => 7,
			CURLOPT_SSL_VERIFYPEER => true, CURLOPT_SSL_VERIFYHOST => 2,
			CURLOPT_HTTPHEADER => [ 'Accept: application/json' ],
			CURLOPT_USERAGENT => 'IPCheck/1.0 (https://toolsadmin.wikimedia.org/tools/id/ipcheck)',
		] ) ) {
			return [ 'error' => 'Unable to start provider request.' ];
		}
		$raw = ipcheckExec( $ch );
		$http = (int)curl_getinfo( $ch, CURLINFO_HTTP_CODE );
		$errno = curl_errno( $ch );
		unset( $ch );
	} catch( Throwable $e ) {
		return [ 'error' => 'Unable to run provider request. Check PHP cURL.' ];
	}
	if( $raw === false || $errno ) {
		$reason = match( $errno ) {
			6 => 'DNS lookup failed', 7 => 'Connection failed', 28 => 'Request timed out',
			35, 60, 77 => 'TLS verification or connection failed', default => 'Request failed',
		};
		return [ 'error' => "$reason (cURL $errno)." ];
	}
	// ipstack may return the same JSON error with either 200 or 429.
	$body = json_decode( $raw, true, 32 );
	if( $source === 'ipstack' && ( $http === 429 || isset( $body['error'] ) || ( $body['success'] ?? null ) === false ) ) {
		$code = $body['error']['code'] ?? $body['code'] ?? null;
		$code = is_numeric( $code ) ? (int)$code : 0;
		$type = $body['error']['type'] ?? $body['type'] ?? '';
		$monthly = $type === 'usage_limit_reached' || $code === 104;
		$limited = $type === 'rate_limit_reached';
		if( $monthly || $limited || $http === 429 ) {
			// Back off instead of sending another request on every page load.
			$delay = $monthly ? 86400 : 300;
			ipcheckPause( 'ipstack', $delay );
		}
		$msg = match( true ) {
			$monthly => 'ipstack monthly quota exhausted.',
			$limited => 'ipstack short-term rate limit reached.',
			$http === 429 => 'ipstack limit reached. Check monthly usage in the dashboard.',
			$code === 101, in_array( $type, [ 'invalid_access_key', 'missing_access_key' ], true ) => 'Check the ipstack access key.',
			$type === 'inactive_user' => 'The ipstack account is inactive.',
			$type === 'https_access_restricted' => 'The ipstack plan does not allow HTTPS.',
			$code === 105 => 'Check the permissions of the ipstack plan.',
			default => 'ipstack rejected this lookup.',
		};
		return [ 'error' => $msg . " (HTTP $http" . ( $code ? ", code $code" : '' ) . ')' ];
	}
	if( $http === 429 ) {
		if( $source === 'dshield' ) { ipcheckPause( 'dshield', 300 ); }
		return [ 'error' => 'Provider rate limit reached (HTTP 429).' ];
	}
	if( $http !== 200 ) {
		return [ 'error' => "Provider request failed (HTTP $http)." ];
	}
	if( !is_array( $body ) || isset( $body['error'] ) || ( $body['success'] ?? true ) === false ) {
		return [ 'error' => 'Invalid or unsuccessful provider response.' ];
	}
	if( $source === 'ipstack' ) {
		if( !is_string( $body['ip'] ?? null ) || @inet_pton( $body['ip'] ) !== inet_pton( $ip ) ) {
			return [ 'error' => 'Missing or mismatched IP in ipstack response.' ];
		}
		$location = [];
		foreach( [ 'city'=>'city', 'region_name'=>'state', 'zip'=>'zip', 'country_name'=>'country' ] as $field => $name ) {
			$v = $body[$field] ?? null;
			if( ( is_string( $v ) || is_int( $v ) ) && trim( (string)$v ) !== '' ) {
				$location[$name] = trim( (string)$v );
			}
		}
		$place = ipcheckLocation( $body );
		if( $place ) { $location['coordinates'] = $place; }
		return [ 'result' => $location ?: [ 'notice' => 'ipstack returned no location for this IP.' ] ];
	}
	if( $source === 'stopforumspam' ) {
		$row = $body['ip'] ?? null;
		if( !in_array( $body['success'] ?? null, [ 1, '1', true ], true ) || !is_array( $row )
			|| !in_array( $row['appears'] ?? null, [ 0, 1, '0', '1', false, true ], true ) ) {
			return [ 'error' => 'No valid IP result from StopForumSpam.' ];
		}
		$result = [ 'appears' => (int)$row['appears'] ];
		if( $result['appears'] ) {
			foreach( [ 'frequency'=>'frequency', 'lastseen'=>'lastseen', 'confidence'=>'confidence',
				'country'=>'sfscountry', 'delegated'=>'delegated' ] as $key => $field ) {
				$v = $row[$key] ?? null;
				if( is_string( $v ) || is_int( $v ) || is_float( $v ) ) { $result[$field] = $v; }
			}
		}
		return [ 'result' => $result ];
	}
	// SANS ISC returns numeric counts, including zero. Older versions wrap them in "ip".
	$d = isset( $body['ip'] ) && is_array( $body['ip'] ) ? $body['ip'] : $body;
	$number = $d['number'] ?? ( is_string( $d['ip'] ?? null ) ? $d['ip'] : null );
	if( $number !== null && ( !is_string( $number ) || @inet_pton( $number ) !== inet_pton( $ip ) ) ) {
		// Never show data that belongs to another address.
		return str_contains( $ip, ':' )
			? [ 'result' => [ 'notice' => 'DShield has no usable result for this IPv6 address.' ] ]
			: [ 'error' => 'Mismatched IP in DShield response.' ];
	}
	if( isset( $d['error'] ) || ( $d['status'] ?? '' ) === 'error' ) {
		return [ 'error' => 'DShield could not process this lookup.' ];
	}
	$result = [];
	foreach( [ 'attacks', 'count' ] as $field ) {
		$n = $d[$field] ?? null;
		if( $n === null || $n === '' || $n === [] ) { continue; }
		if( !( is_int( $n ) || is_string( $n ) ) || !preg_match( '/^[0-9]{1,18}$/D', (string)$n ) ) {
			return [ 'error' => 'Unexpected DShield count format.' ];
		}
		$result[$field] = (int)$n;
	}
	$feeds = [];
	if( !empty( $d['threatfeeds'] ) && !is_array( $d['threatfeeds'] ) ) {
		return [ 'error' => 'Unexpected DShield feed format.' ];
	}
	foreach( (array)( $d['threatfeeds'] ?? [] ) as $id => $feed ) {
		if( !is_array( $feed ) ) { continue; }
		$name = is_string( $id ) ? $id : ( $feed['name'] ?? null );
		if( !is_string( $name ) || $name === '' ) { continue; }
		$last = $feed['lastseen'] ?? '';
		$feeds[] = $name . ( is_string( $last ) && $last !== '' ? " (last seen $last)" : '' );
	}
	if( $feeds ) { $result['tfeeds'] = implode( ', ', $feeds ); }
	if( !$result && !empty( $d['threatfeeds'] ) ) {
		return [ 'error' => 'DShield returned unreadable threat feeds.' ];
	}
	if( !$result && $number === null ) { return [ 'error' => 'Unrecognized DShield response.' ]; }
	return [ 'result' => $result ?: [ 'notice' => 'No activity data returned.' ] ];
}

function ipcheckZen( $ip ) {
	$packed = is_string( $ip ) ? @inet_pton( $ip ) : false;
	if( $packed === false ) { return [ 'error' => 'Invalid IP address.' ]; }
	$parts = strlen( $packed ) === 4 ? explode( '.', $ip ) : str_split( bin2hex( $packed ) );
	$name = implode( '.', array_reverse( $parts ) ) . '.zen.spamhaus.org.';
	$records = @dns_get_record( $name, DNS_A );
	if( $records === false ) { return [ 'error' => 'Spamhaus DNS lookup failed.' ]; }
	if( $records === [] ) {
		return [ 'result' => [ 'entries' => [], 'notice' => 'No listing returned by Spamhaus ZEN.' ], 'score' => 0 ];
	}
	$labels = [
		'127.0.0.2'=>'SBL', '127.0.0.3'=>'CSS', '127.0.0.4'=>'XBL',
		'127.0.0.9'=>'DROP', '127.0.0.10'=>'PBL (ISP policy)',
		'127.0.0.11'=>'PBL (Spamhaus policy)', '127.0.0.30'=>'BCL',
	];
	$entries = [];
	$score = 0;
	foreach( $records as $r ) {
		$a = $r['ip'] ?? null;
		if( !is_string( $a ) || !isset( $labels[$a] ) ) {
			$reason = match( $a ) {
				'127.255.255.252' => 'Spamhaus rejected the DNSBL name.',
				'127.255.255.254' => 'Spamhaus rejected the DNS resolver.',
				'127.255.255.255' => 'Spamhaus query limit reached.',
				default => 'Unrecognized Spamhaus DNS response.',
			};
			return [ 'error' => $reason ];
		}
		$entries[] = $a . ' - ' . $labels[$a];
		$score += in_array( $a, [ '127.0.0.10', '127.0.0.11' ], true ) ? -1 : 1;
	}
	return [ 'result' => [ 'entries' => $entries ], 'score' => $score ];
}

// Validate the response before recording any negative result.
function ipcheckV4Request( $url, $headers = [] ) {
	try {
		$ch = curl_init( $url );
		if( !$ch || !curl_setopt_array( $ch, [
			CURLOPT_RETURNTRANSFER=>true, CURLOPT_FOLLOWLOCATION=>false,
			CURLOPT_CONNECTTIMEOUT=>3, CURLOPT_TIMEOUT=>8,
			CURLOPT_SSL_VERIFYPEER=>true, CURLOPT_SSL_VERIFYHOST=>2,
			CURLOPT_HTTPHEADER=>array_merge( [ 'Accept: application/json' ], $headers ),
			CURLOPT_USERAGENT=>'IPCheck/4 (https://toolsadmin.wikimedia.org/tools/id/ipcheck)',
		] ) ) { return [ 'error'=>'Could not initialize lookup.' ]; }
		$raw = ipcheckExec( $ch );
		$http = (int)curl_getinfo( $ch, CURLINFO_HTTP_CODE );
		$errno = curl_errno( $ch );
		if( $raw === false || $errno ) { return [ 'error'=>"Connection failed (cURL $errno)." ]; }
		if( $http !== 200 ) {
			$why = match( $http ) {
				401, 403 => 'Access denied.',
				429 => 'Provider rate limit reached.',
				default => 'Lookup failed.',
			};
			return [ 'error'=>"$why (HTTP $http)" ];
		}
		$data = json_decode( $raw, true, 48 );
		if( !is_array( $data ) || array_is_list( $data ) ) { return [ 'error'=>'Invalid JSON response.' ]; }
		// Associative decoding otherwise makes an empty JSON object look like an empty list.
		if( ( $data['relays'] ?? null ) === [] && !is_array( json_decode( $raw, false, 48 )->relays ?? null ) ) {
			return [ 'error'=>'Invalid Tor relay list.' ];
		}
		return [ 'data'=>$data ];
	} catch( Throwable $e ) {
		return [ 'error'=>'Could not complete lookup.' ];
	}
}

function ipcheckV4SameIP( $ip, $echoed ) {
	return is_string( $echoed ) && @inet_pton( $echoed ) === inet_pton( $ip );
}

function ipcheckIntel( $ip, $email ) {
	if( !is_string( $email ) || trim( $email ) === '' ) { return [ 'error'=>'Contact email missing.' ]; }
	$query = http_build_query( [ 'ip'=>$ip, 'contact'=>trim( $email ), 'flags'=>'f', 'format'=>'json' ] );
	$response = ipcheckV4Request( 'https://check.getipintel.net/check.php?' . $query );
	if( isset( $response['error'] ) ) { return $response; }
	$data = $response['data'];
	$value = $data['result'] ?? null;
	if( ( $data['status'] ?? '' ) !== 'success' || !is_numeric( $value )
		|| !is_finite( (float)$value ) || $value < 0 || $value > 1
		|| ( isset( $data['queryIP'] ) && !ipcheckV4SameIP( $ip, $data['queryIP'] ) ) ) {
		return [ 'error'=>'No valid GetIPIntel prediction returned.' ];
	}
	$chance = round( (float)$value * 100, 3 );
	return [ 'result'=>[ 'chance'=>$chance == 0 ? '0.0' : $chance ] ];
}

function ipcheckHub( $ip, $key ) {
	if( !is_string( $key ) || trim( $key ) === '' || preg_match( '/[\x00-\x1f]/', $key ) ) {
		return [ 'error'=>'IPHub key missing or invalid.' ];
	}
	$response = ipcheckV4Request( 'https://v2.api.iphub.info/ip/' . $ip, [ 'X-Key: ' . trim( $key ) ] );
	if( isset( $response['error'] ) ) { return $response; }
	$data = $response['data'];
	$block = $data['block'] ?? null;
	if( !ipcheckV4SameIP( $ip, $data['ip'] ?? null ) || !empty( $data['error'] )
		|| !in_array( $block, [ 0, 1, 2, '0', '1', '2' ], true ) ) {
		return [ 'error'=>'Missing or unexpected IPHub result.' ];
	}
	$result = [ 'block'=>(int)$block ];
	if( is_string( $data['isp'] ?? null ) && trim( $data['isp'] ) !== '' ) {
		$result['isp'] = trim( $data['isp'] );
	}
	return [ 'result'=>$result ];
}

// open ports seen by shodan's own weekly scans, nothing is scanned from here
function ipcheckInternetDb( $ip ) {
	$response = ipcheckV4Request( 'https://internetdb.shodan.io/' . $ip );
	$error = $response['error'] ?? '';
	if( str_contains( $error, '(HTTP 404)' ) ) { return [ 'result'=>[ 'notice'=>'Shodan has seen no open ports on this IP.' ] ]; }
	if( str_contains( $ip, ':' ) && preg_match( '/\(HTTP 4(00|22)\)/', $error ) ) {
		return [ 'result'=>[ 'notice'=>'InternetDB did not accept this IPv6 address.' ] ];
	}
	if( $error !== '' ) { return $response; }
	$data = $response['data'];
	if( !ipcheckV4SameIP( $ip, $data['ip'] ?? null ) || !is_array( $data['ports'] ?? null ) ) {
		return [ 'error'=>'No valid InternetDB result returned.' ];
	}
	$list = fn( $key, $pattern ) => array_slice( array_values( array_filter( (array)( $data[$key] ?? [] ),
		fn( $v ) => is_string( $v ) && preg_match( $pattern, $v ) ) ), 0, 10 );
	return [ 'result'=>[
		'ports' => array_values( array_filter( $data['ports'], 'is_int' ) ),
		'tags' => $list( 'tags', '/^[a-z0-9 _-]{1,40}$/Di' ),
		'hostnames' => $list( 'hostnames', '/^[a-z0-9._-]{1,253}$/Di' ),
	] ];
}

function ipcheckAbuseIpDb( $ip, $key ) {
	if( trim( $key ) === '' ) { return [ 'error'=>'AbuseIPDB API key is missing.' ]; }
	$response = ipcheckV4Request( 'https://api.abuseipdb.com/api/v2/check?' . http_build_query( [ 'ipAddress'=>$ip, 'maxAgeInDays'=>90 ] ), [ 'Key: ' . trim( $key ) ] );
	if( isset( $response['error'] ) ) { return $response; }
	$data = $response['data']['data'] ?? null;
	$score = $data['abuseConfidenceScore'] ?? null;
	if( !ipcheckV4SameIP( $ip, $data['ipAddress'] ?? null ) || !is_int( $score ) || $score < 0 || $score > 100 || !is_int( $data['totalReports'] ?? null ) ) {
		return [ 'error'=>'No valid AbuseIPDB result returned.' ];
	}
	$last = $data['lastReportedAt'] ?? null;
	$last = is_string( $last ) ? strtotime( $last ) : false;
	return [ 'result'=>[
		'score' => $score,
		'reports' => $data['totalReports'],
		'reporters' => (int)( $data['numDistinctUsers'] ?? 0 ),
		'last_report' => $last ? gmdate( 'Y-m-d H:i:s', $last ) . ' UTC' : null,
		'usage' => is_string( $data['usageType'] ?? null ) ? $data['usageType'] : null,
	] ];
}

function checkSpamcop( $ip ) {
	if( !filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) ) {
		return [ 'result'=>[ 'notice'=>'SpamCop lookup available for IPv4 only.' ] ];
	}
	$name = implode( '.', array_reverse( explode( '.', $ip ) ) ) . '.bl.spamcop.net.';
	try { $records = @dns_get_record( $name, DNS_A ); } catch( Throwable $e ) { $records = false; }
	if( $records === false ) { return [ 'error'=>'SpamCop DNS lookup failed.' ]; }
	if( $records === [] ) { return [ 'result'=>[ 'listed'=>false ] ]; }
	foreach( $records as $row ) {
		if( ( $row['ip'] ?? null ) === '127.0.0.2' ) { return [ 'result'=>[ 'listed'=>true ] ]; }
	}
	return [ 'error'=>'Unrecognized SpamCop DNS response.' ];
}

function checkTor( $ip ) {
	$packed = inet_pton( $ip );
	$response = ipcheckV4Request( 'https://onionoo.torproject.org/summary?search=' . rawurlencode( inet_ntop( $packed ) ) );
	if( isset( $response['error'] ) ) { return $response; }
	$relays = $response['data']['relays'] ?? null;
	$bad = [ 'error'=>'Incomplete Tor relay response.' ];
	if( !is_array( $relays ) || !array_is_list( $relays ) || !empty( $response['data']['error'] ) ) { return $bad; }
	$incomplete = false;
	foreach( $relays as $relay ) {
		$addresses = $relay['a'] ?? null;
		if( !is_array( $addresses ) || !$addresses || !array_is_list( $addresses ) ) { $incomplete = true; continue; }
		foreach( $addresses as $addr ) {
			$bin = is_string( $addr ) ? @inet_pton( trim( $addr, '[]' ) ) : false;
			if( $bin === false ) { $incomplete = true; continue; }
			if( $bin === $packed ) { return [ 'result'=>[ 'tornode'=>true ] ]; }
		}
	}
	return $incomplete ? $bad : [ 'result'=>[ 'tornode'=>false ] ];
}

// Published cloud ranges, refreshed daily by bin/update-ranges.php.
// Ranges are disjoint per provider, so only the closest start can match.
// Returns null when the provider has no data from the last 14 days.
function ipcheckCloudMatch( $mysqli, $provider, $addr ) {
	$res = mysqli_query( $mysqli, "SELECT 1 FROM cloud_sources WHERE src_provider = '$provider' AND src_fetched > " . ( time() - 14 * 86400 ) . ";" );
	if( !$res || mysqli_num_rows( $res ) === 0 ) { return null; }
	$family = strlen( $addr ) === 4 ? 4 : 6;
	$hex = bin2hex( $addr );
	$res = mysqli_query( $mysqli, "SELECT HEX( range_end ) AS end FROM cloud_ranges WHERE range_provider = '$provider' AND range_family = $family AND range_start <= x'$hex' ORDER BY range_start DESC LIMIT 1;" );
	if( !$res ) { return null; }
	$row = mysqli_fetch_assoc( $res );
	return $row !== null && strcmp( strtolower( $row['end'] ), $hex ) >= 0;
}

function ipcheckCloud( $mysqli, $ip ) {
	$addr = @inet_pton( $ip );
	if( $addr === false ) { return [ 'error'=>'Invalid IP address.' ]; }
	$found = $absent = $unknown = [];
	$providers = [ 'aws'=>'AWS', 'google'=>'Google Cloud', 'azure'=>'Azure', 'oracle'=>'Oracle Cloud',
		'digitalocean'=>'DigitalOcean', 'linode'=>'Linode', 'vultr'=>'Vultr' ];
	foreach( $providers as $id=>$label ) {
		$match = ipcheckCloudMatch( $mysqli, $id, $addr );
		if( $match === null ) { $unknown[] = $label; }
		elseif( $match ) { $found[] = $label; }
		else { $absent[] = $label; }
	}
	$result = [];
	if( $found ) { $result['cloud'] = implode( ', ', $found ) . ' — published IP range'; }
	$notes = [];
	if( !$found && $absent ) { $notes[] = 'No matching published range for ' . implode( ', ', $absent ) . '.'; }
	if( $unknown ) { $notes[] = 'Current ranges unavailable for ' . implode( ', ', $unknown ) . '.'; }
	if( $notes ) { $result['notice'] = implode( ' ', $notes ); }
	return [ 'result'=>$result ];
}

function ipcheckRelay( $mysqli, $ip ) {
	$match = ipcheckCloudMatch( $mysqli, 'icloud', inet_pton( $ip ) );
	return $match === null ? [ 'error'=>'Current Private Relay list unavailable.' ] : [ 'result'=>[ 'icloudrelay'=>$match ] ];
}

function ipcheckRipe( $ip ) {
	$response = ipcheckV4Request( 'https://stat.ripe.net/data/prefix-overview/data.json?resource=' . rawurlencode( $ip ) . '&sourceapp=toolforge-ipcheck' );
	if( isset( $response['error'] ) ) { return $response; }
	$data = $response['data']['data'] ?? null;
	if( ( $response['data']['status'] ?? '' ) !== 'ok' || !is_bool( $data['announced'] ?? null ) || !is_array( $data['asns'] ?? null ) ) {
		return [ 'error'=>'No valid RIPEstat result returned.' ];
	}
	if( !$data['announced'] ) { return [ 'result'=>[ 'announced'=>false, 'notice'=>'This IP is not announced on the internet.' ] ]; }
	$asns = [];
	foreach( $data['asns'] as $row ) {
		$asn = ipcheckASN( $row['asn'] ?? null );
		if( $asn !== null ) { $asns[] = [ 'asn'=>$asn, 'holder'=>is_string( $row['holder'] ?? null ) ? $row['holder'] : '' ]; }
	}
	$prefix = is_string( $data['resource'] ?? null ) && ipcheckWmTarget( $ip, $data['resource'] ) !== null ? $data['resource'] : null;
	if( !$asns || $prefix === null ) { return [ 'error'=>'No valid RIPEstat result returned.' ]; }
	return [ 'result'=>[ 'announced'=>true, 'prefix'=>$prefix, 'asns'=>$asns ] ];
}

// Count the sources that call this IP a VPN, proxy or Tor node.
// Sources without a usable answer are left out, and so is the inconclusive
// block value 2 of IPHub and IPHunter. Their value 1 only means non-residential.
function ipcheckSummary( $out ) {
	$r = fn( $id ) => $out[$id]['result'] ?? [];
	$pc = $r( 'proxycheck' )['detections'] ?? null;
	$ipqs = $r( 'ipQualityScore' );
	$vpnapi = $r( 'vpnapi' );
	$votes = [
		'proxycheck' => $pc === null ? null : in_array( true, [ $pc['proxy'] ?? null, $pc['vpn'] ?? null, $pc['tor'] ?? null ], true ),
		'getIPIntel' => isset( $r( 'getIPIntel' )['chance'] ) ? $r( 'getIPIntel' )['chance'] > 90 : null,
		'ipQualityScore' => isset( $ipqs['proxy'] ) ? $ipqs['proxy'] || $ipqs['vpn'] || $ipqs['tor'] : null,
		'ipHub' => [ false, true ][$r( 'ipHub' )['block'] ?? 2] ?? null,
		'vpnapi' => isset( $vpnapi['vpnOrProxy'] ) ? $vpnapi['vpnOrProxy'] || $vpnapi['tor'] : null,
		'ipHunter' => [ false, true ][$r( 'ipHunter' )['block'] ?? 2] ?? null,
		'tor' => $r( 'tor' )['tornode'] ?? null,
	];
	$votes = array_filter( $votes, 'is_bool' );
	$flagged = array_keys( array_filter( $votes ) );
	return [ 'flagged'=>count( $flagged ), 'checked'=>count( $votes ),
		'sources'=>array_map( fn( $id ) => $out[$id]['title'] . ( str_starts_with( $id, 'ipHu' ) ? ' (non-residential)' : '' ), $flagged ) ];
}

if( isset( $theip ) ) { $ip = $theip; } else { $ip = $_GET['ip'] ?? ''; }

$ip = trim( (string)$ip );

$ipError = '';
if( $ip !== '' && @inet_pton( $ip ) === FALSE ) {
	$ipError = 'This is not a valid IP address. Ranges are not supported.';
} elseif( $ip !== '' && filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_GLOBAL_RANGE ) === FALSE ) {
	$ipError = 'This is a private or reserved IP address.';
}
if ( $ip === '' || $ipError !== '' ) {
	if( $apimode === 'true' ) { ipcheckApiError( 400, $ipError ?: 'No IP address given.' ); }
    echo $twig->render( 'base.html.twig', [
		'username' => $username,
		'editcount' => $editcount,
		'registration' => $registration,
        'ip' => $ip,
		'iperror' => $ipError,
		'apikey' => $apikey,
		'currentver' => $currentver,
        'portscan' => isset( $_GET['portscan'] ),
    ] );
    exit;
}

$san_ip = mysqli_real_escape_string( $mysqli, $ip );
$res_id_query = "select res_id from results where res_ip = '$san_ip';";
$res_id_result = mysqli_query( $mysqli, $res_id_query );

if( !$res_id_result || mysqli_num_rows( $res_id_result ) < 1 ) {
	$res_id_update = "insert into results ( res_ip ) values( '$san_ip' );";
	$res_id_update_result = mysqli_query( $mysqli, $res_id_update );
	$res_id_query = "select res_id from results where res_ip = '$san_ip';";
	$res_id_result = mysqli_query( $mysqli, $res_id_query );
}

$res_id_array = $res_id_result ? mysqli_fetch_assoc( $res_id_result ) : null;
$res_id = $res_id_array['res_id'] ?? 0;

$refresh = isset( $_GET['refresh'] );
$mtype = $refresh ? "refresh" : "";
$hex = bin2hex( inet_pton( $ip ) );
$out = [
	'webhost' => [
		'title' => 'ASN Webhost Detection'
	],
	'proxycheck' => [
		'title' => 'proxycheck.io'
	],
	'ripestat' => [
		'title' => 'RIPEstat'
	],
	'getIPIntel' => [
		'title' => 'GetIPIntel'
	],
	'ipQualityScore' => [
		'title' => 'IPQualityScore'
	],
	'ipHub' => [
		'title' => 'IPHub'
	],
	'vpnapi' => [
		'title' => 'VPNAPI.io'
	],
	'ipHunter' => [
		'title' => 'IPHunter'
	],
	/*'noFraud' => [
		'title' => 'Nofraud'
	],*/
	'ipstack' => [
		'title' => 'ipstack.com'
	],
	'stopforumspam' => [
		'title' => 'StopForumSpam'
	],
	'tor' => [
		'title' => 'TOR'
	],
	'computeHosts' => [
		'title' => 'Compute Hosts'
	],
	'icloudRelay' => [
		'title' => 'iCloud Private Relay'
	],
	'sorbs' => [
		'title' => 'SORBS DNSBL', 'status' => 'retired'
	],
	'spamhaus' => [
		'title' => 'Spamhaus ZEN DNSBL'
	],
	'spamcop' => [
		'title' => 'Spamcop DNSBL'
	],
	'dshield' => [
		'title' => 'DShield'
	],
	'abuseipdb' => [
		'title' => 'AbuseIPDB'
	],
	'internetdb' => [
		'title' => 'Shodan InternetDB'
	],
	'cache' => [
		'title' => 'Cache'
	]
];
if( isset( $_GET['portscan'] ) ) {
	$out['portscan'] = [ 'title' => 'Open ports' ];
}

// Each provider has its own cache entry, so one failure does not
// repeat every other lookup. Successful rows last a day, errors an hour.
$cache = ipcheckCache();
$need = [];
$checkedTimes = [];
$expiryTimes = [];
foreach( [ 'ripestat', 'getIPIntel', 'ipQualityScore', 'ipHub', 'vpnapi', 'ipHunter', 'ipstack',
	'stopforumspam', 'tor', 'spamhaus', 'spamcop', 'dshield', 'abuseipdb', 'internetdb', 'portscan' ] as $id ) {
	if( !isset( $out[$id] ) ) { continue; }
	$item = $cache->getItem( "row.$id.$hex" );
	if( $refresh || !$item->isHit() ) { $need[$id] = true; continue; }
	$saved = $item->get();
	$out[$id] = $saved['row'];
	$checkedTimes[] = $saved['checked'];
	$expiryTimes[] = $saved['expires'];
}

// Lookups over HTTP run together. DNS lookups block, so they come afterwards.
$tasks = [];

// RIPEstat setup
if( isset( $need['ripestat'] ) ) {
	$tasks[] = function() use ( &$out, $ip ) {
		if( reportHit( 'ripestat' ) ) {
			$out['ripestat']['error'] = 'IPCheck local query limit reached.';
		} else {
			$out['ripestat'] += ipcheckRipe( $ip );
		}
	};
}

// GetIPIntel.net setup
if( isset( $need['getIPIntel'] ) ) {
	$tasks[] = function() use ( &$out, $ip, $mysqli, $email ) {
		if( reportHit( 'getipintel' ) ) {
			$out['getIPIntel']['error'] = 'IPCheck local query limit reached.';
		} else {
			$out['getIPIntel'] += ipcheckIntel( $ip, $email ?? '' );
			if( isset( $out['getIPIntel']['result']['chance'] ) ) {
				updateRes( $mysqli, 'res_getipintel', $out['getIPIntel']['result']['chance'] );
			}
		}
	};
}

// IPQualityScore setup
if( isset( $need['ipQualityScore'] ) ) {
	$tasks[] = function() use ( &$out, $ip, $mysqli, $ipqualityscorekey ) {
		if( reportHit( "ipqs" ) === TRUE ) { $out['ipQualityScore']['error'] = "API Queries exceeded. Try back later."; } else {
			$response = ipcheckV4Request( 'https://www.ipqualityscore.com/api/json/ip/' . rawurlencode( $ipqualityscorekey ) . "/$ip" );
			$ipqualityscore = $response['data'] ?? [];
			if( empty( $ipqualityscore['success'] ) || $ipqualityscore['success'] === "false" ) {
				$out['ipQualityScore']['error'] = $response['error'] ?? $ipqualityscore['message'] ?? 'No response from service.';
			} else {
				$out['ipQualityScore']['result'] = [
					'proxy' => (bool)( $ipqualityscore['proxy'] ?? false ),
					'isp' => $ipqualityscore['ISP'] ?? '',
					'organization' => $ipqualityscore['organization'] ?? '',
					'vpn' => (bool)( $ipqualityscore['vpn'] ?? false ),
					'mobile' => (bool)( $ipqualityscore['mobile'] ?? false ),
					'tor' => (bool)( $ipqualityscore['tor'] ?? false ),
					'recent_abuse' => (bool)( $ipqualityscore['recent_abuse'] ?? false ),
					'bot_status' => (bool)( $ipqualityscore['bot_status'] ?? false ),
					'fraud_score' => $ipqualityscore['fraud_score'] ?? 0
				];
				$place = ipcheckLocation( $ipqualityscore );
				if( $place ) { $out['ipQualityScore']['result']['coordinates'] = $place; }
				updateRes( $mysqli, "res_ipqs_isp", $ipqualityscore['ISP'] ?? '' );
				updateRes( $mysqli, "res_ipqs_proxy", (int)( $ipqualityscore['proxy'] ?? 0 ) );
				updateRes( $mysqli, "res_ipqs_vpn", (int)( $ipqualityscore['vpn'] ?? 0 ) );
				updateRes( $mysqli, "res_ipqs_mobile", (int)( $ipqualityscore['mobile'] ?? 0 ) );
				updateRes( $mysqli, "res_ipqs_recent_abuse", (int)( $ipqualityscore['recent_abuse'] ?? 0 ) );
				updateRes( $mysqli, "res_ipqs_tor", (int)( $ipqualityscore['tor'] ?? 0 ) );
				updateRes( $mysqli, "res_ipqs_bot", (int)( $ipqualityscore['bot_status'] ?? 0 ) );
				updateRes( $mysqli, "res_ipqs_fraudscore", (int)( $ipqualityscore['fraud_score'] ?? 0 ) );
				updateRes( $mysqli, "res_ipqs_org", $ipqualityscore['organization'] ?? '' );
			}
		}
	};
}

// IPHub.info setup
if( isset( $need['ipHub'] ) ) {
	$tasks[] = function() use ( &$out, $ip, $mysqli, $iphubkey ) {
		if( reportHit( 'iphub' ) ) {
			$out['ipHub']['error'] = 'IPCheck local query limit reached.';
		} else {
			$out['ipHub'] += ipcheckHub( $ip, $iphubkey ?? '' );
			if( isset( $out['ipHub']['result']['block'] ) ) {
				updateRes( $mysqli, 'res_iphub_res', $out['ipHub']['result']['block'] );
			}
		}
	};
}

// stopforumspam setup
if( isset( $need['stopforumspam'] ) ) {
	$tasks[] = function() use ( &$out, $ip, $mysqli ) {
		if( reportHit( 'stopforumspam' ) ) {
			$out['stopforumspam']['error'] = 'IPCheck local query limit reached.';
		} else {
			$out['stopforumspam'] += ipcheckSourceJson( 'stopforumspam', $ip );
			$sfsResult = $out['stopforumspam']['result'] ?? null;
			if( isset( $sfsResult['appears'] ) ) {
				foreach( [ 'appears'=>'listed', 'frequency'=>'freq', 'confidence'=>'confidence',
					'lastseen'=>'lastseen', 'sfscountry'=>'country', 'delegated'=>'delegated' ] as $field => $column ) {
					updateRes( $mysqli, 'res_stopforumspam_' . $column, $sfsResult[$field] ?? '' );
				}
			}
		}
	};
}

$tasks[] = function() use ( &$out, $ip, $mysqli, $need, $cache ) {
	// VPNAPI.io setup. The database column keeps its old name.
	if( isset( $need['vpnapi'] ) ) {
		$out['vpnapi'] += ipcheckProviderLookup( 'vpnapi', $ip, getenv( 'VPNAPI_KEY' ) ?: '' );
		if( isset( $out['vpnapi']['result'] ) ) {
			updateRes( $mysqli, 'res_teoh_vpnproxy', (int)$out['vpnapi']['result']['vpnOrProxy'] );
		}
	}

	// ipstack.com setup
	// Prefer the location already obtained from VPNAPI on the 100-call plan.
	if( isset( $need['ipstack'] ) ) {
		$pauseUntil = (int)$cache->getItem( 'pause.ipstack' )->get();
		if( !empty( $out['vpnapi']['result']['location'] ) ) {
			$out['ipstack']['status'] = 'skipped';
			$out['ipstack']['result']['notice'] = 'Location supplied by VPNAPI.io. No ipstack credit used.';
		} elseif( $pauseUntil > time() ) {
			$out['ipstack']['error'] = 'ipstack paused after a limit response. Next attempt after ' . gmdate( 'Y-m-d H:i', $pauseUntil ) . ' UTC.';
		} elseif( reportHit( 'ipstack' ) ) {
			$out['ipstack']['error'] = 'IPCheck local query limit reached.';
		} else {
			$out['ipstack'] += ipcheckSourceJson( 'ipstack', $ip, getenv( 'IPSTACK_KEY' ) ?: '' );
		}
	}
};

// IPHunter.info setup
if( isset( $need['ipHunter'] ) ) {
	$tasks[] = function() use ( &$out, $ip, $mysqli ) {
		$out['ipHunter'] += ipcheckProviderLookup( 'iphunter', $ip, getenv( 'IPHUNTER_KEY' ) ?: '' );
		if( isset( $out['ipHunter']['result']['block'] ) ) {
			updateRes( $mysqli, 'res_iphunter', $out['ipHunter']['result']['block'] );
		}
	};
}

// Check every returned relay and address.
if( isset( $need['tor'] ) ) {
	$tasks[] = function() use ( &$out, $ip, $mysqli ) {
		$out['tor'] += checkTor( $ip );
		if( isset( $out['tor']['result']['tornode'] ) ) {
			updateRes( $mysqli, 'res_tor', (int)$out['tor']['result']['tornode'] );
		}
	};
}

// DShield setup
if( isset( $need['dshield'] ) ) {
	$tasks[] = function() use ( &$out, $ip ) {
		if( reportHit( 'dshield' ) ) {
			$out['dshield']['error'] = 'IPCheck local query limit reached.';
		} else {
			$out['dshield'] += ipcheckSourceJson( 'dshield', $ip );
		}
	};
}

// AbuseIPDB setup
if( isset( $need['abuseipdb'] ) ) {
	$tasks[] = function() use ( &$out, $ip ) {
		$key = getenv( 'ABUSEIPDB_KEY' ) ?: '';
		if( $key !== '' && reportHit( 'abuseipdb' ) ) {
			$out['abuseipdb']['error'] = 'IPCheck local query limit reached.';
		} else {
			$out['abuseipdb'] += ipcheckAbuseIpDb( $ip, $key );
		}
	};
}

// Shodan InternetDB setup
if( isset( $need['internetdb'] ) ) {
	$tasks[] = function() use ( &$out, $ip ) {
		$out['internetdb'] += ipcheckInternetDb( $ip );
	};
}

// Portscan setup
if( isset( $need['portscan'] ) ) {
	$tasks[] = function() use ( &$out, $ip, $purl, $auth ) {
		if( $purl === '' ) { $out['portscan']['error'] = "Port scanner is not configured."; } elseif( reportHit( "portscan" ) === TRUE ) { $out['portscan']['error'] = "API Queries exceeded. Try back later."; } else {
			$porturl = $purl . "$ip&auth=$auth";
			$ch = curl_init( $porturl );
			curl_setopt( $ch, CURLOPT_RETURNTRANSFER, true );
			curl_setopt( $ch, CURLOPT_CONNECTTIMEOUT, 3 );
			curl_setopt( $ch, CURLOPT_TIMEOUT, 20 );
			$scanres = json_decode( (string)ipcheckExec( $ch ), true );
			curl_close( $ch );
			if( is_array( $scanres ) ) {
				unset( $scanres['date'] );
				$out['portscan']['result']['entries'] = $scanres;
			} else {
				$out['portscan']['error'] = "No response from port scanner.";
			}
		}
	};
}

// These have their own cache entries.
$refreshProxycheck = $refresh || ( $_GET['refreshproxycheck'] ?? '' ) === '1';
$refreshBlocks = $refresh || ( $_GET['refreshblocks'] ?? '' ) === '1';
$proxycheck = $globalBlocks = $localBlocks = null;
$tasks[] = function() use ( &$proxycheck, $ip, $mysqli, $refreshProxycheck ) {
	$proxycheck = ipcheckPCRow( $ip, getenv( 'PROXYCHECK_KEY' ) ?: '', $mysqli, $refreshProxycheck );
};
$tasks[] = function() use ( &$globalBlocks, $ip, $refreshBlocks ) {
	$globalBlocks = ipcheckWmRow( $ip, 'global', $refreshBlocks );
};
$tasks[] = function() use ( &$localBlocks, $ip, $refreshBlocks ) {
	$localBlocks = ipcheckWmRow( $ip, 'local', $refreshBlocks );
};
ipcheckParallel( $tasks );

// SORBS retired in 2024. No further DNS queries.
if( isset( $need['spamhaus'] ) ) {
	if( reportHit( 'spamhaus' ) ) {
		$out['spamhaus']['error'] = 'IPCheck local query limit reached.';
	} else {
		$zen = ipcheckZen( $ip );
		if( isset( $zen['score'] ) ) {
			updateRes( $mysqli, 'res_spamhaus', $zen['score'] );
			unset( $zen['score'] );
		}
		$out['spamhaus'] += $zen;
	}
}

// Check SpamCop setup
if( isset( $need['spamcop'] ) ) {
	$out['spamcop'] += checkSpamcop( $ip );
	if( isset( $out['spamcop']['result']['listed'] ) ) {
		updateRes( $mysqli, 'res_spamcop', (int)$out['spamcop']['result']['listed'] );
	}
}

foreach( $need as $id => $unused ) {
	$ttl = isset( $out[$id]['error'] ) ? IPCHECK_TTL_SHORT : IPCHECK_TTL_GENERAL;
	$item = $cache->getItem( "row.$id.$hex" );
	$item->set( [ 'row' => $out[$id], 'checked' => time(), 'expires' => time() + $ttl ] );
	$item->expiresAfter( $ttl );
	$cache->save( $item );
}

$ipbase = "";
if( strpos( $ip, ":" ) === FALSE ) {
	$ipbase = implode( ".", array_slice( explode( ".", $ip ), 0, 3 ) );
}
if( $checkedTimes ) {
	$out['cache']['result']['cached'] = 'yes';
	$out['cache']['result']['cachedate'] = date( "M j G:i:s T Y", min( $checkedTimes ) );
	$out['cache']['result']['cacheuntil'] = date( "M j G:i:s T Y", min( $expiryTimes ) );
} else {
	$out['cache']['result']['cached'] = 'no';
}
// log_cached is 1 when at least one provider was queried.
logit( $username, $ip, ( $apimode === "true" ? "api" : "manual" ) . $mtype, $need ? 1 : 0, $mysqli );

$out['proxycheck'] = $proxycheck;
$out['webhost'] = [ 'title'=>'ASN Webhost Detection' ];
$out['webhost']['result'] = checkWebhost( $out['proxycheck'], $out['ripestat'] );
$out['computeHosts'] = [ 'title'=>'Compute Hosts' ] + ipcheckCloud( $mysqli, $ip );
$out['icloudRelay'] += ipcheckRelay( $mysqli, $ip );
unset( $out['hola'] );
$out = [ 'globalblocks'=>$globalBlocks, 'localblocks'=>$localBlocks ] + $out;
$summary = ipcheckSummary( $out );
$host = gethostbyaddr( $ip );
if( $host === FALSE || $host == $ip ) { $hostname = $ip; } else { $hostname = "$ip - $host"; }

if( $apimode === "true" ) {
    $out['sorbs'] = [ 'title' => 'SORBS DNSBL', 'status' => 'retired' ];
    $out['hola'] = [ 'title'=>'Hola', 'status'=>'inactive' ];
    header( 'Content-Type: application/json; charset=utf-8' );
    header( 'X-Content-Type-Options: nosniff' );
    echo json_encode( [ 'summary'=>$summary ] + $out, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE );
} else {
    unset( $out['sorbs'] );
    echo $twig->render( 'results.html.twig', [
		'username' => $username,
        'hostname' => $hostname,
		'currentver' => $currentver,
		'ip' => $ip,
        'out' => $out,
		'summary' => $summary,
		'map' => ipcheckMap( $out ),
		'wikiurl' => $wikiurl,
		'ipbase' => $ipbase,
		'apikey' => $apikey,
        'portscan' => isset( $_GET['portscan'] ),
    ] );
}
?>
