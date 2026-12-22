<?php
require_once __DIR__ . '/../bootstrap.php';
require_once __DIR__ . '/../checkhost/checkhost.php';

$ips = is_string( $_POST['ips'] ?? null ) ? trim( $_POST['ips'] ) : '';
$error = '';
$info = null;
$count = 0;
if( isset( $_POST['ips'] ) ) {
	$first = $last = null;
	foreach( preg_split( '/[\s,;]+/', $ips, -1, PREG_SPLIT_NO_EMPTY ) as $entry ) {
		$parsed = ipcheckParseCidr( $entry );
		if( !$parsed ) {
			$error = "Invalid IP: $entry";
			break;
		}
		[ $start, $end ] = ipcheckRangeEnds( ...$parsed );
		if( $first !== null && strlen( $first ) !== strlen( $start ) ) {
			$error = 'IPv4 and IPv6 addresses can\'t be in the same range';
			break;
		}
		$first = $first === null ? $start : ( strcmp( $start, $first ) < 0 ? $start : $first );
		$last = $last === null ? $end : ( strcmp( $end, $last ) > 0 ? $end : $last );
		$count++;
	}
	if( $error === '' && $count === 0 ) { $error = 'Enter at least one IP'; }
	if( $error === '' ) {
		$info = ipcheckRangeInfo( $first, ipcheckCommonPrefix( $first, $last ) );
	} else {
		http_response_code( 400 );
	}
}

echo ipcheckTwig()->render( 'pages.html.twig', [
	'page' => 'rangecalc',
	'title' => 'IP Range Calculator',
	'currentver' => ipcheckVersion(),
	'ips' => $ips,
	'count' => $count,
	'error' => $error,
	'info' => $info,
] );
