<?php
require_once __DIR__ . '/../bootstrap.php';
require_once __DIR__ . '/../checkhost/checkhost.php';

$range = is_string( $_GET['range'] ?? null ) ? trim( $_GET['range'] ) : '';
$error = '';
$info = null;
if( isset( $_GET['range'] ) ) {
	$parsed = ipcheckParseCidr( $range );
	if( $parsed ) {
		$info = ipcheckRangeInfo( ...$parsed );
	} else {
		http_response_code( 400 );
		$error = 'Invalid range';
	}
}

echo ipcheckTwig()->render( 'pages.html.twig', [
	'page' => 'cidr',
	'title' => 'CIDR Subnet Calculator',
	'currentver' => ipcheckVersion(),
	'range' => $range,
	'error' => $error,
	'info' => $info,
] );
