<?php
require_once __DIR__ . '/../bootstrap.php';
require_once __DIR__ . '/../checkhost/checkhost.php';

function makelinks( $range, $service ) {
	$service = $service === '' ? '' : '+' . urlencode( "<!-- $service -->" );
	$time = rand( 24, 36 );
	$block = "[https://en.wikipedia.org/wiki/Special:Block/$range?wpExpiry=$time%20months&wpReason=other&wpHardBlock=1&wpReason-other=%7B%7BColocationwebhost%7D%7D$service BLOCK]";
	$ip = explode( "/", $range );
	$whois = '[[toollabs:whois/'. $ip[0] . "/lookup|Whois]]";
	return "# [[Special:Contribs/$range|$range]] | $whois | $block\n";
}

$range = is_string( $_GET['range'] ?? null ) ? trim( $_GET['range'] ) : '';
$company = is_string( $_GET['company'] ?? null ) ? trim( $_GET['company'] ) : '';
$error = '';
$wikitext = '';
if( isset( $_GET['range'] ) ) {
	if( !preg_match( '#^([0-9a-f.:]+)/(\d{1,3})$#iD', $range, $m ) || @inet_pton( $m[1] ) === false
		|| $m[2] > ( strpos( $range, ':' ) === false ? 32 : 128 ) ) {
		http_response_code( 400 );
		$error = 'Invalid range';
	} else {
		foreach( splitrange( $range ) as $s ) {
			$wikitext .= makelinks( $s, $company );
		}
	}
}

echo ipcheckTwig()->render( 'pages.html.twig', [
	'page' => 'expand',
	'title' => 'Range Expander',
	'currentver' => ipcheckVersion(),
	'range' => $range,
	'company' => $company,
	'error' => $error,
	'wikitext' => $wikitext,
] );
