<?php
require_once __DIR__ . '/../bootstrap.php';
require_once __DIR__ . '/../checkhost/checkhost.php';
$range = $_GET['range'] ?? '';
if( !is_string( $range ) || !preg_match( '#^([0-9a-f.:]+)/(\d{1,3})$#iD', $range, $m ) || @inet_pton( $m[1] ) === false
	|| $m[2] > ( strpos( $range, ':' ) === false ? 32 : 128 ) ) {
	http_response_code( 400 );
	die( 'Invalid range' );
}
//$r = explode( "/", $_GET['range']
$split = splitrange( $range );
function makelinks( $range, $service, $hits ) {
	$service = urlencode( $service );
	$time = rand( 24, 36 );
	if( $hits == "" ) { $h = ""; } else { $h = " | Hits: $hits"; }
	$block = "[https://en.wikipedia.org/wiki/Special:Block/$range?wpExpiry=$time%20months&wpReason=other&wpHardBlock=1&wpReason-other=%7B%7BColocationwebhost%7D%7D+%3C%21--+$service--%3E BLOCK]";
	$ip = explode( "/", $range );
	$whois = '[[toollabs:whois/'. $ip[0] . "/lookup|Whois]]";
	$links = "# [[Special:Contribs/$range|$range]] | $whois | $block$h\n";
	return( $links );
}
echo "<pre>\n";
foreach( $split as $s ) {
	$link = makelinks( $s, "CogentCo", "" );
	echo "$link";
}
echo "</pre>\n";
?>
