<?php
require_once __DIR__ . '/../bootstrap.php';
$nv = json_decode( file_get_contents( IPCHECK_DATA . '/nv.json' ), TRUE );
$keys = array_keys( $nv );
foreach( $keys as $key ) {
	echo "<h3>$key</h3>\n";
	echo "<ol>\n";
	foreach( $nv[$key] as $n ) {
		$i = explode( "/", $n );
		$ip = $i[0];
		$whois = "<a href='https://tools.wmflabs.org/whois/gateway.py?lookup=true&ip=$ip'>whois</a>";
		echo "<li>$n - $whois</li>\n";
	}
	echo "</ol>\n";
}

?>
