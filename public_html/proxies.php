<?php
require_once __DIR__ . '/../bootstrap.php';

$mysqli = ipcheckToolsDb( ipcheckEnv( 'TOOL_TOOLSDB_USER' ) . '__proxysearch' );

if( @!isset( $_GET['wiki'] ) ) {
	echo "<a href='?wiki=en'>en</a><br />\n";
	echo "<a href='?wiki=pt'>pt</a><br />\n";
	echo "<a href='?wiki=global'>global</a><br />\n";
	die();
}
if( @isset( $_GET['blocklen'] ) ) {
	$blocklen = is_string( $_GET['blocklen'] ) ? urlencode( $_GET['blocklen'] ) : urlencode( "30 days" );
} else {
	$blocklen = urlencode( "30 days" );
}
switch( $_GET['wiki'] ) {
	case "en":
		$column = "blocked";
		$urlbase = "https://en.wikipedia.org/wiki/";
		$blocklist = "Special:BlockList/";
		$blockverb = "Special:Block";
		$blocklink = "?wpExpiry=" . $blocklen . "&wpReason=" . urlencode( "{{blocked proxy}}" ) . "&wpHardBlock=1&wpReason-other=" . urlencode( "<!-- " );
		break;
	case "pt":
		$column = "ptblocked";
		$urlbase = "https://pt.wikipedia.org/wiki/";
		$blocklist = "Special:BlockList/";
		$blockverb = "Special:Block";
		$blocklink = "?wpExpiry=" . $blocklen . "&wpReason=" . urlencode( "{{blocked proxy}}" ) . "&wpHardBlock=1&wpReason-other=" . urlencode( "<!-- " );
		break;
	case "global":
		$column = "gblocked";
		$urlbase = "https://meta.wikimedia.org/wiki/";
		$blocklist = "Special:GlobalBlockList/";
		$blockverb = "Special:GlobalBlock";
		$blocklink = "?wpExpiry=" . $blocklen . "&wpReason=" . urlencode( "{{blocked proxy}}" ) . "&wpHardBlock=1&wpReason-other=" . urlencode( "<!-- " );
		break;
	default:
		die( "Unknown wiki" );
}
echo "GET param 'blocklen' can be used to set block length<br />\n";
echo "<h3>Open proxies that aren't blocked</h3>\n";
$q = "select ip, port, type from hosts where $column = 'no' and status = 'open';";
$res = mysqli_query( $mysqli, $q );
echo "<ol>\n";
while( $row = mysqli_fetch_assoc( $res ) ) {
	$ip = htmlspecialchars( $row['ip'], ENT_QUOTES );
	$port = (int)$row['port'];
	$type = htmlspecialchars( $row['type'], ENT_QUOTES );
	echo "	<li><a href='$urlbase" . "Special:Contribs/$ip'>$ip</a>:$port <a href='$urlbase$blocklist$ip'>Blocks</a> / <a href='https://tools.wmflabs.org/ipcheck?ip=$ip'>ipcheck</a> - Type: $type <a href='$urlbase" . "$blockverb/$ip" . "$blocklink" . $port . urlencode( " -->" ) . "'>Block!</a></li>\n";
}
echo "</ol>\n";
echo "<h3>Blocked proxies that might not be open any more</h3>\n";
$q = "select ip, port, type from hosts where $column = 'yes' and status = 'closed';";
$res = mysqli_query( $mysqli, $q );
echo "<ol>\n";
while( $row = mysqli_fetch_assoc( $res ) ) {
	$ip = htmlspecialchars( $row['ip'], ENT_QUOTES );
	$port = (int)$row['port'];
	$type = htmlspecialchars( $row['type'], ENT_QUOTES );
	echo "	<li><a href='$urlbase" . "Special:Contribs/$ip'>$ip</a>:$port <a href='$urlbase$blocklist$ip'>Blocks</a> / <a href='https://tools.wmflabs.org/ipcheck?ip=$ip'>ipcheck</a> - Type: $type</li>\n";
}
echo "</ol>\n";
?>