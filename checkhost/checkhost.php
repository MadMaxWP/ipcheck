<?php

//Split IPv4 ranges larger than /16's into /16's
function splitrange( $range ) {
	if( strpos( $range, ":" ) !== FALSE ) { return array( $range ); }
    $range = explode( "/", $range );
	if( $range[1] < 16 ) {
		$rangeoct = "/" . 16;
	} else {
		$rangeoct = "/" . $range[1];
	}
    $octet = ip2long( $range[0] ); 
    $sixteens = pow( 2, (16 - $range[1] ) ) - 1;
    $out = array();
    for ( $i = -65536; $i < 65536 * $sixteens; $out[] = ( long2ip( $octet + ( $i += 65536 ) ) ) . $rangeoct );
    return $out;
}

// First and last address of a range, in inet_pton format
function ipcheckRangeEnds( string $ip, int $prefix ): array {
	$start = $end = $ip;
	for( $i = 0; $i < strlen( $ip ); $i++ ) {
		$hostbits = max( 0, min( 8, ( $i + 1 ) * 8 - $prefix ) );
		$mask = ( 1 << $hostbits ) - 1;
		$start[$i] = chr( ord( $ip[$i] ) & ~$mask & 255 );
		$end[$i] = chr( ord( $ip[$i] ) | $mask );
	}
	return [ $start, $end ];
}

// "ip/prefix" to [ packed ip, prefix ]. A single IP gets the full prefix.
function ipcheckParseCidr( string $cidr ): ?array {
	if( !preg_match( '#^([0-9a-f.:]+)(?:/(\d{1,3}))?$#iD', $cidr, $m ) ) { return null; }
	$ip = @inet_pton( $m[1] );
	if( $ip === false ) { return null; }
	$bits = strlen( $ip ) * 8;
	$prefix = (int)( $m[2] ?? $bits );
	return $prefix > $bits ? null : [ $ip, $prefix ];
}

// Smallest range holding both addresses
function ipcheckCommonPrefix( string $first, string $last ): int {
	for( $i = 0; $i < strlen( $first ); $i++ ) {
		$diff = ord( $first[$i] ) ^ ord( $last[$i] );
		if( $diff ) { return $i * 8 + 8 - strlen( decbin( $diff ) ); }
	}
	return strlen( $first ) * 8;
}

// Details shown by the calculators
function ipcheckRangeInfo( string $ip, int $prefix ): array {
	[ $start, $end ] = ipcheckRangeEnds( $ip, $prefix );
	$v4 = strlen( $ip ) === 4;
	$power = strlen( $ip ) * 8 - $prefix;
	$info = [
		'cidr' => inet_ntop( $start ) . "/$prefix",
		'v4' => $v4,
		'start' => inet_ntop( $start ),
		'end' => inet_ntop( $end ),
		'total' => $power < 63 ? number_format( 2 ** $power ) : "2^$power",
		// MediaWiki limits on Wikimedia wikis
		'blockable' => $prefix >= ( $v4 ? 16 : 19 ),
		'contribs' => $prefix >= ( $v4 ? 16 : 32 ),
	];
	if( $v4 ) {
		[ $mask ] = ipcheckRangeEnds( "\xff\xff\xff\xff", $prefix );
		$info['mask'] = inet_ntop( $mask );
		$info['wildcard'] = inet_ntop( ~$mask );
		$info['usable'] = number_format( $power < 2 ? 2 ** $power : 2 ** $power - 2 );
		$info['firsthost'] = $power < 2 ? $info['start'] : long2ip( ip2long( $info['start'] ) + 1 );
		$info['lasthost'] = $power < 2 ? $info['end'] : long2ip( ip2long( $info['end'] ) - 1 );
	} elseif( $prefix <= 64 ) {
		$info['nets64'] = 64 - $prefix < 63 ? number_format( 2 ** ( 64 - $prefix ) ) : '2^' . ( 64 - $prefix );
	}
	return $info;
}

?>
