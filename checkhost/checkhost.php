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

?>
