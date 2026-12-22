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

function ipcheckRangeError( string $base, string $start, string $end ): string {
	if( filter_var( "$base.0", FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) === false ) {
		return 'Invalid base IP';
	}
	foreach( [ 'start' => $start, 'end' => $end ] as $name => $value ) {
		if( !preg_match( '/^\d{1,3}$/D', $value ) || $value > 255 ) {
			return "Invalid range $name";
		}
	}
	return (int)$start > (int)$end ? 'Range start is after range end' : '';
}

$input = [];
foreach( [ 'ipbase', 'ipstart', 'ipend' ] as $field ) {
	$input[$field] = is_string( $_GET[$field] ?? null ) ? trim( $_GET[$field] ) : '';
}
$submitted = isset( $_GET['ipbase'], $_GET['ipstart'], $_GET['ipend'] );
$error = $submitted ? ipcheckRangeError( $input['ipbase'], $input['ipstart'], $input['ipend'] ) : '';

$rows = [];
$resolved = 0;
if( $submitted && $error === '' ) {
	for( $i = (int)$input['ipstart']; $i <= (int)$input['ipend']; $i++ ) {
		$ip = $input['ipbase'] . ".$i";
		$host = gethostbyaddr( $ip );
		$host = $host === false || $host === $ip ? '' : $host;
		$resolved += $host === '' ? 0 : 1;
		$rows[] = [ 'ip' => $ip, 'host' => $host ];
	}
}

echo ipcheckTwig()->render( 'pages.html.twig', [
	'page' => 'iprange',
	'title' => 'IP Range Resolver',
	'currentver' => ipcheckVersion(),
	'input' => $input,
	'error' => $error,
	'rows' => $rows,
	'resolved' => $resolved,
] );
