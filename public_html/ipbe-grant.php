<?php
require_once __DIR__ . '/../bootstrap.php';

echo ipcheckTwig()->render( 'pages.html.twig', [
	'page' => 'ipbe',
	'title' => 'IPBE Links',
	'currentver' => ipcheckVersion(),
	'user' => is_string( $_GET['user'] ?? null ) ? trim( $_GET['user'] ) : '',
] );
