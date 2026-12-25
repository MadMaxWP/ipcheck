<?php

$intdbname = "__ipcheck";

function getLimits() {
	$lservice = array();
	//Set up limits
	$lservice['getipintel'] = array( 'type' => 'min', 'limit' => 15, 'type2' => 'day', 'limit2' => 5000 );
	$lservice['iphub'] = array( 'type' => 'day', 'limit' => 1000, 'type2' => 'day', 'limit2' => 1000 );
	$lservice['iphunter'] = array( 'type' => 'day', 'limit' => 1000, 'type2' => 'day', 'limit2' => 1000 );
	$lservice['ipqs'] = array( 'type' => 'month', 'limit' => 50000, 'type2' => 'month', 'limit2' => 50000 );
	/* $lservice['nofraud'] = array( 'type' => 'day', 'limit' => 600, 'type2' => 'day', 'limit2' => 600 ); */
	$lservice['proxycheck-io'] = array( 'type' => 'day', 'limit' => 1000, 'type2' => 'day', 'limit2' => 1000 );
	$lservice['sorbs'] = array( 'type' => 'min', 'limit' => 1000, 'type2' => 'min', 'limit2' => 1000 );
	$lservice['spamhaus'] = array( 'type' => 'min', 'limit' => 1000, 'type2' => 'min', 'limit2' => 1000 );
	$lservice['vpnapi'] = array( 'type' => 'day', 'limit' => 5000, 'type2' => 'day', 'limit2' => 5000 );
	$lservice['dshield'] = array( 'type' => 'min', 'limit' => 1000, 'type2' => 'min', 'limit2' => 1000 );
	$lservice['abuseipdb'] = array( 'type' => 'day', 'limit' => 1000, 'type2' => 'day', 'limit2' => 1000 );
	$lservice['ipstack'] = array( 'type' => 'month', 'limit' => 10000, 'type2' => 'min', 'limit2' => 1000 );
	$lservice['ripestat'] = array( 'type' => 'day', 'limit' => 1000, 'type2' => 'day', 'limit2' => 1000 );
	return( $lservice );
}

// Users who can use the tool without the edit count and account age requirements.
function getWhitelist() {
	return [ 'Stwalkersock' ];
}

// Hosting companies by ASN. Owners checked against RIPEstat in December 2026.
function getWebhosts() {
	return [
		'A2 Hosting' => [ 55293 ],
		'Akamai / Linode' => [ 63949 ],
		'Alibaba Cloud' => [ 45102 ],
		'American Internet Services' => [ 6130 ],
		'Clouvider' => [ 62240 ],
		'ColoCrossing' => [ 36352 ],
		'Contabo' => [ 51167 ],
		'Datacamp / CDN77' => [ 60068, 212238 ],
		'DigitalOcean' => [ 14061 ],
		'DreamHost' => [ 26347 ],
		'EstNOC' => [ 206804 ],
		'FranTech / BuyVM' => [ 53667 ],
		'GoDaddy' => [ 26496, 397515, 397522 ],
		'GSL Networks' => [ 137409 ],
		'Hetzner' => [ 24940 ],
		'Hivelocity' => [ 29802 ],
		'Hostinger' => [ 47583, 204915 ],
		'Hostwinds' => [ 54290 ],
		'Hydra Communications' => [ 25369, 58325 ],
		'InMotion Hosting' => [ 22611, 54641 ],
		'Internap' => [ 14636 ],
		'Interserver' => [ 19318 ],
		'IONOS' => [ 8560 ],
		'Latitude.sh' => [ 396356 ],
		'Leaseweb' => [ 60781 ],
		'Liquid Web' => [ 32244, 53824 ],
		'M247' => [ 9009 ],
		'Melbicom' => [ 49287, 56630 ],
		'Namecheap' => [ 22612 ],
		'Oracle Cloud' => [ 31898 ],
		'OVH' => [ 16276 ],
		'PacketFabric' => [ 15570, 17675, 24247, 24295 ],
		'Performive' => [ 46562 ],
		'PrivateSystems' => [ 63410 ],
		'Psychz Networks' => [ 40676 ],
		'Rackspace' => [ 15395, 19994, 27357, 33070, 45187 ],
		'Scaleway' => [ 12876 ],
		'Servers.com' => [ 7979 ],
		'Simple Cloud Solution' => [ 63008 ],
		'Tencent Cloud' => [ 132203 ],
		'Unified Layer' => [ 46606 ],
		'Unitas Global' => [ 10912, 10913, 11855, 12178, 12179, 12180, 12182, 13789, 13791, 14742, 14743, 14744, 14745, 19024, 30282 ],
		'Vultr' => [ 20473 ],
	];
}

?>
