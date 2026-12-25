<?php
// where the providers think an ip is. they name the fields differently

function ipcheckLocation( $data ): ?array {
	$lat = $data['latitude'] ?? null;
	$lon = $data['longitude'] ?? null;
	if( !is_numeric( $lat ) || !is_numeric( $lon ) || abs( $lat ) > 90 || abs( $lon ) > 180 || ( !(float)$lat && !(float)$lon ) ) {
		return null;
	}
	$text = function( ...$names ) use ( $data ) {
		foreach( $names as $name ) {
			$value = $data[$name] ?? null;
			if( is_string( $value ) && !in_array( strtolower( trim( $value ) ), [ '', 'n/a', 'unknown', 'null', '-' ], true ) ) { return trim( $value ); }
		}
		return null;
	};
	return [
		'latitude' => round( (float)$lat, 4 ),
		'longitude' => round( (float)$lon, 4 ),
		'city' => $text( 'city_name', 'city' ),
		'region' => $text( 'region_name', 'region' ),
		'country' => $text( 'country_name', 'country', 'country_code' ),
		'country_code' => strtoupper( $text( 'country_code' ) ?? '' ) ?: null,
	];
}

function ipcheckMap( array $out ): array {
	$places = $names = [];
	// some only give the code of the country, take the name from the others
	foreach( $out as $row ) {
		$place = $row['result']['coordinates'] ?? null;
		if( $place && strlen( (string)$place['country'] ) > 2 ) { $names[$place['country_code'] ?? ''] ??= $place['country']; }
	}
	foreach( $out as $row ) {
		$place = $row['result']['coordinates'] ?? null;
		if( $place ) {
			if( $place['country'] === $place['country_code'] ) { $place['country'] = $names[$place['country_code'] ?? ''] ?? $place['country']; }
			$places[] = [
				'source' => $row['title'], 'lat' => $place['latitude'], 'lon' => $place['longitude'], 'exact' => $place['city'] !== null,
				'name' => implode( ', ', array_unique( array_filter( [ $place['city'], $place['region'], $place['country'] ] ) ) ), 'code' => $place['country_code'],
			];
		}
	}
	$countries = array_unique( array_filter( array_column( $places, 'code' ) ) );
	return [ 'places' => $places, 'disagree' => count( $countries ) > 1 ];
}
