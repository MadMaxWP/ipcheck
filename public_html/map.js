( function () {
	var box = document.getElementById( 'map' );
	if ( !box || !window.L ) {
		return;
	}
	var places = JSON.parse( box.dataset.places ), spots = {}, points = [];
	places.forEach( function ( p ) {
		// sources often give the same place
		var key = p.lat.toFixed( 1 ) + ',' + p.lon.toFixed( 1 );
		( spots[ key ] = spots[ key ] || [] ).push( p );
		points.push( [ p.lat, p.lon ] );
	} );
	box.style.display = 'block';
	var map = L.map( box, { scrollWheelZoom: false, worldCopyJump: true } );
	L.tileLayer( 'https://maps.wikimedia.org/osm-intl/{z}/{x}/{y}{r}.png', {
		maxZoom: 12,
		attribution: '<a href="https://foundation.wikimedia.org/wiki/Special:MyLanguage/Policy:Maps_Terms_of_Use">Wikimedia maps</a> | Map data &copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap contributors</a>'
	} ).addTo( map );
	Object.keys( spots ).forEach( function ( key ) {
		var list = spots[ key ], text = document.createElement( 'div' );
		list.forEach( function ( p ) {
			var line = document.createElement( 'div' ), name = document.createElement( 'strong' );
			name.textContent = p.source;
			line.append( name, ': ' + ( p.name || 'unknown' ) + ( p.exact ? '' : ' (country only)' ) );
			text.append( line );
		} );
		L.circleMarker( [ list[ 0 ].lat, list[ 0 ].lon ], { radius: 9, weight: 2, color: '#a94442', fillColor: '#d9534f', fillOpacity: 0.6 } ).bindPopup( text, { maxWidth: 220 } ).addTo( map );
	} );
	// no closer than a city, the places are not more exact than that
	map.fitBounds( points, { padding: [ 40, 40 ], maxZoom: places.some( function ( p ) { return p.exact; } ) ? 8 : 4 } );
}() );
