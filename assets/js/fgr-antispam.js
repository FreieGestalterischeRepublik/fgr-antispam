/**
 * FGR Antispam: holt beim Laden einen frisch signierten Zeitstempel und trägt ihn in alle CF7-, Kommentar- und Registrierungsformulare ein,
 * auf Wunsch auch in GiveWP-Spendenformulare.
 * Funktioniert auch mit Seiten-Cache, weil der Zeitstempel nicht im HTML steht.
 * Nach dem Absenden und nach langer Inaktivität wird ein neuer geholt – außer für Spendenformulare: Die behalten
 * den ersten, sonst würde die Mindestzeit mitten im Ausfüllen neu beginnen.
 */
( function () {
	var cfg = window.fgrAntispam;
	if ( ! cfg || ! window.fetch ) {
		return;
	}
	var fetchedAt = 0;

	function set( form, name, value ) {
		var input = form.querySelector( 'input[name="' + name + '"]' );
		if ( ! input ) {
			input = document.createElement( 'input' );
			input.type = 'hidden';
			input.name = name;
			form.appendChild( input );
		}
		input.value = value;
		input.setAttribute( 'value', value ); // bleibt auch nach form.reset() durch CF7 erhalten
	}

	function get( base ) {
		var url = base + ( base.indexOf( '?' ) === -1 ? '?' : '&' ) + '_=' + Date.now();
		return fetch( url, { credentials: 'same-origin', cache: 'no-store' } ).then( function ( r ) {
			if ( ! r.ok ) {
				throw new Error( r.status );
			}
			return r.json().then( function ( d ) {
				if ( ! d || ! d.t || ! d.s ) {
					throw new Error( 'leer' );
				}
				return d;
			} );
		} );
	}

	function load( first ) {
		var forms = cfg.std ? document.querySelectorAll( 'form.wpcf7-form, form#commentform, form.comment-form, form.woocommerce-form-register, form#registerform' ) : [];
		var give = cfg.give && first === true ? document.querySelectorAll( 'form.give-form' ) : [];
		if ( ! forms.length && ! give.length ) {
			return;
		}
		get( cfg.url )
			.catch( function () { return get( cfg.ajax ); } ) // REST gesperrt: über admin-ajax.php
			.then( function ( data ) {
				fetchedAt = Date.now();
				[ forms, give ].forEach( function ( list ) {
					Array.prototype.forEach.call( list, function ( form ) {
						set( form, cfg.t, String( data.t ) );
						set( form, cfg.s, String( data.s ) );
					} );
				} );
			} )
			.catch( function () {} );
	}

	if ( document.readyState === 'loading' ) {
		document.addEventListener( 'DOMContentLoaded', function () { load( true ); } );
	} else {
		load( true );
	}
	// nach einer erfolgreichen Einsendung: neuer Zeitstempel für die nächste Nachricht
	document.addEventListener( 'wpcf7mailsent', function () { load( false ); } );
	// Tab lange im Hintergrund: Zeitstempel auffrischen (gültig 24 Stunden)
	document.addEventListener( 'visibilitychange', function () {
		if ( document.visibilityState === 'visible' && Date.now() - fetchedAt > 6 * 3600 * 1000 ) {
			load( false );
		}
	} );
} )();
