/**
 * FGR Antispam: holt beim Laden einen frisch signierten Zeitstempel und trägt ihn in alle CF7-, Kommentar- und Registrierungsformulare ein.
 * Funktioniert auch mit Seiten-Cache, weil der Zeitstempel nicht im HTML steht.
 * Nach dem Absenden und nach langer Inaktivität wird ein neuer geholt.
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

	function load() {
		var forms = document.querySelectorAll( 'form.wpcf7-form, form#commentform, form.comment-form, form.woocommerce-form-register, form#registerform' );
		if ( ! forms.length ) {
			return;
		}
		get( cfg.url )
			.catch( function () { return get( cfg.ajax ); } ) // REST gesperrt: über admin-ajax.php
			.then( function ( data ) {
				fetchedAt = Date.now();
				forms.forEach( function ( form ) {
					set( form, cfg.t, String( data.t ) );
					set( form, cfg.s, String( data.s ) );
				} );
			} )
			.catch( function () {} );
	}

	if ( document.readyState === 'loading' ) {
		document.addEventListener( 'DOMContentLoaded', load );
	} else {
		load();
	}
	// nach einer erfolgreichen Einsendung: neuer Zeitstempel für die nächste Nachricht
	document.addEventListener( 'wpcf7mailsent', load );
	// Tab lange im Hintergrund: Zeitstempel auffrischen (gültig 24 Stunden)
	document.addEventListener( 'visibilitychange', function () {
		if ( document.visibilityState === 'visible' && Date.now() - fetchedAt > 6 * 3600 * 1000 ) {
			load();
		}
	} );
} )();
