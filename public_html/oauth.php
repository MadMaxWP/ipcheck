<?php
/**
 * Written in 2013 by Brad Jorsch
 *
 * To the extent possible under law, the author(s) have dedicated all copyright 
 * and related and neighboring rights to this software to the public domain 
 * worldwide. This software is distributed without any warranty. 
 *
 * See <http://creativecommons.org/publicdomain/zero/1.0/> for a copy of the 
 * CC0 Public Domain Dedication.
 */

// ******************** CONFIGURATION ********************

/**
 * The consumer token and secret come from the OAUTH_CONSUMER_KEY and
 * OAUTH_CONSUMER_SECRET envvars. OAUTH_USER_AGENT is optional.
 */
require_once __DIR__ . '/../bootstrap.php';

/**
 * Set this to the Special:OAuth/authorize URL. 
 * To work around MobileFrontend redirection, use /wiki/ rather than /w/index.php.
 */
$mwOAuthAuthorizeUrl = 'https://meta.wikimedia.org/wiki/Special:OAuth/authorize';

/**
 * Set this to the interwiki prefix for the OAuth central wiki.
 */
$mwOAuthIW = 'meta';

/**
 * This should normally be "500". But Tool Labs insists on overriding valid 500
 * responses with a useless error page.
 */
$errorCode = 200;

// ****************** END CONFIGURATION ******************

// Setup the session cookie
session_name( 'IPCheck' );
$params = session_get_cookie_params();
session_set_cookie_params(
	$params['lifetime'],
	dirname( $_SERVER['SCRIPT_NAME'] )
);

/**
 * Start the session only if one is not already active.
 */
function ensureSession() {
	if ( session_status() !== PHP_SESSION_ACTIVE ) {
		session_start();
	}
}

// IPCheck: require an explicit sign-in before contacting Meta.
function ipcheckLoginNonce(): string {
    $nonce = $_COOKIE['__Host-ipcheck-login'] ?? '';
    return is_string( $nonce ) && preg_match( '/\A[a-f0-9]{64}\z/', $nonce ) ? $nonce : '';
}

// Do not create a PHP session or read the OAuth configuration for new visitors.
function ipcheckLoginPage( $lookup = null, int $status = 200 ): never {
    if ( session_status() === PHP_SESSION_ACTIVE ) {
        session_write_close();
    }
    $nonce = ipcheckLoginNonce() ?: bin2hex( random_bytes( 32 ) );
    setcookie( '__Host-ipcheck-login', $nonce, [
        'expires' => time() + 1800, 'path' => '/', 'secure' => true,
        'httponly' => true, 'samesite' => 'Lax',
    ] );
    // Keep the original lookup in the POST, out of the external callback URL.
    $hidden = '';
    $address = '';
    if ( is_string( $lookup ) && strlen( $lookup ) <= 128 ) {
        $value = htmlspecialchars( $lookup, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8' );
        $hidden = '<input type="hidden" name="ip" value="' . $value . '">';
        if ( filter_var( $lookup, FILTER_VALIDATE_IP ) !== false ) {
            $address = '<div class="form-group"><label for="ip_input">IP address</label>'
                . '<input class="form-control" type="text" id="ip_input" dir="ltr" value="'
                . $value . '" readonly></div>';
        }
    }
    $message = $status === 200
        ? ( $address === '' ? 'Log in with your Wikimedia account to use IPCheck.' : 'Log in with your Wikimedia account to check this IP address.' )
        : 'Your login expired or could not be verified. Allow cookies and try again.';
    $messageAttr = $status === 200 ? '' : ' class="alert-danger" role="alert"';
    $scriptNonce = base64_encode( random_bytes( 18 ) );
    http_response_code( $status );
    header( 'Content-Type: text/html; charset=UTF-8' );
    header( 'Cache-Control: private, no-store' );
    header( 'Referrer-Policy: no-referrer' );
    header( 'X-Robots-Tag: noindex, nofollow' );
    header( "Content-Security-Policy: default-src 'none'; style-src 'nonce-$scriptNonce'; script-src 'nonce-$scriptNonce'; base-uri 'none'; frame-ancestors 'none'" );
    echo <<<HTML
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Proxy API Checker</title>
<style nonce="$scriptNonce">
/* Match the Bootstrap 3 layout used by index.php without external requests. */
*{box-sizing:border-box}
body{margin:0;background:#fff;color:#333;font:14px/1.42857143 "Helvetica Neue",Helvetica,Arial,sans-serif}
a{color:#337ab7;text-decoration:none}
a:hover,a:focus{color:#23527c;text-decoration:underline}
a:focus-visible,button:focus-visible{outline:2px solid #245580;outline-offset:3px}
button,input{font:inherit;color:inherit}
button{cursor:pointer}
.alert{padding:20px;margin-bottom:20px;background:#f44336;color:#fff;border:1px solid transparent;border-radius:4px}
.alert a,.alert a:focus,.alert a:hover{color:#fff;text-decoration:underline}
.closebtn{float:right;background:none;border:none;padding:0 2px;line-height:20px;margin-left:15px;font-size:22px;font-weight:700}
.closebtn:hover,.closebtn:focus{color:#111}
.container{margin:auto;padding:0 15px}
.col-sm-12,.col-sm-9,.col-sm-3{min-height:1px;padding:0 15px}
h1{font-size:36px;margin:20px 0 10px;font-weight:700;line-height:1.1}
h1 a,h1 a:hover,h1 a:focus{color:#000}
hr{margin:20px 0;border:0;border-top:1px solid #eee}
p{margin:0 0 10px}
.form-group{margin-bottom:15px}
label{display:inline-block;margin-bottom:5px;font-weight:700}
.form-control{width:100%;height:34px;display:block;padding:6px 12px;line-height:1.42857143;color:#555;background:#eee;border:1px solid #ccc;border-radius:4px;box-shadow:inset 0 1px 1px rgba(0,0,0,.075)}
.btn{display:inline-block;padding:6px 12px;margin-bottom:0;line-height:1.42857143;text-align:center;vertical-align:middle;border:1px solid #ccc;border-radius:4px}
.btn-default{color:#333;background:#fff linear-gradient(#fff,#e0e0e0);text-shadow:0 1px 0 #fff;box-shadow:inset 0 1px 0 rgba(255,255,255,.15),0 1px 1px rgba(0,0,0,.075)}
.btn-default:hover,.btn-default:focus{background:#e0e0e0;border-color:#adadad}
.btn-default:active{background:#d4d4d4;box-shadow:inset 0 3px 5px rgba(0,0,0,.125)}
.alert-danger{padding:15px;margin-bottom:15px;color:#a94442;background:#f2dede;border:1px solid #ebccd1;border-radius:4px}
.panel{margin-bottom:20px;background:#fff;border:1px solid #ddd;border-radius:4px;box-shadow:0 1px 2px rgba(0,0,0,.05);overflow:hidden}
.panel-heading{padding:10px 15px;background:#f5f5f5 linear-gradient(#f5f5f5,#e8e8e8);border-bottom:1px solid #ddd}
.panel-title{margin:0;font-size:16px;line-height:1.1;font-weight:500}
.list-group-item{display:block;color:#555;padding:10px 15px}
.list-group-item+.list-group-item{border-top:1px solid #ddd}
.list-group-item:hover,.list-group-item:focus{color:#555;background:#f5f5f5;text-decoration:none}
.list-group-item:focus-visible{outline-offset:-3px}
.text-center{text-align:center}
.text-muted{color:#777;font-size:85%}
footer.col-sm-12{padding-bottom:15px}
.credits{margin-top:10px}
@media(min-width:768px){
 .container{width:750px;display:grid;grid-template-columns:minmax(0,3fr) minmax(0,1fr)}
 .col-sm-12{grid-column:1/-1}
}
@media(min-width:992px){.container{width:970px}}
@media(min-width:1200px){.container{width:1170px}}
@media(max-width:767px){
 .container{padding:0}
 h1{font-size:30px}
 section{margin-bottom:24px}
 .alert{padding:15px}
 .btn{min-height:42px}
}
</style>
<style nonce="$scriptNonce">html.ipcheck-notice-dismissed #ipcheck-notice{display:none!important}</style>
<script nonce="$scriptNonce">
(function () {
    const key = `ipcheck-notice-dismissed`;
    function restoreDismissal() {
        try {
            if (localStorage.getItem(key) === `1`) {
                document.documentElement.classList.add(key);
            }
        } catch (error) {}
    }
    restoreDismissal();
    window.addEventListener(`pageshow`, function (event) {
        if (event.persisted) restoreDismissal();
    });
    window.addEventListener(`storage`, function (event) {
        if (event.key === key && event.newValue === `1`) document.documentElement.classList.add(key);
    });
})();
</script>
</head>
<body>
<div class="alert" id="ipcheck-notice">
    <button class="closebtn" type="button" aria-label="Dismiss notice" hidden>&times;</button>
    <strong>Notice!</strong> IPCheck is currently not being actively maintained.
    The codebase has been frozen, and all outstanding issues on GitHub have been closed.
    <a href="https://en.wikipedia.org/w/index.php?title=User_talk:SQL&amp;oldid=954401394#The_future_of_IPCheck" target="_blank" rel="noopener noreferrer">More details</a>
</div>
<script nonce="$scriptNonce">
(function () {
    const notice = document.getElementById('ipcheck-notice');
    const close = notice.querySelector('button');
    const key = 'ipcheck-notice-dismissed';
    close.hidden = false;
    close.addEventListener('click', function () {
        notice.hidden = true;
        try { localStorage.setItem(key, '1'); } catch (error) {}
    });
})();
</script>
<main class="container">
    <header class="col-sm-12">
        <h1><a href="index.php">Proxy API Checker</a></h1>
        <hr>
    </header>
    <section class="col-sm-9" aria-label="Wikimedia login">
        <form action="index.php?action=authorize" method="post">
            <input type="hidden" name="ipcheck_login" value="$nonce">
            $hidden
            $address
            <p$messageAttr>$message</p>
            <button type="submit" class="btn btn-default">Log in with Wikimedia</button>
        </form>
    </section>
    <aside class="col-sm-3" aria-label="Data sources">
        <div class="panel panel-default">
            <div class="panel-heading"><h2 class="panel-title">API sources</h2></div>
            <div class="list-group">
                <a target="_blank" rel="noopener noreferrer" class="list-group-item" href="https://www.ipqualityscore.com/">IPQualityScore</a>
                <a target="_blank" rel="noopener noreferrer" class="list-group-item" href="https://proxycheck.io/">proxycheck.io</a>
                <a target="_blank" rel="noopener noreferrer" class="list-group-item" href="https://iphub.info/">IPHub</a>
                <a target="_blank" rel="noopener noreferrer" class="list-group-item" href="https://getipintel.net/">GetIPIntel</a>
                <a target="_blank" rel="noopener noreferrer" class="list-group-item" href="https://www.iphunter.info/">IPHunter</a>
                <a target="_blank" rel="noopener noreferrer" class="list-group-item" href="https://vpnapi.io/">VPNAPI.io</a>
                <a target="_blank" rel="noopener noreferrer" class="list-group-item" href="https://stat.ripe.net/">RIPEstat</a>
                <a target="_blank" rel="noopener noreferrer" class="list-group-item" href="https://ipstack.com/">ipstack</a>
                <a target="_blank" rel="noopener noreferrer" class="list-group-item" href="https://www.stopforumspam.com/">StopForumSpam</a>
                
                <a target="_blank" rel="noopener noreferrer" class="list-group-item" href="https://metrics.torproject.org/onionoo.html">Onionoo / TOR Metrics</a>
            </div>
        </div>
        <div class="panel panel-default">
            <div class="panel-heading"><h2 class="panel-title">DNSBL sources</h2></div>
            <div class="list-group">
                
                <a target="_blank" rel="noopener noreferrer" class="list-group-item" href="https://www.spamhaus.org/zen">Spamhaus ZEN</a>
                <a target="_blank" rel="noopener noreferrer" class="list-group-item" href="https://www.spamcop.net/">SpamCop</a>
                <a target="_blank" rel="noopener noreferrer" class="list-group-item" href="https://dshield.org/">Dshield / Internet Storm Center</a>
            </div>
        </div>
    </aside>
    <footer class="col-sm-12 text-center">
        <hr>
        <small class="text-muted">No port scanning is done from Toolforge.</small>
        <div class="credits">Brought to you by
            <a target="_blank" rel="noopener noreferrer" href="https://en.wikipedia.org/wiki/User:SQL">SQL</a>,
            <a target="_blank" rel="noopener noreferrer" href="https://en.wikipedia.org/wiki/User:MusikAnimal">MusikAnimal</a>
            and <a target="_blank" rel="noopener noreferrer" href="https://meta.wikimedia.org/wiki/User:Max">Max</a>
        </div>
        <div>
            <a target="_blank" rel="noopener noreferrer" href="https://github.com/MadMaxWP/ipcheck">View source</a>
            · <a target="_blank" rel="noopener noreferrer" href="stats.php">Stats</a>
            · <a target="_blank" rel="noopener noreferrer" href="https://aivanalysis.toolforge.org/queries/">More tools from SQL</a>
        </div>
    </footer>
</main>
</body>
</html>
HTML;
    exit;
}

// Limit the time spent waiting for Meta. Keep OAuth errors in the original
// response handlers, and handle transport errors separately from invalid tokens.
function ipcheckOAuthRequest( $ch ) {
    curl_setopt( $ch, CURLOPT_CONNECTTIMEOUT, 3 );
    curl_setopt( $ch, CURLOPT_TIMEOUT, 10 );
    $body = curl_exec( $ch );
    $status = curl_getinfo( $ch, CURLINFO_HTTP_CODE );
    if ( $body === false || $body === '' || $status === 429 || $status >= 500 ) {
        error_log( 'IPCheck OAuth request failed (HTTP ' . $status . ', cURL ' . curl_errno( $ch ) . ')' );
        if ( session_status() === PHP_SESSION_ACTIVE ) {
            session_write_close();
        }
        http_response_code( 503 );
        header( 'Cache-Control: no-store' );
        header( 'Content-Type: text/plain; charset=UTF-8' );
        exit( 'Wikimedia sign-in is temporarily unavailable. Please try again shortly.' );
    }
    return $body;
}

$ipcheckCallback = !empty( $_GET['oauth_verifier'] );
$ipcheckLogin = !$ipcheckCallback && ( $_GET['action'] ?? '' ) === 'authorize';
$ipcheckHasSession = session_status() === PHP_SESSION_ACTIVE || !empty( $_COOKIE[session_name()] );

if ( $ipcheckCallback ) {
    if ( !$ipcheckHasSession || !is_string( $_GET['oauth_verifier'] ) ) {
        ipcheckLoginPage( null, 400 );
    }
    // Keep the IP from the start of the login, even if a callback has a query.
    unset( $persist_ip );
} elseif ( $ipcheckLogin ) {
    if ( ( $_SERVER['REQUEST_METHOD'] ?? '' ) !== 'POST' ) {
        ipcheckLoginPage( $persist_ip ?? null );
    }
    $nonce = ipcheckLoginNonce();
    $submitted = $_POST['ipcheck_login'] ?? '';
    if ( $nonce === '' || !is_string( $submitted ) || !hash_equals( $nonce, $submitted )
        || ( $_SERVER['HTTP_SEC_FETCH_SITE'] ?? 'same-origin' ) !== 'same-origin' ) {
        ipcheckLoginPage( $_POST['ip'] ?? null, 403 );
    }
    $persist_ip = $_POST['ip'] ?? null;
} elseif ( !$ipcheckHasSession ) {
    ipcheckLoginPage( $persist_ip ?? null );
}
if ( isset( $persist_ip ) && ( !is_string( $persist_ip ) || strlen( $persist_ip ) > 128 ) ) {
    unset( $persist_ip );
}

// Read the OAuth configuration
$gUserAgent = ipcheckEnv( 'OAUTH_USER_AGENT', 'IPCheck/1.0 (https://ipcheck.toolforge.org/)' );
$gConsumerKey = ipcheckEnv( 'OAUTH_CONSUMER_KEY' );
$gConsumerSecret = ipcheckEnv( 'OAUTH_CONSUMER_SECRET' );
if ( $gConsumerKey === '' || $gConsumerSecret === '' ) {
	header( "HTTP/1.1 $errorCode Internal Server Error" );
	echo 'OAuth is not configured';
	exit(0);
}

// Load the user token (request or access) from the session
$gTokenKey = '';
$gTokenSecret = '';
ensureSession();

$_SESSION['wiki'] = 'enwiki';
$wiki = 'enwiki';

$mwOAuthUrl = 'https://meta.wikimedia.org/w/index.php?title=Special:OAuth';
$_SESSION['mwOAuthUrl'] = $mwOAuthUrl;

if ( isset( $_SESSION['tokenKey'] ) ) {
	$gTokenKey = $_SESSION['tokenKey'];
	$gTokenSecret = $_SESSION['tokenSecret'] ?? '';
}

// Do not identify visitors without credentials or use a pending request token.
if ( !$ipcheckLogin ) {
    $ipcheckMissingToken = !is_string( $gTokenKey ) || $gTokenKey === ''
        || !is_string( $gTokenSecret ) || $gTokenSecret === '';
    $ipcheckPending = ( $_SESSION['ipcheck_pending'] ?? null ) === $gTokenKey;
    if ( $ipcheckMissingToken || ( !$ipcheckCallback && $ipcheckPending ) ) {
        ipcheckLoginPage( $persist_ip ?? $_SESSION['ip'] ?? null, $ipcheckCallback ? 400 : 200 );
    }
    if ( !$ipcheckPending ) {
        unset( $_SESSION['ipcheck_pending'] );
    }
}
if ( isset( $persist_ip ) ) {
    $_SESSION['ip'] = $persist_ip;
} elseif ( $ipcheckLogin ) {
    unset( $_SESSION['ip'] );
}

// Fetch the access token if this is the callback from requesting authorization
if ( !empty( $_GET['oauth_verifier'] ) ) {
	fetchAccessToken();
	session_write_close();
	header( 'Location: index.php' );
	exit;
}

// Take any requested action
switch ( $_GET['action'] ?? '' ) {

	case 'authorize':
		doAuthorizationRedirect();
		exit;

	case 'identify':
		// Identity is fetched just below.
		break;

}

$identity = doIdentify();
if( $identity !== FALSE ) {
	$username = $identity->username ?? '';
	$editcount = $identity->editcount ?? 0;
	$registration = $identity->registered ?? '';
	$blocked = $identity->blocked ?? FALSE;
	if( isset( $_SESSION['ip'] ) ) { $theip = $_SESSION['ip']; unset( $_SESSION['ip'] ); }
	session_write_close();
} else {
	session_write_close();
	exit;
}

// ******************** CODE ********************


/**
 * Utility function to sign a request
 *
 * Note this doesn't properly handle the case where a parameter is set both in 
 * the query string in $url and in $params, or non-scalar values in $params.
 *
 * @param string $method Generally "GET" or "POST"
 * @param string $url URL string
 * @param array $params Extra parameters for the Authorization header or post 
 * 	data (if application/x-www-form-urlencoded).
 * @return string Signature
 */
function sign_request( $method, $url, $params = array() ) {
	global $gConsumerSecret, $gTokenSecret;

	$parts = parse_url( $url );

	// We need to normalize the endpoint URL
	$scheme = isset( $parts['scheme'] ) ? $parts['scheme'] : 'http';
	$host = isset( $parts['host'] ) ? $parts['host'] : '';
	$port = isset( $parts['port'] ) ? $parts['port'] : ( $scheme == 'https' ? '443' : '80' );
	$path = isset( $parts['path'] ) ? $parts['path'] : '';
	if ( ( $scheme == 'https' && $port != '443' ) ||
		( $scheme == 'http' && $port != '80' ) 
	) {
		// Only include the port if it's not the default
		$host = "$host:$port";
	}

	// Also the parameters
	$pairs = array();
	parse_str( isset( $parts['query'] ) ? $parts['query'] : '', $query );
	$query += $params;
	unset( $query['oauth_signature'] );
	if ( $query ) {
		$query = array_combine(
			// rawurlencode follows RFC 3986 since PHP 5.3
			array_map( 'rawurlencode', array_keys( $query ) ),
			array_map( 'rawurlencode', array_values( $query ) )
		);
		ksort( $query, SORT_STRING );
		foreach ( $query as $k => $v ) {
			$pairs[] = "$k=$v";
		}
	}

	$toSign = rawurlencode( strtoupper( $method ) ) . '&' .
		rawurlencode( "$scheme://$host$path" ) . '&' .
		rawurlencode( join( '&', $pairs ) );
	$key = rawurlencode( $gConsumerSecret ) . '&' . rawurlencode( $gTokenSecret );
	return base64_encode( hash_hmac( 'sha1', $toSign, $key, true ) );
}

/**
 * Request authorization
 * @return void
 */
function doAuthorizationRedirect() {
	global $mwOAuthUrl, $mwOAuthAuthorizeUrl, $gUserAgent, $gConsumerKey, $gTokenSecret, $errorCode;

	// First, we need to fetch a request token.
	// The request is signed with an empty token secret and no token key.
	$gTokenSecret = '';
	$url = $mwOAuthUrl . '/initiate';
	$url .= strpos( $url, '?' ) ? '&' : '?';
	$url .= http_build_query( array(
		'format' => 'json',
		
		// OAuth information
		'oauth_callback' => 'oob', // Must be "oob" or something prefixed by the configured callback URL
		'oauth_consumer_key' => $gConsumerKey,
		'oauth_version' => '1.0',
		'oauth_nonce' => md5( microtime() . mt_rand() ),
		'oauth_timestamp' => time(),

		// We're using secret key signatures here.
		'oauth_signature_method' => 'HMAC-SHA1',
	) );
	$signature = sign_request( 'GET', $url );
	$url .= "&oauth_signature=" . urlencode( $signature );
	$ch = curl_init();
	curl_setopt( $ch, CURLOPT_URL, $url );
	curl_setopt( $ch, CURLOPT_USERAGENT, $gUserAgent );
	curl_setopt( $ch, CURLOPT_HEADER, 0 );
	curl_setopt( $ch, CURLOPT_RETURNTRANSFER, 1 );
	$data = ipcheckOAuthRequest( $ch );
	if ( !$data ) {
		header( "HTTP/1.1 $errorCode Internal Server Error" );
		echo 'Curl error (doAuthorizationRedirect): ' . htmlspecialchars( curl_error( $ch ) );
		exit(0);
	}
	curl_close( $ch );
	$token = json_decode( $data );
	if ( is_object( $token ) && isset( $token->error ) ) {
		header( "HTTP/1.1 $errorCode Internal Server Error" );
		echo 'Error retrieving token: ' . htmlspecialchars( $token->error ) . '<br>' . htmlspecialchars( $token->message ?? '' );
		exit(0);
	}
	if ( !is_object( $token ) || !isset( $token->key ) || !isset( $token->secret ) ) {
		header( "HTTP/1.1 $errorCode Internal Server Error" );
		echo 'Invalid response from token request';
		exit(0);
	}

	// Now we have the request token, we need to save it for later.
	ensureSession();
	$_SESSION['tokenKey'] = $token->key;
	$_SESSION['tokenSecret'] = $token->secret;
	$_SESSION['ipcheck_pending'] = $token->key;
	session_write_close();

	// Then we send the user off to authorize
	$url = $mwOAuthAuthorizeUrl;
	$url .= strpos( $url, '?' ) ? '&' : '?';
	$url .= http_build_query( array(
		'oauth_token' => $token->key,
		'oauth_consumer_key' => $gConsumerKey,
	) );
	header( "Location: $url" );
	echo 'Please see <a href="' . htmlspecialchars( $url ) . '">' . htmlspecialchars( $url ) . '</a>';
	exit;
}

/**
 * Handle a callback to fetch the access token
 * @return void
 */
function fetchAccessToken() {
	global $mwOAuthUrl, $gUserAgent, $gConsumerKey, $gTokenKey, $gTokenSecret, $errorCode;

	$url = $mwOAuthUrl . '/token';
	$url .= strpos( $url, '?' ) ? '&' : '?';
	$url .= http_build_query( array(
		'format' => 'json',
		'oauth_verifier' => $_GET['oauth_verifier'],

		// OAuth information
		'oauth_consumer_key' => $gConsumerKey,
		'oauth_token' => $gTokenKey,
		'oauth_version' => '1.0',
		'oauth_nonce' => md5( microtime() . mt_rand() ),
		'oauth_timestamp' => time(),

		// We're using secret key signatures here.
		'oauth_signature_method' => 'HMAC-SHA1',
	) );
	$signature = sign_request( 'GET', $url );
	$url .= "&oauth_signature=" . urlencode( $signature );
	$ch = curl_init();
	curl_setopt( $ch, CURLOPT_URL, $url );
	curl_setopt( $ch, CURLOPT_USERAGENT, $gUserAgent );
	curl_setopt( $ch, CURLOPT_HEADER, 0 );
	curl_setopt( $ch, CURLOPT_RETURNTRANSFER, 1 );
	$data = ipcheckOAuthRequest( $ch );
	if ( !$data ) {
		header( "HTTP/1.1 $errorCode Internal Server Error" );
		echo 'Curl error (fetchAccessToken): ' . htmlspecialchars( curl_error( $ch ) );
		exit(0);
	}
	curl_close( $ch );
	$token = json_decode( $data );
	if ( is_object( $token ) && isset( $token->error ) ) {
		header( "HTTP/1.1 $errorCode Internal Server Error" );
		echo 'Error retrieving token: ' . htmlspecialchars( $token->error ) . '<br>' . htmlspecialchars( $token->message ?? '' );
		exit(0);
	}
	if ( !is_object( $token ) || !isset( $token->key ) || !isset( $token->secret ) ) {
		header( "HTTP/1.1 $errorCode Internal Server Error" );
		echo 'Invalid response from token request';
		exit(0);
	}

	// Save the access token
	ensureSession();
	$_SESSION['tokenKey'] = $gTokenKey = $token->key;
	$_SESSION['tokenSecret'] = $gTokenSecret = $token->secret;
	session_write_close();
}

/**
 * Request a JWT and verify it
 * @return object|false Verified identity payload on success
 */
function doIdentify() {
	global $mwOAuthUrl, $gUserAgent, $gConsumerKey, $gTokenKey, $gConsumerSecret, $errorCode;

	$url = $mwOAuthUrl . '/identify';
	$headerArr = array(
		// OAuth information
		'oauth_consumer_key' => $gConsumerKey,
		'oauth_token' => $gTokenKey,
		'oauth_version' => '1.0',
		'oauth_nonce' => md5( microtime() . mt_rand() ),
		'oauth_timestamp' => time(),

		// We're using secret key signatures here.
		'oauth_signature_method' => 'HMAC-SHA1',
	);
	$signature = sign_request( 'GET', $url, $headerArr );
	$headerArr['oauth_signature'] = $signature;

	$header = array();
	foreach ( $headerArr as $k => $v ) {
		$header[] = rawurlencode( $k ) . '="' . rawurlencode( $v ) . '"';
	}
	$header = 'Authorization: OAuth ' . join( ', ', $header );

	$ch = curl_init();
	
	curl_setopt( $ch, CURLOPT_URL, $url );
	curl_setopt( $ch, CURLOPT_HTTPHEADER, array( $header ) );
	curl_setopt( $ch, CURLOPT_USERAGENT, $gUserAgent );
	curl_setopt( $ch, CURLOPT_HEADER, 0 );
	curl_setopt( $ch, CURLOPT_RETURNTRANSFER, 1 );
	$data = ipcheckOAuthRequest( $ch );
	if ( !$data ) {
		header( "HTTP/1.1 $errorCode Internal Server Error" );
		echo 'Curl error (doIdentify): ' . htmlspecialchars( curl_error( $ch ) );
		exit(0);
	}
	$err = json_decode( $data );
	if ( is_object( $err ) && isset( $err->error ) && $err->error === 'mwoauthdatastore-access-token-not-found' ) {
		// Offer a fresh login locally instead of starting another OAuth request.
		unset( $_SESSION['tokenKey'], $_SESSION['tokenSecret'], $_SESSION['ipcheck_pending'] );
		ipcheckLoginPage( $_SESSION['ip'] ?? null );
	}

	// There are three fields in the response
	$fields = explode( '.', $data );
	if ( count( $fields ) !== 3 ) {
		header( "HTTP/1.1 $errorCode Internal Server Error" );
		echo 'Invalid identify response: ' . htmlspecialchars( $data );
		exit(0);
	}

	// Validate the header. MWOAuth always returns alg "HS256".
	$header = base64_decode( strtr( $fields[0], '-_', '+/' ), true );
	if ( $header !== false ) {
		$header = json_decode( $header );
	}
	if ( !is_object( $header ) || ( $header->typ ?? '' ) !== 'JWT' || ( $header->alg ?? '' ) !== 'HS256' ) {
		header( "HTTP/1.1 $errorCode Internal Server Error" );
		echo 'Invalid header in identify response: ' . htmlspecialchars( $data );
		exit(0);
	}

	// Verify the signature
	$sig = base64_decode( strtr( $fields[2], '-_', '+/' ), true );
	$check = hash_hmac( 'sha256', $fields[0] . '.' . $fields[1], $gConsumerSecret, true );
	if ( $sig === false || !hash_equals( $check, $sig ) ) {
		header( "HTTP/1.1 $errorCode Internal Server Error" );
		echo 'JWT signature validation failed: ' . htmlspecialchars( $data );
		exit(0);
	}

	// Decode the payload
	$payload = base64_decode( strtr( $fields[1], '-_', '+/' ), true );
	if ( $payload !== false ) {
		$payload = json_decode( $payload );
	}
	if ( !is_object( $payload ) ) {
		header( "HTTP/1.1 $errorCode Internal Server Error" );
		echo 'Invalid payload in identify response: ' . htmlspecialchars( $data );
		exit(0);
	}

	return( $payload );
}

?>
