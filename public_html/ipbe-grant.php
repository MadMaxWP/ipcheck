<?php
echo "<html>
<head>
	<meta charset='utf-8'>
	<title>IPBELinks</title>
</head>
<body>
";
$form = "
<form method='get' action='ipbe-grant.php'>
	<label for='user'>User name:</label><br>
	<input type='text' name='user' id='user'>
	<input type='submit'><br>
</form>
<hr>
<a href='ipbe-grant.php'>Home</a><br>
</body>
</html>
";
if( empty( $_GET['user'] ) ) {
	die( $form );
}

$name = is_string( $_GET['user'] ) ? $_GET['user'] : '';
$user = rawurlencode( $name );
$name = htmlspecialchars( $name, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8' );
$enwb = "https://en.wikipedia.org/wiki";
echo "
<h3>Links:</h3>
<ul>
	<li><a href='$enwb/Special:Contribs/$user'>Contribs</a></li>
	<li><a href='$enwb/User:$user'>Userpage</a></li>
	<li><a href='$enwb/User_talk:$user'>Talkpage</a></li>
	<li><a href='$enwb/Special:CentralAuth/$user'>CentralAuth</a></li>
	<li><a href='$enwb/Special:UserRights/$user'>Userrights</a></li>
	<li><a href='$enwb/Special:CheckUserLog?cuSearch=$user&cuSearchType=target'>CU Log</a></li>
	<li><a href='$enwb/Special:CheckUser/$user'>Check User</a></li>
	<li><a href='$enwb/WP:IPBELOG'>IPBELOG</a></li>
	<li>{{UserIPBE|$name}} Insert reason here. ~~~~</li>
	<li>{{OTRS_ticket||}}</li>
</ul>
";
echo $form;
?>