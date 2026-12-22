<?php
echo "<html>
<head>
	<title>IPBELinks</title>
</head>
<body>
";
$form = "
<form method='get' action='/ipcheck/ipbe-grant.php'>
	<label for='user'>User name:</label><br>
	<input type='text' name='user' id='user'>
	<input type='submit'><br>
</form>
<hr>
<a href='/ipcheck/ipbe-grant.php'>Home</a><br>
</body>
</html>
";
if( empty( $_GET['user'] ) ) {
	die( $form );
}

$user = $_GET['user'];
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
	<li>{{UserIPBE|$user}} Insert reason here. ~~~~</li>
	<li>{{OTRS_ticket||}}</li>
</ul>
";
echo $form;
?>