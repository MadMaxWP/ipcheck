<?php
// Health check for Toolforge. Does not touch the database on purpose, so a
// ToolsDB outage does not restart the web service in a loop.
header( 'Content-Type: text/plain' );
header( 'Cache-Control: no-store' );
echo "ok\n";
