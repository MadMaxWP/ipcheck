# IPCheck

Tool to help identify proxies, VPNs and webhosts: https://ipcheck.toolforge.org/

Originally written by [SQL](https://en.wikipedia.org/wiki/User:SQL), with major rewrites by [Max](https://meta.wikimedia.org/wiki/User:Max). Maintained by [MusikAnimal](https://en.wikipedia.org/wiki/User:MusikAnimal) and Max.

## Setup

Runs on the Toolforge build service. Pushing to `main` deploys it.

Set these with `toolforge envvars create`:

* `OAUTH_CONSUMER_KEY`, `OAUTH_CONSUMER_SECRET`
* `PROXYCHECK_KEY`, `VPNAPI_KEY`, `IPHUNTER_KEY`, `IPHUB_KEY`, `IPQS_KEY`, `IPSTACK_KEY`, `ABUSEIPDB_KEY`
* `GETIPINTEL_EMAIL`

## API

See [API.md](API.md).
