# API

```
https://ipcheck.toolforge.org/index.php?ip=8.8.8.8&api=true&key=APIKEYHERE
```

* `ip` - the IP address
* `api` - set to `true`
* `key` - your API key, found at the bottom of the page after logging in
* `refresh` - optional, set to `true` to skip the cache

Example result (shortened):

```json
{
  "summary": {
    "flagged": 1,
    "checked": 7,
    "sources": ["proxycheck.io"]
  },
  "globalblocks": {
    "title": "Wikimedia global blocks",
    "result": {
      "blocked": false,
      "blocks": []
    }
  },
  "localblocks": {
    "title": "Blocks on all projects",
    "result": {
      "blocked": true,
      "blocks": [
        {
          "wiki": "frwiki",
          "target": "8.8.8.0/24",
          "reason": "Proxy ouvert",
          "flags": ["Account creation disabled"],
          "expiry": "2029-10-03T12:08:36Z"
        }
      ],
      "history": []
    }
  },
  "proxycheck": {
    "title": "proxycheck.io",
    "result": {
      "detections": {
        "proxy": false,
        "vpn": true,
        "tor": false,
        "hosting": true
      },
      "proxy": true,
      "riska": 66,
      "coordinates": {
        "latitude": 37.751,
        "longitude": -97.822,
        "city": null,
        "region": null,
        "country": "United States",
        "country_code": "US"
      }
    }
  },
  "ipHub": {
    "title": "IPHub",
    "result": {
      "block": 1,
      "isp": "GOOGLE"
    }
  },
  "ipHunter": {
    "title": "IPHunter",
    "error": "Provider rate limit reached (HTTP 429)."
  },
  "cache": {
    "title": "Cache",
    "result": {
      "cached": "no"
    }
  }
}
```

`abuseipdb` has the `score` (0-100) and `reports` of the last 90 days, `internetdb` the open `ports`, `tags` and `hostnames`. They don't count in the `summary`.

`coordinates` is in the results of proxycheck.io, IPQualityScore, VPNAPI.io and ipstack when they know the place. Without a `city` it is only the middle of the country.

Misusing or overusing the API is grounds for a ban. We have finite resources, please don't take more than your share.
