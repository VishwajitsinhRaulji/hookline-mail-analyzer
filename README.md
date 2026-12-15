# Hookline

Hookline is a personal phishing email analyzer. It gives a readable, evidence-based risk estimate from message wording and pasted mail headers, then optionally checks extracted indicators with online reputation services.

## Run locally

Requires Node.js 18 or newer. No package installation is required.

```sh
cp .env.example .env
node server.js
```

Open [http://localhost:3000](http://localhost:3000). On Windows PowerShell, copy the example with `Copy-Item .env.example .env`.

## Optional online services

Add provider keys to `.env` on the server, then restart Hookline:

| Service | Environment variable | Checks |
| --- | --- | --- |
| VirusTotal | `VIRUSTOTAL_API_KEY` | URL and SHA-256 file hash reputation |
| Google Safe Browsing | `GOOGLE_SAFE_BROWSING_API_KEY` | URL reputation (non-commercial use; commercial products should evaluate Google Web Risk) |
| AbuseIPDB | `ABUSEIPDB_API_KEY` | Public IPv4 reputation |
| OpenPhish | `OPENPHISH_FEED_URL` (optional override) | Exact URL match against its feed; defaults to the public feed |

Public domain DNS address, MX, and NS records are checked when a URL/domain is included. A check may be omitted, unavailable, or rate limited; those outcomes are not treated as safe results. Provider quotas and usage terms apply. Do not put API keys in browser code or commit `.env`.

## What the rating means

The score is a heuristic risk indicator, not a machine-learning verdict or a guarantee. It combines local signals (such as suspicious requests, urgency, links, and supplied authentication results) with a strong boost for a direct threat-intelligence match. It does not independently validate SPF/DKIM signatures; for pasted headers it interprets the receiving mail system's existing `Authentication-Results` header. A passing SPF, DKIM, or DMARC result does not prove an email is benign.

The analyzer never follows links, opens or uploads attachments, or connects to an inbox. Links, domains, public IPs, or hashes are sent to enabled services only after the user selects the external lookup consent checkbox. Message text is analyzed in the browser. As with any third-party lookup, provider terms and data handling apply to submitted indicators.

## Current scope

- Paste email content or raw headers
- Local checks for urgency, sensitive-data requests, payment cues, attachment mentions, and suspicious link properties
- Parse existing SPF/DKIM/DMARC results and compare `From` with `Reply-To`
- Optional reputation checks for VirusTotal, Google Safe Browsing, AbuseIPDB, and OpenPhish
- DNS address/MX/NS lookups
- SHA-256 hash reputation queries, with no file upload
- Responsive interface, explainable signals, and practical next steps

## Security and privacy notes

This project is intended for personal analysis and local use. If you host it publicly, add appropriate rate limiting, abuse prevention, HTTPS, operational monitoring, and a clear privacy notice. A user controlled server can still receive malformed requests; keep Node.js updated and avoid exposing an unprotected instance as a public lookup proxy.

## License

No license is specified. Add a license before redistributing if you want to grant others reuse rights.

