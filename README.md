# Hookline

Hookline is a personal phishing email analyzer. It evaluates message wording and pasted headers, then checks extracted indicators with configured online reputation services. Online lookups are on by default; the checkbox on the page can turn them off for a local-only review.

## Run locally

Requires Node.js 18 or newer. No package installation is required.

```sh
cp .env.example .env
node server.js
```

Open [http://localhost:3000](http://localhost:3000). On Windows PowerShell, copy the example with `Copy-Item .env.example .env`.

## Online services

Copy `.env.example` to `.env`, add the provider keys you have, and restart Hookline:

| Service | Environment variable | Checks |
| --- | --- | --- |
| VirusTotal | `VIRUSTOTAL_API_KEY` | URL and SHA-256 file hash reputation |
| Google Safe Browsing | `GOOGLE_SAFE_BROWSING_API_KEY` | URL reputation (non-commercial use; commercial products should evaluate Google Web Risk) |
| AbuseIPDB | `ABUSEIPDB_API_KEY` | Public IPv4 reputation |
| URLhaus | `URLHAUS_AUTH_KEY` | Malware URL and SHA-256 payload hash reputation |
| OpenPhish | `OPENPHISH_FEED_URL` (optional override) | Exact URL match against its feed; defaults to the public feed |
| Live DNS | No key required | Sender/domain A/AAAA, MX, NS, SPF, DMARC, and available DKIM-selector records |

The analyzer sends only extracted URLs, sender domains, public sending IPs, and an explicitly entered SHA-256 hash to the server; it does not send the pasted message body. The user can turn online lookups off before analyzing. Full URLs may include identifying paths or query values, so review them before checking if they may contain one-time tokens or private data. Provider quotas and usage terms apply. Google Safe Browsing's standard API is for non-commercial use; commercial use should evaluate Google Web Risk. OpenPhish's community feed has its own terms. Do not put API keys in browser code or commit `.env`.

Without a provider key, that service is shown as **not configured** and is not treated as a clean result. If no threat-intelligence lookup completed, Hookline returns **Incomplete check** instead of claiming the email is likely safe.

## What the rating means

The score is a heuristic risk indicator, not a machine-learning verdict or a guarantee. It combines local signals (such as suspicious requests, urgency, links, and supplied authentication results) with a strong boost for a direct threat-intelligence match. It does not independently validate SPF/DKIM signatures; for pasted headers it interprets the receiving mail system's existing `Authentication-Results` header. A passing SPF, DKIM, or DMARC result does not prove an email is benign.

The analyzer never follows links, opens or uploads attachments, or connects to an inbox. Message text is analyzed in the browser. Reputation providers receive only extracted indicators when online checks are enabled. As with any third-party lookup, provider terms and data handling apply to submitted indicators.

## Current scope

- Paste email content or raw headers
- Local checks for urgency, sensitive-data requests, payment cues, attachment mentions, and suspicious link properties
- Parse existing SPF/DKIM/DMARC results and compare `From` with `Reply-To`
- Reputation checks for VirusTotal, Google Safe Browsing, AbuseIPDB, URLhaus, and OpenPhish
- DNS address/MX/NS plus sender SPF/DMARC and DKIM-selector record lookups
- SHA-256 hash reputation queries, with no file upload
- Responsive interface, explainable signals, and practical next steps

## Security and privacy notes

This project is intended for personal analysis and local use. If you host it publicly, add appropriate rate limiting, abuse prevention, HTTPS, operational monitoring, and a clear privacy notice. A user controlled server can still receive malformed requests; keep Node.js updated and avoid exposing an unprotected instance as a public lookup proxy.

## License

No license is specified. Add a license before redistributing if you want to grant others reuse rights.

