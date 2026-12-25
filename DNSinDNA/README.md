# DNS IN DNA

**Decode the DNA Behind Every Domain.**

An educational Python desktop application for exploring publicly available
domain and website infrastructure facts. It reports observations and short
explanations; it does not scan ports, test vulnerabilities, or assign scores.

## Requirements

- Python 3.13
- Internet access for live analysis

## Setup and run (Windows PowerShell)

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python main.py
```

If the environment already exists, only the last command is required. Always
run it from the project directory.

## How to use

1. Enter a public URL, private IP, `localhost`, or a trusted intranet hostname.
2. Choose **DECODE DOMAIN**.
3. Follow the progress message while the background worker collects results.
4. Explore Overview, DNS, Network, Security, Server, and Performance.
5. Search inside a tab to find a particular concept or value.
6. Hover a row or cell to follow a finding across its explanations.

You can enter a private IP address, localhost, or a trusted intranet hostname. The app can follow 
website redirects and use external services to look up public IP information. Private IP addresses are 
never sent to the public geolocation service.

## Architecture

```text
PySide6 interface
  -> validator and URL normalizer
  -> background analysis coordinator
       -> DNS analyzer
       -> HTTP/server analyzer
       -> IP network analyzer
       -> TLS/security analyzer
       -> performance analyzer
       -> URL/IP anatomy analyzer
  -> factual result sections with learning notes
```

## Suggested demonstrations

- `example.com` — simple reserved demonstration domain
- `http://example.com` — demonstrates the independent HTTPS probe
- `localhost` — demonstrates local-target handling when a local service exists
- A domain controlled or explicitly permitted by the demonstrator

Never use the project to probe a target without permission.

## Network data and limitations

DNS answers come from `dnspython`. Broad IP network organization, ASN,
approximate region, and timezone are requested from the documented ipapi.co
JSON endpoint. If that service is unavailable or rate-limited, the app keeps
the DNS results and attempts the standardized RDAP bootstrap service for basic
registered network-range information. If both sources fail, the profile is
marked unavailable. IP geolocation is
inherently approximate and may describe a hosting provider or CDN edge. It must
not be treated as the website owner's physical location.

TLS details are observed directly with Python's `ssl` and `socket` libraries.
HTTP facts come from Requests. All timings are basic observations made on the
local connection and are not lab-grade performance benchmarks.

## Test suite

```powershell
.venv\Scripts\python -m unittest discover -s tests -v
```

The tests cover validation, URL/IP anatomy, DNS no-answer wording, HTTP and
HTTPS behaviour, timeout handling, and private-address geolocation protection.

## Known limitations

- DNS and HTTP answers can vary by time, resolver, network, and visitor region.
- IP location is approximate and may represent a CDN or hosting provider.
- Certificate inspection currently uses the normal HTTPS port.
- Timings are single local observations, not laboratory benchmarks.
- Headers are self-reported by the responding server and may differ by page.
- Unavailable or not observed never means confirmed universal absence.
