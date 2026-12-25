"""HTTP journey and response facts."""

from time import perf_counter

import requests
from urllib.parse import urlsplit, urlunsplit

from app.models import Finding


def analyze_http(url: str) -> tuple[list[Finding], dict, list[str]]:
    started = perf_counter()
    try:
        response = requests.get(
            url, timeout=(5, 10), allow_redirects=True,
            headers={"User-Agent": "DNS-IN-DNA/1.0 Educational Explorer"}, stream=True,
        )
        total_ms = (perf_counter() - started) * 1000
        history = response.history
        context = {
            "response": response,
            "total_ms": total_ms,
            "redirects": len(history),
            "final_url": response.url,
        }
        chain = "\n".join([f"{item.status_code} → {item.url}" for item in history] + [f"{response.status_code} → {response.url}"])
        findings = [
            Finding("Final URL", response.url, "The destination reached after normal redirects.", "Compare it with what you entered; the scheme, host, or path may change.", "Redirects are commonly used for HTTPS, canonical domains, language, or moved pages."),
            Finding("HTTP status", str(response.status_code), "The short numbered reply returned by the website.", "2xx means success, 3xx means redirect, 4xx means the request could not be served, and 5xx means the server had trouble.", "The number describes this request right now—not the whole website forever."),
            Finding("Redirect journey", chain, "Every HTTP step followed to reach the final page.", "Read from top to bottom; each arrow leads to the next response.", f"This request followed {len(history)} redirect(s)."),
            Finding("Content type", response.headers.get("Content-Type", "Not exposed"), "The kind of content the server says it returned.", "Common examples are text/html, application/json, and image/png.", "The value comes from the response header and can include a character encoding."),
            Finding("Server header", response.headers.get("Server", "Not exposed"), "Optional software or platform label sent by the server.", "Treat it as a self-reported hint, not guaranteed proof of the exact software.", "Not exposed means the header was not observed; it does not mean no server software exists."),
        ]
        if response.url.lower().startswith("https://"):
            findings.append(Finding("HTTPS availability", "Available and observed", "The final response used an HTTPS connection.", "HTTPS means HTTP was carried through TLS for this request.", "This is a connection fact, not a complete verdict about website content."))
        else:
            parsed = urlsplit(url)
            https_url = urlunsplit(("https", parsed.netloc, parsed.path or "/", parsed.query, ""))
            try:
                probe = requests.get(
                    https_url, timeout=(4, 6), allow_redirects=True,
                    headers={"User-Agent": "DNS-IN-DNA/1.0 Educational Explorer"}, stream=True,
                )
                findings.append(Finding("HTTPS availability", f"Available — returned HTTP {probe.status_code}", "A separate request successfully reached the HTTPS version.", "The status code describes the HTTPS response received by this probe.", "Availability does not guarantee that every page or resource uses HTTPS."))
                probe.close()
            except requests.exceptions.SSLError:
                findings.append(Finding("HTTPS availability", "Reached, but certificate verification failed", "An HTTPS service responded but its certificate was not trusted by this environment.", "Certificate verification and service reachability are separate observations.", "No broad safety verdict is inferred."))
            except requests.exceptions.RequestException as exc:
                findings.append(Finding("HTTPS availability", "Not observed", "The independent HTTPS probe did not produce a usable response.", "This result applies only to this attempt from the current network.", f"Failure type: {type(exc).__name__}. This does not prove HTTPS can never be available."))
        header_lessons = {
            "Date": ("Response date", "When the server says it generated the response, normally in GMT."),
            "Cache-Control": ("Cache instructions", "Rules for whether and how long browsers or intermediary caches may reuse the response."),
            "Content-Length": ("Declared response size", "Number of body bytes declared by the server, when supplied."),
            "Content-Encoding": ("Transfer compression", "Encoding such as gzip or br used to compress the response in transit."),
            "Via": ("Intermediary path hint", "Optional indication that a proxy or gateway handled the response."),
            "X-Powered-By": ("Technology hint", "Optional self-reported framework or platform label."),
        }
        for header, (label, meaning) in header_lessons.items():
            value = response.headers.get(header)
            findings.append(Finding(
                label, value or "Not observed", meaning,
                f"This value comes from the {header} response header when exposed.",
                "Headers can vary by page, CDN edge, request method, and time. Not observed is not proof of universal absence.",
            ))
        findings.extend([
            Finding("2xx status family", "The request worked", "Codes from 200 to 299 mean the server accepted the request and completed it in some way.", "200 means OK; 201 means something was created; 204 means success but no page content was returned.", "A successful request does not automatically mean every statement or download on the page is trustworthy."),
            Finding("3xx status family", "The visitor is being redirected", "Codes from 300 to 399 point the browser somewhere else or tell it to reuse a saved copy.", "301 and 308 usually mean a permanent move; 302 and 307 usually mean a temporary move; 304 means use the cached copy.", "Redirects are normal when a site moves to HTTPS, changes an address, selects a language, or opens a login page."),
            Finding("4xx status family", "The request could not be served", "Codes from 400 to 499 mean the server understood the connection but could not complete this particular request.", "400 means badly formed, 401 asks for login, 403 refuses access, and 429 means too many requests were sent.", "It does not always mean the human user made a mistake; the URL, permissions, or automated request may be the cause."),
            Finding("404 Not Found", "The requested resource was not found", "The server was reached, but it did not find a resource matching that URL at that moment.", "The domain and server can be working normally while one path returns 404.", "A 404 can result from a mistyped path, moved content, deleted content, or deliberate hiding. It is not the same as the whole website being offline."),
            Finding("5xx status family", "The server had trouble", "Codes from 500 to 599 mean the website server or another service behind it failed while processing the request.", "500 is a general server error, 502 means a middle server received a bad reply, 503 means temporarily unavailable, and 504 means a middle server waited too long.", "The problem may be temporary and may affect only this page or request."),
        ])
        return findings, context, []
    except requests.exceptions.SSLError:
        return [], {}, ["HTTPS certificate verification failed during the web request."]
    except requests.exceptions.Timeout:
        return [], {}, ["The website request timed out before a response was observed."]
    except requests.exceptions.RequestException as exc:
        return [], {}, [f"Website response unavailable ({type(exc).__name__})."]
