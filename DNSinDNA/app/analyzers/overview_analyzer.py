"""Collect the small factual data set used by the first MVP."""

import socket
from time import perf_counter

import dns.resolver
import requests

from app.models import AnalysisResult, Finding
from app.validation import ValidatedTarget


def _addresses(hostname: str, record_type: str) -> tuple[list[str], float | None, str | None]:
    started = perf_counter()
    try:
        answer = dns.resolver.resolve(hostname, record_type, lifetime=4.0)
        elapsed = (perf_counter() - started) * 1000
        return sorted({item.to_text() for item in answer}), elapsed, None
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return [], (perf_counter() - started) * 1000, None
    except Exception as exc:
        return [], None, f"{record_type} lookup unavailable: {type(exc).__name__}."


def analyze_overview(target: ValidatedTarget) -> AnalysisResult:
    result = AnalysisResult()
    ipv4, dns_ms, warning4 = _addresses(target.hostname, "A")
    ipv6, _, warning6 = _addresses(target.hostname, "AAAA")
    result.warnings.extend(item for item in (warning4, warning6) if item)

    result.findings.extend([
        Finding("Entered website", target.entered, "The domain or URL supplied for this analysis."),
        Finding("Resolved IPv4", ", ".join(ipv4) if ipv4 else "Not observed", "IPv4 addresses returned by a public DNS lookup."),
        Finding("Resolved IPv6", ", ".join(ipv6) if ipv6 else "Not observed", "IPv6 addresses returned by a public DNS lookup."),
        Finding("DNS lookup time", f"{dns_ms:.1f} ms" if dns_ms is not None else "Unavailable", "A basic local timing, not a lab-grade benchmark."),
    ])

    started = perf_counter()
    try:
        response = requests.get(
            target.url,
            timeout=(4, 8),
            allow_redirects=True,
            headers={"User-Agent": "DNS-IN-DNA/1.0 Educational Explorer"},
            stream=True,
        )
        elapsed = (perf_counter() - started) * 1000
        result.findings.extend([
            Finding("Final URL", response.url, "The destination after following normal web redirects."),
            Finding("HTTP status", str(response.status_code), "The response code returned by the final web server."),
            Finding("HTTPS available", "Yes" if response.url.lower().startswith("https://") else "Not observed", "Whether this request finished over an HTTPS connection."),
            Finding("Website response time", f"{elapsed:.1f} ms", "Elapsed time for this basic request; conditions can change between runs."),
            Finding("Redirect count", str(len(response.history)), "How many HTTP redirects were followed before the final response."),
        ])
        response.close()
    except requests.exceptions.SSLError:
        result.warnings.append("The HTTPS certificate could not be verified. No safety verdict is inferred.")
    except requests.exceptions.Timeout:
        result.warnings.append("The website request timed out before a response was observed.")
    except requests.exceptions.RequestException as exc:
        result.warnings.append(f"The website response was unavailable: {type(exc).__name__}.")
    return result
