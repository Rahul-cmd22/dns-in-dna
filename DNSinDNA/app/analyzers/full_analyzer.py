"""Coordinate analyzers and organize findings without scoring."""

import ipaddress
from datetime import datetime

from app.analyzers.dns_analyzer import analyze_dns
from app.analyzers.anatomy_analyzer import analyze_anatomy
from app.analyzers.http_analyzer import analyze_http
from app.analyzers.network_analyzer import analyze_network
from app.analyzers.performance_analyzer import analyze_performance
from app.analyzers.security_analyzer import analyze_security
from app.models import AnalysisResult, Finding
from app.validation import ValidatedTarget


def analyze_target(target: ValidatedTarget, progress=None) -> AnalysisResult:
    report = progress or (lambda _message: None)
    result = AnalysisResult()
    report("Reading public DNS records…")
    dns_findings, dns_ms, ipv4, ipv6, dns_warnings = analyze_dns(target.hostname)
    private_resolution = any(not ipaddress.ip_address(address).is_global for address in ipv4)
    if private_resolution and not target.allow_private:
        warning = "The domain resolved to a private or local address. Enable Private / Local mode to connect to it."
        blocked = [Finding("Private/local connection", "Not attempted", "The target resolved outside the public internet.", "Enable Private / Local mode only for a target you recognize and intend to inspect.", "No HTTP or TLS connection was made to the local address.")]
        result.sections = {"Overview": blocked, "DNS": dns_findings, "Network": blocked, "Security": blocked, "Server": blocked, "Performance": analyze_performance(dns_ms, {})}
        result.findings = blocked
        result.warnings = dns_warnings + [warning]
        return result
    report("Following the website's HTTP journey…")
    server_findings, http_context, http_warnings = analyze_http(target.url)
    if not server_findings:
        server_findings = [Finding(
            "HTTP response", "Unavailable",
            "The app could not observe a final web-server response.",
            "Check the status note for timeout, certificate, or connection details.",
            "Unavailable is not the same as proving the website has no server.",
        )]
    report("Identifying the responding IP network…")
    network_findings, network_warnings = analyze_network(ipv4)
    report("Inspecting HTTPS, certificate, and browser headers…")
    security_findings, security_warnings = analyze_security(target.hostname, http_context)
    report("Organizing timings and learning notes…")
    performance_findings = analyze_performance(dns_ms, http_context)

    overview = [
        Finding("Analysis timestamp", datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z"), "Local date and time when this analysis was organized.", "Use it to distinguish results from different runs.", "DNS, certificates, redirects, headers, and timings can change after this moment."),
        Finding("How accuracy is handled", "Observed facts and estimates are labelled separately", "DNS, HTTP and TLS values are directly observed during the run; IP location is a database estimate.", "Look for words such as observed, registered, estimated, unavailable, and not observed.", "The app does not replace missing data with guesses and never treats an estimated IP city as an organization's address."),
        Finding("Entered target", target.entered, "The website text supplied for this analysis.", "A domain is the named part; a URL can also include scheme, path, and query.", "The input is normalized before public lookups begin."),
        Finding("Domain", target.hostname, "The website name used for the lookup.", "Read it from right to left: an ending such as .com is the top-level domain.", "Extra names placed on the left, such as blog.example.com, are called subdomains."),
        Finding("Resolved IPv4", "\n".join(ipv4) if ipv4 else "Not observed", "The numbered internet destinations returned for this name.", "Each IPv4 address contains four sections from 0 to 255.", "A website can use several addresses to share traffic, provide backups, or use a CDN."),
    ]
    overview.extend(analyze_anatomy(target, ipv4, ipv6))
    if private_resolution:
        overview.insert(1, Finding("Target scope", "Private / local network", "The resolved address is not globally routed on the public internet.", "Results describe the exact internal target entered from the current network.", "The app does not discover neighbours, scan ports, or search the surrounding network."))
    else:
        overview.insert(1, Finding("Target scope", "Public internet", "The observed address is globally routable.", "Public does not mean owned by the website; hosting and CDN networks are common.", "Only publicly exposed responses are inspected."))
    if http_context:
        overview.extend([
            Finding("Final destination", http_context["final_url"], "Where the request ended after redirects.", "HTTPS at the beginning means TLS encryption was requested.", "This observation applies to this request and can change."),
            Finding("HTTPS observed", "Yes" if http_context["final_url"].lower().startswith("https://") else "No", "Whether the final destination used an HTTPS URL.", "HTTPS protects the connection in transit when certificate validation succeeds.", "HTTPS is important, but it is not by itself proof that all site content is trustworthy."),
        ])
    result.sections = {
        "Overview": overview,
        "DNS": dns_findings,
        "Network": network_findings,
        "Security": security_findings,
        "Server": server_findings,
        "Performance": performance_findings,
    }
    result.findings = overview
    result.warnings = dns_warnings + http_warnings + network_warnings + security_warnings
    response = http_context.get("response")
    if response is not None:
        response.close()
    return result
