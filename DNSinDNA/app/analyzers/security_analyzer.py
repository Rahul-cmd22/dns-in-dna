"""Objective TLS certificate and HTTP security-header observations."""

from datetime import datetime, timezone
import socket
import ssl

from app.models import Finding


HEADER_GUIDE = {
    "Strict-Transport-Security": ("HSTS", "Tells supporting browsers to prefer HTTPS for a stated period."),
    "Content-Security-Policy": ("Content Security Policy", "Declares browser rules for permitted content sources."),
    "X-Content-Type-Options": ("Content type protection", "Commonly asks browsers not to guess a different file type."),
    "X-Frame-Options": ("Framing policy", "Older header controlling whether other pages may place this page in a frame."),
    "Referrer-Policy": ("Referrer policy", "Controls how much referring-page information a browser may send."),
    "Permissions-Policy": ("Browser feature policy", "Declares access rules for selected browser capabilities."),
}


def analyze_security(hostname: str, http_context: dict) -> tuple[list[Finding], list[str]]:
    findings: list[Finding] = []
    warnings: list[str] = []
    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=6) as raw:
            with context.wrap_socket(raw, server_hostname=hostname) as secured:
                certificate = secured.getpeercert()
                cipher = secured.cipher()
                subject = dict(item[0] for item in certificate.get("subject", []))
                issuer = dict(item[0] for item in certificate.get("issuer", []))
                expires_raw = certificate.get("notAfter")
                expires = ssl.cert_time_to_seconds(expires_raw) if expires_raw else None
                days = int((expires - datetime.now(timezone.utc).timestamp()) / 86400) if expires else None
                alternative_names = [value for kind, value in certificate.get("subjectAltName", []) if kind == "DNS"]
                findings.extend([
                    Finding("TLS connection", secured.version() or "Observed", "The version of encryption that the app and server agreed to use.", "TLS 1.2 and TLS 1.3 are version names, not website ratings.", "This describes this connection only; it is not a full security audit."),
                    Finding("Certificate subject", subject.get("commonName", "Not exposed"), "The main website name written in the certificate.", "Other covered names are usually listed in the Covered hostnames row.", "This name shows certificate coverage, not the identity of the person who runs the site."),
                    Finding("Covered hostnames", "\n".join(alternative_names) if alternative_names else "Not exposed", "DNS names listed in the certificate's Subject Alternative Name extension.", "A wildcard such as *.example.com can cover many first-level subdomains, but not every possible depth.", "Coverage means the certificate may be valid for those names; it does not prove ownership of their content."),
                    Finding("Certificate issuer", issuer.get("organizationName", issuer.get("commonName", "Not exposed")), "The organization that checked and signed the certificate.", "It works like a trusted certificate provider for the HTTPS connection.", "A known issuer does not automatically make every page or download trustworthy."),
                    Finding("Valid from", certificate.get("notBefore", "Not exposed"), "Beginning of the certificate's validity window.", "The date is normally expressed in GMT/UTC.", "A valid date window is one objective certificate condition."),
                    Finding("Expires", f"{expires_raw or 'Not exposed'} ({days} days remaining)" if days is not None else "Not exposed", "End of the certificate's validity window.", "A negative remaining-day count would mean the date has passed.", "Certificates are renewed periodically, so this value changes."),
                    Finding("Cipher", cipher[0] if cipher else "Not exposed", "The named set of encryption methods used for this connection.", "It is the technical recipe chosen to scramble and protect the data in transit.", "The app reports the name without turning it into a score."),
                ])
    except ssl.SSLCertVerificationError as exc:
        findings.append(Finding("TLS certificate", "Verification failed", "The certificate could not be verified by the local trust store.", "Check the error note rather than treating it as a complete website verdict.", str(exc)))
    except Exception as exc:
        findings.append(Finding("TLS inspection", "Unavailable", "Certificate details could not be observed.", "The host may not support HTTPS or the connection may be blocked.", f"No certificate status is inferred ({type(exc).__name__})."))
        warnings.append("TLS inspection unavailable.")

    response = http_context.get("response")
    for header, (label, meaning) in HEADER_GUIDE.items():
        value = response.headers.get(header) if response is not None else None
        findings.append(Finding(label, value or "Not observed", meaning, "The exact directive is shown when the server exposed this response header.", "Not observed does not prove the site never sends it on other pages or responses."))
    return findings, warnings
