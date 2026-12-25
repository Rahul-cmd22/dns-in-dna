"""DNS record collection with beginner-friendly learning notes."""

from time import perf_counter
import ipaddress

import dns.resolver

from app.models import Finding


RECORD_GUIDE = {
    "A": ("IPv4 destination", "Four decimal sections, each from 0 to 255.", "The sections do not individually identify a country or owner."),
    "AAAA": ("IPv6 destination", "Eight hexadecimal groups are normally separated by colons; :: compresses zero groups.", "IPv6 provides a much larger address space than IPv4."),
    "CNAME": ("Domain alias", "The value is another hostname that this name points toward.", "Aliases are common with hosting platforms and CDNs."),
    "MX": ("Incoming email route", "The first number is priority; lower numbers are normally tried first.", "MX describes mail delivery, not individual mailboxes."),
    "NS": ("Authoritative DNS server", "Each hostname identifies a server trusted to publish this domain's DNS answers.", "Several nameservers provide resilience if one is unavailable."),
    "TXT": ("Published text record", "Text is shown exactly as DNS returned it, often in quoted sections.", "TXT is used for ownership proofs and email policies; it is not automatically secret data."),
}


def analyze_dns(hostname: str) -> tuple[list[Finding], float | None, list[str], list[str], list[str]]:
    findings: list[Finding] = []
    warnings: list[str] = []
    ipv4: list[str] = []
    ipv6: list[str] = []
    first_timing: float | None = None
    try:
        literal = ipaddress.ip_address(hostname)
    except ValueError:
        literal = None
    if literal is not None:
        matching_type = "A" if literal.version == 4 else "AAAA"
        for record_type, (meaning, reading, note) in RECORD_GUIDE.items():
            value = str(literal) if record_type == matching_type else "Not applicable to a literal IP input"
            findings.append(Finding(
                f"{record_type} record", value, meaning, reading,
                ("The address was entered directly, so no forward DNS lookup was required." if record_type == matching_type else "DNS record collection begins from a domain name; the input is already an IP address."),
            ))
        return findings, 0.0, [str(literal)] if literal.version == 4 else [], [str(literal)] if literal.version == 6 else [], warnings
    record_items = list(RECORD_GUIDE.items())
    for index, (record_type, (meaning, reading, note)) in enumerate(record_items):
        started = perf_counter()
        try:
            answer = dns.resolver.resolve(hostname, record_type, lifetime=5.0)
            elapsed = (perf_counter() - started) * 1000
            if first_timing is None:
                first_timing = elapsed
            values = [item.to_text() for item in answer]
            if record_type == "A":
                ipv4 = values
            elif record_type == "AAAA":
                ipv6 = values
            findings.append(Finding(
                f"{record_type} record", "\n".join(values), meaning, reading,
                note + f" Observed {len(values)} answer(s) in this lookup.",
            ))
        except dns.resolver.NoAnswer:
            findings.append(Finding(
                f"{record_type} record", "Not observed", meaning, reading,
                "No answer was returned in this lookup. That is different from proving the record can never exist.",
            ))
        except dns.resolver.NXDOMAIN:
            findings.append(Finding(
                f"{record_type} record", "Domain does not exist", meaning, reading,
                "The DNS resolver reported NXDOMAIN, meaning the queried domain name does not currently exist.",
            ))
            for remaining_type, (remaining_meaning, remaining_reading, _remaining_note) in record_items[index + 1:]:
                findings.append(Finding(
                    f"{remaining_type} record", "Not applicable", remaining_meaning, remaining_reading,
                    "No record lookup was attempted because DNS reported that the domain name does not exist.",
                ))
            warnings.append("DNS reported that the domain does not exist.")
            break
        except Exception as exc:
            findings.append(Finding(
                f"{record_type} record", "Unavailable", meaning, reading,
                f"The lookup could not be completed ({type(exc).__name__}); no absence is inferred.",
            ))
            warnings.append(f"{record_type} lookup unavailable.")
    return findings, first_timing, ipv4, ipv6, warnings
