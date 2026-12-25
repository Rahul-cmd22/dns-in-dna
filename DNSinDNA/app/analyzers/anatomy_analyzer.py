"""Break familiar domain, URL, and IP text into teachable pieces."""

import ipaddress
from urllib.parse import parse_qsl, urlsplit

from app.models import Finding
from app.validation import ValidatedTarget


def analyze_anatomy(target: ValidatedTarget, ipv4: list[str], ipv6: list[str] | None = None) -> list[Finding]:
    parsed = urlsplit(target.url)
    labels = target.hostname.rstrip(".").split(".")
    right_to_left = " ← ".join(reversed(labels))
    findings = [
        Finding(
            "Domain labels", " · ".join(labels),
            "A domain is a hierarchy of labels separated by dots.",
            f"DNS hierarchy is understood from right to left: {right_to_left}.",
            "The rightmost label is the top-level DNS label. Determining the registrable domain can require a public-suffix list for endings such as co.uk.",
        ),
        Finding(
            "Do DNS labels denote a place?", labels[-1],
            "Most DNS labels are chosen names in a hierarchy; they do not automatically encode a server's location.",
            "Generic endings such as .com or .org describe namespaces. Two-letter endings can be country-code top-level domains, but usage policies differ.",
            "Even a country-code ending does not prove where the server, company, owner, or visitor is physically located. Use it only as a naming clue.",
        ),
        Finding(
            "URL scheme", parsed.scheme.upper(),
            "The scheme tells software which communication method to use.",
            "HTTP is the web protocol; HTTPS means HTTP carried through a TLS-encrypted connection.",
            "A scheme describes the connection method, not the subject or trustworthiness of the content.",
        ),
        Finding(
            "URL path", parsed.path or "/",
            "The path asks for a particular resource inside the website.",
            "Slash-separated segments often resemble folders, but a server can interpret them however it chooses.",
            "/ is the root path. A path does not necessarily correspond to a physical file on a disk.",
        ),
        Finding(
            "URL query", parsed.query or "Not present",
            "Optional key/value information sent after a question mark in a URL.",
            "Pairs commonly look like name=value and are separated by &. This URL contains " + str(len(parse_qsl(parsed.query, keep_blank_values=True))) + " parsed pair(s).",
            "Query text can affect search, filtering, tracking, or page state. This app reports it without interpreting private meaning.",
        ),
    ]
    for address in ipv4:
        ip = ipaddress.IPv4Address(address)
        octets = address.split(".")
        binary = ".".join(f"{int(part):08b}" for part in octets)
        findings.append(Finding(
            f"IPv4 anatomy — {address}",
            " | ".join(f"Octet {index + 1}: {part}" for index, part in enumerate(octets)),
            "IPv4 is a 32-bit number displayed as four easier-to-read decimal octets.",
            f"Each octet represents eight binary bits. Full binary form: {binary}.",
            f"Every octet must be 0–255. A value such as 543 is invalid. Here {octets[0]} is simply the decimal value of the first eight bits; it does not stand for a country, city, or company by itself. Network meaning depends on the routing prefix and allocation record. This address is {'global' if ip.is_global else 'not globally routable'}.",
        ))
    for address in ipv6 or []:
        ip = ipaddress.IPv6Address(address)
        expanded = ip.exploded
        groups = expanded.split(":")
        findings.append(Finding(
            f"IPv6 anatomy — {address}",
            " | ".join(f"Group {index + 1}: {group}" for index, group in enumerate(groups)),
            "IPv6 is a 128-bit address displayed as eight hexadecimal groups when fully expanded.",
            f"Expanded form: {expanded}. Hexadecimal uses digits 0–9 and letters a–f; :: can compress one continuous run of zero groups.",
            f"No single group reliably denotes a country or owner. Meaning depends on the assigned routing prefix. This address is {'global' if ip.is_global else 'not globally routable'}.",
        ))
    return findings
