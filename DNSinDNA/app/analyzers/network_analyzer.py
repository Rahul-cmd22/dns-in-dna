"""Broad IP network identity and approximate geolocation."""

import socket
import ipaddress
from datetime import datetime

import requests

from app.models import Finding


def _readable_utc_offset(raw) -> tuple[str, str]:
    """Turn +0530 into UTC+05:30 and a short human explanation."""
    value = str(raw or "").strip()
    if len(value) == 5 and value[0] in "+-" and value[1:].isdigit():
        hours = int(value[1:3])
        minutes = int(value[3:5])
        direction = "ahead of" if value[0] == "+" else "behind"
        parts = [f"{hours} {'hour' if hours == 1 else 'hours'}"]
        if minutes:
            parts.append(f"{minutes} {'minute' if minutes == 1 else 'minutes'}")
        duration = " and ".join(parts)
        return f"UTC{value[0]}{value[1:3]}:{value[3:5]}", f"{duration} {direction} UTC"
    return value or "Not observed", "The source did not return a standard numeric UTC offset."


def analyze_network(ip_addresses: list[str]) -> tuple[list[Finding], list[str]]:
    if not ip_addresses:
        return [Finding("Network profile", "Unavailable", "Network information begins with a resolved IP address.", "Resolve an A record first.", "No IPv4 address was observed, so no location or ASN lookup was attempted.")], []
    ip = ip_addresses[0]
    findings = [Finding("Analyzed IP", ip, "The first IPv4 address selected for the network profile.", "IPv4 has four sections called octets; every octet ranges from 0 to 255.", "A site may return several IPs, and visitors in other places may receive a different one.")]
    try:
        reverse_name = socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror, TimeoutError):
        reverse_name = "Not observed"
    findings.append(Finding(
        "Reverse DNS name", reverse_name,
        "An optional hostname found by looking up the IP address in reverse.",
        "Forward DNS maps a name to an IP; reverse DNS attempts the opposite direction.",
        "A reverse name is controlled by the IP network operator and need not match the website domain.",
    ))
    address = ipaddress.ip_address(ip)
    if not address.is_global:
        scope = "private" if address.is_private else "local or special-purpose"
        findings.extend([
            Finding("Address scope", scope.title(), "This address is not globally routed on the public internet.", "Private IPv4 commonly uses 10.0.0.0/8, 172.16.0.0/12, or 192.168.0.0/16.", "Its meaning and reach depend on the current local network."),
            Finding("Public geolocation", "Not applicable", "Public IP-location databases are not queried for local/private addresses.", "A private address can be reused independently on many different networks.", "No physical location or timezone can be inferred from a private address."),
            Finding("Exact physical server location", "Cannot be determined", "A private address identifies a device only inside the current local network.", "The same private address may exist in homes, colleges, and offices around the world.", "Only the local network administrator can reliably identify the device's physical placement."),
        ])
        return findings, []
    try:
        response = requests.get(f"https://ipapi.co/{ip}/json/", timeout=6, headers={"User-Agent": "DNS-IN-DNA/1.0"})
        response.raise_for_status()
        data = response.json()
        if data.get("error"):
            raise ValueError(data.get("reason", "lookup error"))
        location = ", ".join(filter(None, [data.get("city"), data.get("region"), data.get("country_name")])) or "Not observed"
        organization = str(data.get("org") or "Not observed")
        timezone_name = str(data.get("timezone") or "Not observed")
        offset_display, offset_explanation = _readable_utc_offset(data.get("utc_offset"))
        timezone_area = ", ".join(filter(None, [data.get("region"), data.get("country_name")])) or "Not observed"
        delivery_markers = ("amazon", "aws", "cloudfront", "cloudflare", "akamai", "fastly", "microsoft", "google", "cdn", "hosting")
        likely_delivery_network = any(marker in organization.lower() for marker in delivery_markers)
        role_value = "Likely cloud, hosting, or CDN infrastructure" if likely_delivery_network else "Network operator; exact role not confirmed"
        checked_at = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")
        findings.extend([
            Finding("ASN", str(data.get("asn") or "Not observed"), "A number used to identify the network carrying this IP on the internet.", "It normally starts with AS and ends with digits, such as AS15169.", "It identifies a network company or operator—not the person who owns the website."),
            Finding("Network organization", organization, "The company or organization linked to this IP range.", "This is often the hosting company, internet provider, or CDN.", "The name may belong to a cloud provider rather than the website's own company."),
            Finding("Likely network role", role_value, "A cautious interpretation based on the network organization name.", "Cloud and CDN networks serve many unrelated websites from shared locations.", "This is a clue, not proof of the website's hosting design."),
            Finding("Estimated responding server/network location — not website address", location, "A rough database estimate for the server or network edge that answered this request.", "Country is broad, region is more specific, and city is the narrowest estimate shown.", "It is not the website owner's campus, office, or legal address. It may be a CDN edge or cloud server."),
            Finding("Exact physical server location", "Cannot be confirmed from IP alone", "DNS and IP data do not reveal a verified building or server-room address.", "The displayed city is a database estimate for the responding IP range.", "Cloud platforms and CDNs may move or replicate content across many physical servers."),
            Finding("How geolocation is estimated", "IP-range database estimate", "Databases compare the IP with address ranges used by known network companies and service regions.", "Think of it as a rough network-area clue, not live GPS.", "VPNs, mobile networks, cloud hosting and CDNs can make the displayed place very different from the website organization."),
            Finding("Estimated IP-location timezone — not organization timezone", timezone_name, "The timezone commonly used in the IP database's estimated area.", f"The database connects this timezone to the estimated area: {timezone_area}.", "It does not tell us the website organization's official timezone or working hours."),
            Finding("Timezone details", f"{timezone_name} | {offset_display} | Estimated area: {timezone_area}", "A readable combination of the timezone name, UTC difference, and estimated network area.", offset_explanation + ".", "An offset is not a unique location: several countries or regions can share the same UTC offset."),
            Finding("UTC offset", offset_display, "Estimated difference between that timezone and the world's UTC reference clock.", offset_explanation + ".", "Offsets can change with daylight-saving rules. The IANA timezone name is more informative than the number alone."),
            Finding("Coordinates", f"{data.get('latitude', 'Not observed')}, {data.get('longitude', 'Not observed')}", "Approximate database coordinates for the IP region.", "Latitude is north/south; longitude is east/west.", "These coordinates are not precise enough to identify a building or person."),
            Finding("Geolocation data source", "ipapi.co", "The public IP database used for this estimate.", "Different databases may return different cities or timezones for the same IP.", "The source is shown so the result can be checked rather than treated as unquestionable fact."),
            Finding("Location confidence", "Approximate and database-dependent", "IP geolocation is an estimate, not a verified address.", "Country-level results are usually more dependable than city-level results, but neither is guaranteed.", "Treat the city, coordinates and timezone as clues about the responding network only."),
            Finding("Location data checked at", checked_at, "The local time when this app requested the location estimate.", "A later run may return a different result if routing or the database changes.", "Keeping the timestamp makes changing infrastructure easier to explain."),
            Finding("Website organization's physical location", "Cannot be determined from DNS/IP alone", "A website's network path does not reliably reveal its owner's campus, office, or legal address.", "Use an official contact page or verified institutional record for the organization's real-world address.", "Keep business location and responding-network location as two separate facts."),
        ])
        try:
            registry_response = requests.get(
                f"https://rdap.org/ip/{ip}", timeout=6,
                headers={"User-Agent": "DNS-IN-DNA/1.0"},
            )
            registry_response.raise_for_status()
            registry = registry_response.json()
            findings.extend([
                Finding("Registered network name", str(registry.get("name") or registry.get("handle") or "Not observed"), "The name recorded for the containing IP allocation.", "This comes from RDAP registration data, not from the geolocation database.", "It usually describes the address-block holder and may still be a cloud or hosting provider."),
                Finding("Registered IP range", f"{registry.get('startAddress', 'Not observed')} — {registry.get('endAddress', 'Not observed')}", "The registered address block containing the analyzed IP.", "The observed IP should fall between the starting and ending addresses.", "This is a network-allocation boundary, not a map boundary."),
                Finding("Registry country code", str(registry.get("country") or "Not observed"), "A country code present in the network registry record, when supplied.", "It may describe registration administration rather than where the responding machine physically sits.", "Do not use a registry country code as proof of server or organization location."),
                Finding("Registration data source", "RDAP bootstrap service (rdap.org)", "The standardized registry lookup used to cross-check network ownership and range.", "RDAP and geolocation answer different questions: registration versus estimated location.", "Keeping both sources separate avoids treating an estimate as an official address."),
            ])
        except Exception:
            findings.append(Finding("Registration cross-check", "Unavailable", "The separate RDAP network-registration lookup did not return usable data.", "The geolocation estimate remains labelled with its own source and limitations.", "No registry fact was guessed to fill the gap."))
        return findings, []
    except Exception as exc:
        try:
            rdap = requests.get(f"https://rdap.org/ip/{ip}", timeout=6, headers={"User-Agent": "DNS-IN-DNA/1.0"})
            rdap.raise_for_status()
            data = rdap.json()
            start = data.get("startAddress", "Not observed")
            end = data.get("endAddress", "Not observed")
            findings.extend([
                Finding("Registered network", str(data.get("name") or data.get("handle") or "Not observed"), "Registry label for the allocated IP range.", "This comes from the RDAP registry fallback, not a geolocation estimate.", "Registry allocation identifies an address block and may name a provider rather than the website."),
                Finding("Registered address range", f"{start} — {end}", "Beginning and end of the containing registered IP block.", "The analyzed IP falls somewhere inside this range.", "A registered range is an administrative allocation, not a physical-location boundary."),
                Finding("Approximate location and timezone", "Unavailable", "Geolocation fields were not returned by the registry fallback.", "RDAP focuses on registration, while location requires a separate approximate database.", f"The geolocation source failed ({type(exc).__name__}); no location was guessed."),
            ])
            return findings, ["Geolocation unavailable; official-style RDAP registration fallback was used."]
        except Exception as fallback_exc:
            findings.append(Finding("Network profile", "Unavailable", "ASN, broad location, timezone, and registry lookup.", "Neither source returned a usable response.", f"No network identity or location is inferred ({type(fallback_exc).__name__})."))
            return findings, ["IP network profile unavailable; DNS results remain usable."]
