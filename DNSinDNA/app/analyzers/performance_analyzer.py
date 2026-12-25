"""Basic, explicitly non-laboratory timing observations."""

from app.models import Finding


def analyze_performance(dns_ms: float | None, http_context: dict) -> list[Finding]:
    total = http_context.get("total_ms")
    redirects = http_context.get("redirects")
    return [
        Finding("DNS lookup time", f"{dns_ms:.1f} ms" if dns_ms is not None else "Unavailable", "How long one local DNS query took.", "1,000 milliseconds equal one second.", "Caching, resolver choice, network conditions, and location can change this number."),
        Finding("Basic request time", f"{total:.1f} ms" if total is not None else "Unavailable", "How long the app waited to connect and receive the website's response details.", "The number also includes redirects followed during this request.", "It is a simple learning measurement—not the time required to display every image and script in a browser."),
        Finding("Redirect count", str(redirects) if redirects is not None else "Unavailable", "Number of HTTP redirects followed before the final response.", "Zero means the entered URL directly produced the final response in this run.", "Redirects can be intentional and do not automatically indicate a problem."),
    ]
