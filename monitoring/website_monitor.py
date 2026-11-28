
import re
from collections import deque
from urllib.parse import urljoin, urlparse

import requests


class WebsiteMonitor:

    def __init__(self):
        self.api_url = "http://127.0.0.1:5000/api/events/analyze"

        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "Sentriq-Authorized-Monitor/1.0"
        })

        self.max_pages = 20
        self.timeout = 5

        self.allowed_hosts = {
            "127.0.0.1",
            "localhost"
        }

        self.visited = set()

    def is_authorized_url(self, url):
        parsed = urlparse(url)

        if parsed.scheme not in ("http", "https"):
            return False

        hostname = parsed.hostname

        return hostname in self.allowed_hosts

    def extract_links(self, html, current_url):
        links = set()

        pattern = r'href=["\']([^"\']+)["\']'

        for match in re.findall(pattern, html, re.IGNORECASE):

            absolute_url = urljoin(current_url, match)

            parsed = urlparse(absolute_url)

            # Only HTTP/HTTPS
            if parsed.scheme not in ("http", "https"):
                continue

            # Only same authorized host
            if parsed.hostname not in self.allowed_hosts:
                continue

            # Remove fragments
            clean_url = absolute_url.split("#")[0]

            links.add(clean_url)

        return links

    def analyze_page(self, url, source_ip="127.0.0.1"):
        try:

            response = self.session.get(
                url,
                timeout=self.timeout,
                allow_redirects=True
            )

            analysis_data = {
                "source_ip": source_ip,
                "method": "GET",
                "url": url,
                "parameters": "",
                "user_agent": self.session.headers.get("User-Agent", ""),
                "frequency": 1,
                "body": "",
                "status_code": response.status_code,
                "response_size": len(response.content),
                "event_source": "REAL_LOG"
            }

            analysis_response = requests.post(
                self.api_url,
                json=analysis_data,
                timeout=self.timeout
            )

            result = analysis_response.json()

            return {
                "url": url,
                "status_code": response.status_code,
                "risk_score": result.get("risk_score", 0),
                "severity": result.get("severity", "UNKNOWN"),
                "attack_type": result.get(
                    "attack_type",
                    "Normal Request"
                ),
                "action": result.get(
                    "action_taken",
                    "MONITORED"
                ),
                "analysis": result
            }

        except requests.RequestException as error:

            return {
                "url": url,
                "status_code": None,
                "risk_score": 0,
                "severity": "ERROR",
                "attack_type": "Connection Error",
                "action": "STOPPED",
                "error": str(error)
            }

    def scan(self, start_url):

        if not self.is_authorized_url(start_url):
            return {
                "success": False,
                "message": (
                    "Website is not authorized. "
                    "Only localhost websites are allowed."
                ),
                "pages_checked": []
            }

        self.visited.clear()

        queue = deque([start_url])
        pages_checked = []

        stopped = False
        stop_reason = ""

        while queue and len(pages_checked) < self.max_pages:

            current_url = queue.popleft()

            if current_url in self.visited:
                continue

            self.visited.add(current_url)

            print(
                f"[Sentriq Website Monitor] Checking: {current_url}"
            )

            result = self.analyze_page(current_url)

            pages_checked.append(result)

            risk_score = result.get("risk_score", 0)

            print(
                f"[Sentriq Website Monitor] "
                f"Risk={risk_score} "
                f"Severity={result.get('severity')}"
            )

            # Stop when the existing risk engine reaches
            # the critical/block threshold.
            if risk_score >= 80:

                stopped = True

                stop_reason = (
                    f"Critical risk detected on {current_url}"
                )

                print(
                    "[Sentriq Website Monitor] "
                    "Monitoring stopped because of critical risk."
                )

                break

            # Continue only if the page was successfully retrieved
            if result.get("status_code") == 200:

                try:

                    response = self.session.get(
                        current_url,
                        timeout=self.timeout
                    )

                    links = self.extract_links(
                        response.text,
                        current_url
                    )

                    for link in links:

                        if link not in self.visited:
                            queue.append(link)

                except requests.RequestException:
                    pass

        return {
            "success": True,
            "start_url": start_url,
            "pages_checked": pages_checked,
            "total_pages": len(pages_checked),
            "stopped": stopped,
            "stop_reason": stop_reason
        }


website_monitor = WebsiteMonitor()