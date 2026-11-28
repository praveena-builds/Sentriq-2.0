"""
ZeroAttack - Authorized Real-Time Request Collector

Safe default:
- Monitoring is OFF
- Only localhost/authorized log files are monitored
- No passwords, cookies, tokens, authorization headers,
  or request bodies are collected
"""

import os
import re
import threading
import time
import requests


class RealTimeCollector:

    def __init__(self):

        # -----------------------------------------------------
        # MONITORING STATE
        # -----------------------------------------------------

        self.enabled = False

        # Only authorized local monitoring
        self.allowed_hosts = {
            "127.0.0.1",
            "localhost"
        }

        # -----------------------------------------------------
        # LOG FILE
        # -----------------------------------------------------

        # We will use a local access log for testing.
        self.log_file = os.path.join(
            "monitoring",
            "access.log"
        )

        # Remember where we stopped reading
        self.log_position = 0

        # -----------------------------------------------------
        # ZEROATTACK DETECTION API
        # -----------------------------------------------------

        self.zeroattack_api = (
            "http://127.0.0.1:5000/api/events/analyze"
        )

        # -----------------------------------------------------
        # COUNTERS
        # -----------------------------------------------------

        self.requests_inspected = 0
        self.attacks_detected = 0
        self.critical_incidents = 0

        # -----------------------------------------------------
        # BACKGROUND THREAD
        # -----------------------------------------------------

        self._thread = None
        self._stop_event = threading.Event()

    # =========================================================
    # START MONITOR
    # =========================================================

    def start(self):

        if self._thread and self._thread.is_alive():
            return

        self.enabled = True
        self._stop_event.clear()

        # Start at the current end of the file so enabling monitoring only
        # processes newly arriving requests, not historical log lines.
        try:
            self.log_position = os.path.getsize(self.log_file)
        except OSError:
            self.log_position = 0

        self._thread = threading.Thread(
            target=self._run,
            daemon=True
        )

        self._thread.start()

        print(
            "[ZeroAttack Monitor] "
            "Real-time collector started."
        )

    # =========================================================
    # STOP MONITOR
    # =========================================================

    def stop(self):

        self.enabled = False
        self._stop_event.set()

        print(
            "[ZeroAttack Monitor] "
            "Real-time collector stopped."
        )

    # =========================================================
    # BACKGROUND MONITOR
    # =========================================================

    def _run(self):

        print(
            "[ZeroAttack Monitor] "
            f"Watching: {self.log_file}"
        )

        while not self._stop_event.is_set():

            try:

                self._read_new_log_lines()

            except Exception as error:

                print(
                    "[ZeroAttack Monitor] "
                    f"Error: {error}"
                )

            time.sleep(1)

    # =========================================================
    # READ NEW LOG LINES
    # =========================================================

    def _read_new_log_lines(self):

        # Log file doesn't exist yet
        if not os.path.exists(self.log_file):
            return

        file_size = os.path.getsize(self.log_file)

        # Log file was recreated/cleared
        if file_size < self.log_position:
            self.log_position = 0

        with open(
            self.log_file,
            "r",
            encoding="utf-8",
            errors="ignore"
        ) as log:

            log.seek(self.log_position)

            for line in log:

                line = line.strip()

                if not line:
                    continue

                request_data = self._parse_log_line(line)

                if request_data:

                    self.inspect_request(
                        source_ip=request_data["source_ip"],
                        method=request_data["method"],
                        url=request_data["url"],
                        user_agent=request_data["user_agent"],
                        frequency=1
                    )

            self.log_position = log.tell()

    # =========================================================
    # PARSE ACCESS LOG
    # =========================================================

    def _parse_log_line(self, line):

        """
        Expected simple log format:

        127.0.0.1 - - [time] "GET / HTTP/1.1" 200 "Mozilla"

        This parser intentionally collects only:
        - source IP
        - HTTP method
        - URL/path
        - status code
        - user agent
        """

        pattern = (
            r'^(\S+)\s+-\s+-\s+'
            r'\[([^\]]+)\]\s+'
            r'"(\S+)\s+(\S+)(?:\s+\S+)?"\s+'
            r'(\d{3})\s+'
            r'"([^"]*)"'
        )

        match = re.match(pattern, line)

        if not match:
            return None

        source_ip = match.group(1)
        method = match.group(3)
        url = match.group(4)
        status_code = int(match.group(5))
        user_agent = match.group(6)

        return {
            "source_ip": source_ip,
            "method": method,
            "url": url,
            "status_code": status_code,
            "user_agent": user_agent
        }

    # =========================================================
    # INSPECT REQUEST
    # =========================================================

    def inspect_request(
        self,
        source_ip,
        method,
        url,
        user_agent="",
        frequency=1
    ):

        if not self.enabled:

            return {
                "success": False,
                "reason": "MONITORING_OFF"
            }

        # -----------------------------------------------------
        # IMPORTANT
        #
        # source_ip is the CLIENT IP.
        #
        # We do NOT require the client IP to be localhost.
        # The monitored LOG FILE itself is restricted to the
        # authorized local test environment.
        # -----------------------------------------------------

        data = {
            "source_ip": source_ip,
            "method": method,
            "url": url,

            # No sensitive parameters
            "parameters": "",

            "user_agent": user_agent,
            "frequency": frequency,

            # Never collect request body
            "body": "",

            # Mark this as a real monitoring event
            "event_source": "REAL_LOG"
        }

        try:

            response = requests.post(
                self.zeroattack_api,
                json=data,
                timeout=5
            )

            self.requests_inspected += 1

            result = response.json()

            risk_score = result.get(
                "risk_score",
                0
            )

            # Suspicious event
            if risk_score >= 30:

                self.attacks_detected += 1

            # Critical event
            if risk_score >= 80:

                self.critical_incidents += 1

            return result

        except requests.RequestException as error:

            return {
                "success": False,
                "reason": "ZEROATTACK_API_UNAVAILABLE",
                "error": str(error)
            }


# =============================================================
# GLOBAL COLLECTOR INSTANCE
# =============================================================

collector = RealTimeCollector()
