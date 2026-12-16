#!/usr/bin/env python3
"""Check how many days are left before TLS certificates expire.

Output formats:
  text    human-readable table (default)
  json    one JSON object per host, for scripts
  zabbix  only the number of days, for a Zabbix UserParameter (one host)

Exit codes (Nagios/Icinga style):
  0 OK, 1 WARNING, 2 CRITICAL, 3 UNKNOWN (could not connect)
"""

from __future__ import annotations

import argparse
import json
import socket
import ssl
import sys
from dataclasses import asdict, dataclass
from datetime import datetime, timezone

OK, WARNING, CRITICAL, UNKNOWN = 0, 1, 2, 3
STATUS_NAMES = {OK: "OK", WARNING: "WARNING", CRITICAL: "CRITICAL", UNKNOWN: "UNKNOWN"}


@dataclass
class Result:
    host: str
    port: int
    days_left: int | None
    expires: str | None
    status: str
    detail: str = ""


def parse_target(target: str, default_port: int = 443) -> tuple[str, int]:
    """Split 'host' or 'host:port' into (host, port)."""
    if ":" in target:
        host, port = target.rsplit(":", 1)
        return host, int(port)
    return target, default_port


def days_until(not_after: str, now: datetime | None = None) -> int:
    """Whole days from now until the certificate's notAfter date.

    not_after uses the format returned by ssl.getpeercert(),
    for example 'Jun  1 12:00:00 2027 GMT'. Negative means already expired.
    """
    expires_ts = ssl.cert_time_to_seconds(not_after)
    now = now or datetime.now(timezone.utc)
    return int((expires_ts - now.timestamp()) // 86400)


def classify(days_left: int, warn: int, crit: int) -> int:
    """Map days left to an exit status."""
    if days_left <= crit:
        return CRITICAL
    if days_left <= warn:
        return WARNING
    return OK


def fetch_not_after(host: str, port: int, timeout: float) -> str:
    """Open a TLS connection (with normal verification) and return notAfter."""
    context = ssl.create_default_context()
    with (
        socket.create_connection((host, port), timeout=timeout) as sock,
        context.wrap_socket(sock, server_hostname=host) as tls,
    ):
        cert = tls.getpeercert()
    return cert["notAfter"]


def check(target: str, warn: int, crit: int, timeout: float) -> tuple[int, Result]:
    host, port = parse_target(target)
    try:
        not_after = fetch_not_after(host, port, timeout)
    except ssl.SSLCertVerificationError as exc:
        # An expired, self-signed or wrong-host certificate fails verification:
        # that is a problem to alert on, not a connection error.
        return CRITICAL, Result(host, port, None, None, "CRITICAL", exc.verify_message)
    except (OSError, ssl.SSLError) as exc:
        return UNKNOWN, Result(host, port, None, None, "UNKNOWN", str(exc))

    days_left = days_until(not_after)
    status = classify(days_left, warn, crit)
    expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after), timezone.utc)
    return status, Result(
        host, port, days_left, expires.strftime("%Y-%m-%d"), STATUS_NAMES[status]
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        "targets", nargs="+", help="host or host:port (default port 443)"
    )
    parser.add_argument(
        "--warn",
        type=int,
        default=30,
        help="WARNING at or below this many days (default 30)",
    )
    parser.add_argument(
        "--crit",
        type=int,
        default=7,
        help="CRITICAL at or below this many days (default 7)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        help="connection timeout in seconds (default 10)",
    )
    parser.add_argument("--format", choices=["text", "json", "zabbix"], default="text")
    args = parser.parse_args(argv)

    if args.format == "zabbix" and len(args.targets) != 1:
        parser.error("--format zabbix takes exactly one target")

    worst = OK
    results = []
    for target in args.targets:
        status, result = check(target, args.warn, args.crit, args.timeout)
        worst = max(worst, status)
        results.append(result)

    if args.format == "zabbix":
        # Zabbix stores the number; triggers decide the severity.
        # -1 tells Zabbix the certificate could not be read or verified.
        days = results[0].days_left
        print(days if days is not None else -1)
    elif args.format == "json":
        for result in results:
            print(json.dumps(asdict(result)))
    else:
        print(f"{'TARGET':<35} {'STATUS':<9} {'DAYS':>5}  EXPIRES     DETAIL")
        for r in results:
            days = "-" if r.days_left is None else str(r.days_left)
            print(
                f"{r.host + ':' + str(r.port):<35} {r.status:<9} {days:>5}  {r.expires or '-':<10}  {r.detail}"
            )
    return worst


if __name__ == "__main__":
    sys.exit(main())
