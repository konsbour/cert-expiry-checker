from datetime import datetime, timezone

import pytest

import cert_expiry as ce

NOW = datetime(2026, 12, 16, 12, 0, 0, tzinfo=timezone.utc)


@pytest.mark.parametrize(
    "target, expected",
    [
        ("example.com", ("example.com", 443)),
        ("example.com:8443", ("example.com", 8443)),
    ],
)
def test_parse_target(target, expected):
    assert ce.parse_target(target) == expected


def test_days_until_future():
    assert ce.days_until("Jan 15 12:00:00 2027 GMT", now=NOW) == 30


def test_days_until_expired_is_negative():
    assert ce.days_until("Dec 10 12:00:00 2026 GMT", now=NOW) == -6


@pytest.mark.parametrize(
    "days, expected",
    [
        (90, ce.OK),
        (31, ce.OK),
        (30, ce.WARNING),
        (8, ce.WARNING),
        (7, ce.CRITICAL),
        (0, ce.CRITICAL),
        (-3, ce.CRITICAL),
    ],
)
def test_classify_thresholds(days, expected):
    assert ce.classify(days, warn=30, crit=7) == expected


def test_zabbix_format_needs_one_target():
    with pytest.raises(SystemExit):
        ce.main(["a.example", "b.example", "--format", "zabbix"])


def test_unreachable_host_is_unknown():
    status, result = ce.check("127.0.0.1:1", warn=30, crit=7, timeout=1)
    assert status == ce.UNKNOWN
    assert result.days_left is None
