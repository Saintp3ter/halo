from pathlib import Path

from halo import report
from halo.data import NetSet
from halo.logparse import FAIL_RE, extract_ips, parse_log
from halo.lookup import IPInfo, classify


def test_extract_ipv4_and_ports():
    assert extract_ips("Failed password for root from 45.155.205.233 port 51022 ssh2") == ["45.155.205.233"]
    assert extract_ips("conn 1.2.3.4:443 -> 5.6.7.8:22") == ["1.2.3.4", "5.6.7.8"]


def test_extract_rejects_non_ips():
    assert extract_ips("version 1.2.3.4.5 build 999.1.1.1 at 12:34:56") == []


def test_extract_ipv6_and_mapped():
    assert extract_ips("from 2606:4700:4700::1111 port 22") == ["2606:4700:4700::1111"]
    assert extract_ips("from ::ffff:185.220.101.4 port 1") == ["185.220.101.4"]


def test_fail_patterns():
    for line in ("Failed password for root", "Invalid user admin from", "pam_unix(sshd:auth): authentication failure",
                 '1.2.3.4 - - [x] "POST /login HTTP/1.1" 401 12'):
        assert FAIL_RE.search(line), line
    assert not FAIL_RE.search("Accepted publickey for saint")


def test_parse_log_counts(tmp_path: Path):
    log = tmp_path / "auth.log"
    log.write_text("Failed password from 45.155.205.233\nFailed password from 45.155.205.233\n"
                   "Accepted password from 8.8.8.8\nAccepted from 192.168.1.5\n")
    stats = parse_log(log)
    assert stats.hits["45.155.205.233"] == 2 and stats.failures["45.155.205.233"] == 2
    assert stats.hits["8.8.8.8"] == 1 and stats.failures["8.8.8.8"] == 0
    assert "192.168.1.5" not in stats.hits
    assert parse_log(log, include_private=True).hits["192.168.1.5"] == 1


def test_classify():
    assert classify("8.8.8.8") is None
    assert classify("10.1.2.3") == "private address"
    assert classify("127.0.0.1") == "loopback address"
    assert classify("nope") == "invalid IP address"


def test_netset():
    ns = NetSet(["1.2.3.0/24", "1.2.4.0/24", "9.9.9.9", "2001:db8::/32", "garbage"])
    assert "1.2.3.200" in ns and "1.2.4.1" in ns and "9.9.9.9" in ns and "2001:db8::5" in ns
    assert "1.2.5.1" not in ns and "9.9.9.8" not in ns


def test_report_escapes_hostile_values():
    evil = IPInfo(ip="1.2.3.4", rdns="<script>alert(1)</script>", org="</script><img onerror=x>",
                  lat=1.0, lon=2.0, city="<b>x</b>")
    page = report.build([evil], source="<i>log</i>")
    assert "<script>alert(1)" not in page
    assert "</script><img" not in page
    assert "&lt;script&gt;" in page
