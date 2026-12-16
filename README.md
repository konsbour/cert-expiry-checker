# cert-expiry-checker

[![ci](https://github.com/konsbour/cert-expiry-checker/actions/workflows/ci.yml/badge.svg)](https://github.com/konsbour/cert-expiry-checker/actions/workflows/ci.yml)

Checks how many days are left before TLS certificates expire, with output for people (`text`), scripts (`json`) and **Zabbix** (`zabbix`). Python standard library only, no dependencies.

It started as a one-line Bash check that fed Zabbix (kept in [`legacy/cert_expiry.sh`](legacy/cert_expiry.sh)). The Python version adds what the Bash one could not do cleanly: several hosts per run, warning/critical thresholds, monitoring-style exit codes, JSON output, and a clear result when a certificate is expired, self-signed or issued for another host.

## Usage

```bash
python3 cert_expiry.py github.com example.org:443 internal-api.example:8443
```

Example output:

```
TARGET                              STATUS     DAYS  EXPIRES     DETAIL
github.com:443                      OK           74  2027-02-28
example.org:443                     WARNING      21  2027-01-06
internal-api.example:8443           CRITICAL      -  -           certificate has expired
```

| Option | Default | Meaning |
|---|---|---|
| `--warn N` | 30 | WARNING at or below N days |
| `--crit N` | 7 | CRITICAL at or below N days |
| `--timeout S` | 10 | Connection timeout in seconds |
| `--format` | `text` | `text`, `json` or `zabbix` |

**Exit codes** follow the Nagios / Icinga convention, so the script also works as a check plugin:

| Code | Status | When |
|---|---|---|
| 0 | OK | More than `--warn` days left |
| 1 | WARNING | `--crit` < days ≤ `--warn` |
| 2 | CRITICAL | ≤ `--crit` days, or the certificate fails verification (expired, self-signed, wrong host) |
| 3 | UNKNOWN | Could not connect (DNS, refused, timeout) |

With several targets the exit code is the worst one.

```bash
python3 cert_expiry.py github.com --format json
{"host": "github.com", "port": 443, "days_left": 74, "expires": "2027-02-28", "status": "OK", "detail": ""}
```

## Zabbix

1. Copy the script to the monitored host: `sudo install -m 755 cert_expiry.py /usr/local/bin/`
2. Copy [`zabbix/userparameter_cert_expiry.conf`](zabbix/userparameter_cert_expiry.conf) to `/etc/zabbix/zabbix_agent2.d/` and restart the agent.
3. Create an item with key `cert.days[www.example.com]` (type *Zabbix agent*, numeric).
4. Add triggers, for example:

| Severity | Expression |
|---|---|
| Warning | `last(/HOST/cert.days[www.example.com])<30` |
| High | `last(/HOST/cert.days[www.example.com])<7` |
| High | `last(/HOST/cert.days[www.example.com])=-1` (cannot read or verify the certificate) |

Test from the Zabbix server: `zabbix_get -s <agent-host> -k 'cert.days[www.example.com]'`

## How it works

1. Opens a TCP connection and a TLS session with normal certificate verification and SNI (`server_hostname`).
2. Reads `notAfter` from the peer certificate.
3. Converts it with `ssl.cert_time_to_seconds()` and computes whole days left.
4. If verification fails, the reason from OpenSSL (for example `certificate has expired`) becomes the `detail` and the result is CRITICAL.

## Development

```bash
pip install pytest ruff
pytest -q          # unit tests: parsing, day calculation, thresholds, unreachable host
ruff check .       # lint
```

CI runs lint and tests on Python 3.10 and 3.12 on every push ([workflow](.github/workflows/ci.yml)).
