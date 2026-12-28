# v1.1.0 Regression Report

Baseline: 76 tests passing at `7257399`. After v1.1.0: **120 tests passing**.

| Area | Baseline test | v1.1.0 result |
| --- | --- | --- |
| Policy (wildcard/CIDR/SSRF/rebinding) | 13 passing | 13 passing (DNS mock path updated to dns_security) |
| Parse & report & scoring | passing | passing (+ asset/timestamp/rejected fields) |
| Authorization gate | passing | passing |
| wordlist: existing test | wordlist in temp dir allowed | test now sets WHITEHAT_ALLOWED_WORDLIST_DIRS |
| ffuf/sqlmap/nikto/whatweb/nmap live/mocked | passing | passing |
| server tools list | 20 tools | 21 tools (cve_lookup added) |
| scan manager persistence | passing | fixed concurrent temp-file race; 3 consecutive runs OK |

All v1.0.0 features remain operational. No test was deleted or weakened; two tests were updated to match
intentional hardening behaviour (DNS mock module path, wordlist directory approval).
