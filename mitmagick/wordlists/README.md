# Default wordlists

The lists the Fuzzing scan and the Tech Scan use when the user hasn't loaded one
of their own (Scan Settings ▸ Manage fuzzer-scan / Manage tech-scan). They are the
defaults the common tools ship or point to, so results line up with theirs.

| File | Used for | Source | Entries |
|---|---|---|---|
| `directories.txt` | Fuzzer-scan ▸ Directory wordlist | SecLists `Discovery/Web-Content/common.txt`: the list ffuf and gobuster guides start with; a superset of dirb's default `common.txt` | 4751 |
| `subdomains.txt` | Fuzzer-scan ▸ Subdomain wordlist | SecLists `Discovery/DNS/subdomains-top1million-5000.txt`: the usual first list for gobuster dns / ffuf vhost fuzzing (the top 5000 of the Cisco Umbrella top-1M), ordered by popularity | 5000 |
| `tech-paths.txt` | Tech-scan ▸ Probe paths | SecLists `Discovery/Web-Content/quickhits.txt`: known sensitive / tell-tale files | 2571 |
| `tech-ports.txt` | Tech-scan ▸ Ports | nmap's default scan set: the 1000 most frequent TCP ports in `nmap-services`, as `port  service` | 1000 |

Fetched on 2026-11-10 from `danielmiessler/SecLists` (master) and `nmap/nmap`
(master). Three lines of `quickhits.txt` carried stray non-ASCII characters
upstream (`cidr.txtа`, `password.log` + U+200E, `web.Release.confiп`) and were
fixed to plain ASCII. Each list is read at startup; if a file is missing the app
falls back to its small built-in list.

Licences: SecLists is MIT (`LICENSE-SecLists`). The port ranking and service names
come from `nmap-services`, distributed by Nmap Software LLC under the Nmap Public
Source License (https://nmap.org/npsl/).
