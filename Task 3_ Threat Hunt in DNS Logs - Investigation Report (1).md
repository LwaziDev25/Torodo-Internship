# Task 3: Threat Hunt in DNS Logs

**Project:** Torodo Cybersecurity Internship, Task 3  
**Investigator:** Lwazi Maphuko (LwaziDev25)  
**Tools:** Visual Studio Code, PowerShell, Python 3.14, Python standard libraries (`gzip`, `json`, `csv`, `collections`)  
**Report status:** Interim investigation report, based on the work completed and screenshots shared so far. **No malicious domain has been confirmed.**

## 1. Executive Summary

The purpose of this task is to examine DNS activity, distinguish known business services from unknown traffic, and identify at least one suspicious pattern with a device, domain, timestamps, explanation, and recommended follow-up. The supplied project includes two compressed DNS logs with different formats, asset and DHCP records, and a list of known services.

We opened the project in VS Code, resolved a nested-folder path issue, ran the supplied `starter/first_look.py` script, inspected sample DNS records, created a custom Python counting script, and combined the HQ and depot logs for an initial frequency analysis. The script reported **120,664 valid records and 3 invalid records**. We also inspected the known-services inventory and discovered that the supplied `starter/dnshunt.py` depot parser is deliberately unfinished. The investigation is not complete: approved-domain filtering has not yet produced results, the three invalid records have not been examined, and the depot timestamp timezone still needs confirmation before cross-site correlation.

## 2. Assignment Requirements

According to `START-HERE.md`, the work should include:

1. Learn what DNS requests represent.
2. Inspect both packed log files.
3. Identify the top **20 queried domains** and top **10 requesting devices**.
4. Remove known services using `network/known_services.csv`.
5. Look for periodic requests to unknown domains and unusually long or random-looking names.
6. Write **one finding of 6-8 sentences**, identifying device, domain, time range, reason for suspicion, and next steps.
7. Submit a public link to the analysis notebook or sheet and finding.

The report must distinguish **what we actually observed** from **what we still need to verify**.

## 3. Project Setup and Folder Issue

### 3.1 Working directory

The PowerShell prompt showed the project in a nested extracted folder:

```text
C:\Users\nicho\Downloads\torodo-cyber-security-task-3\torodo-cyber-security-task-3
```

Initially, this command failed:

```powershell
python starter/first_look.py
```

**Reason:** The terminal was initially in the outer folder, so the relative path did not resolve. After moving into the inner project folder, the same command worked.

### 3.2 Inspecting folders and files

Commands used or discussed during troubleshooting:

```powershell
dir
Get-ChildItem -Recurse -Filter first_look.py
dir logs
```

The `logs` folder contained:

```text
dns-depots.log.gz
dns-hq.jsonl.gz
```

**Why this matters:** `.gz` indicates compressed data. The HQ file contains JSON Lines; the depot file contains plain-text records. They require different parsers.

## 4. Initial Log Exploration

### 4.1 Running the starter script

```powershell
python starter/first_look.py
```

The script displayed an hourly DNS activity chart. The screenshot showed these counts:

| Hour displayed | Requests |
|---|---:|
| 02:00 | 909 |
| 03:00 | 491 |
| 04:00 | 330 |
| 05:00 | 322 |
| 06:00 | 918 |
| 07:00 | 2,792 |
| 08:00 | 2,821 |
| 09:00 | 4,140 |
| 10:00 | 6,715 |
| 11:00 | 6,457 |
| 12:00 | 6,462 |
| 13:00 | 6,793 |

**Interpretation:** Activity increased substantially during later hours. This is a descriptive pattern, not evidence of compromise. The chart's timezone and complete time window have not been independently verified here.

### 4.2 Reading five HQ records

```powershell
python -c "import gzip; f=gzip.open('logs/dns-hq.jsonl.gz','rt'); [print(f.readline().strip()) for _ in range(5)]"
```

An observed example was:

```json
{"ts":"2026-11-15T18:30:07.630Z","client":"10.10.5.11","qname":"booking-db.gcl.internal.","qtype":"A","rcode":"NOERROR","answers":["10.10.5.14"],"resp_len":79}
```

| Field | Meaning |
|---|---|
| `ts` | Event timestamp; `Z` means UTC |
| `client` | Requesting source IP |
| `qname` | Queried domain |
| `qtype` | DNS record type, such as `A` or `TXT` |
| `rcode` | Response code, e.g. `NOERROR`, `NXDOMAIN` |
| `answers` | Returned DNS answers, if any |
| `resp_len` | Response size recorded in the log |

Other visible records included `wpad.gcl.internal.` returning `NXDOMAIN`, `dc01.gcl.internal.`, and `api.paysetu.example.`. `NXDOMAIN` means that the queried name did not resolve; it does **not** automatically mean an attack.

### 4.3 Reading five depot records

```powershell
python -c "import gzip; f=gzip.open('logs/dns-depots.log.gz','rt'); [print(f.readline().strip()) for _ in range(5)]"
```

Observed examples included:

```text
2026-11-16 00:00:11.000 client=10.21.0.50 qtype=A qname=time.camvault.example rcode=NOERROR ancount=1 resp_len=77
2026-11-16 00:00:48.684 client=10.21.0.41 qtype=TXT qname=f2b092abca9e18542ed3cb2098add8d5.rep.avshield.example rcode=NOERROR ancount=1 resp_len=109
```

**Interpretation:** Depot logs use a timestamp followed by `key=value` fields. A long `TXT` query deserves contextual review, but the known-services inventory specifically describes antivirus file-reputation lookups using hexadecimal subdomains under `rep.avshield.example`. Therefore this sample must **not** be labelled malicious based on its length or query type alone.

## 5. Building the DNS Counting Script

### 5.1 File location and duplicate-file confusion

The analysis script was created at:

```text
analysis/dns_analysis.py
```

A second file with the same name also appeared under `starter/analysis/`. The command below executes the **main** `analysis/dns_analysis.py` relative to the current project folder:

```powershell
python analysis/dns_analysis.py
```

Useful setup and editing commands:

```powershell
mkdir analysis
New-Item -Path "analysis\dns_analysis.py" -ItemType File
code analysis\dns_analysis.py
```

The first attempts failed because the `analysis` directory or script did not yet exist. We then created the folder and script. Another mistake was entering `import csv` directly into PowerShell: `import csv` belongs **inside the Python file**, not at the `PS>` prompt.

### 5.2 JSON parsing error and handling

The first version encountered:

```text
json.decoder.JSONDecodeError: Invalid control character
```

We updated the parser to catch invalid JSON records and count them separately rather than stopping at the first bad line. This allowed initial frequency counts to proceed, but the excluded records still need review.

### 5.3 Combined analysis logic

The working script reads both sources and counts `qname` and `client` values:

```python
import gzip
import json
from collections import Counter

domains = Counter()
devices = Counter()
valid_records = 0
invalid_records = 0

with gzip.open('logs/dns-hq.jsonl.gz', 'rt', encoding='utf-8') as file:
    for line in file:
        try:
            record = json.loads(line)
            domains[record['qname']] += 1
            devices[record['client']] += 1
            valid_records += 1
        except (json.JSONDecodeError, KeyError, ValueError):
            invalid_records += 1

with gzip.open('logs/dns-depots.log.gz', 'rt', encoding='utf-8') as file:
    for line in file:
        try:
            fields = {}
            for item in line.split():
                if '=' in item:
                    key, value = item.split('=', 1)
                    fields[key] = value
            domains[fields['qname']] += 1
            devices[fields['client']] += 1
            valid_records += 1
        except (KeyError, ValueError):
            invalid_records += 1

print('\nTOP 20 DOMAINS')
for domain, count in domains.most_common(20):
    print(f'{domain}: {count}')

print('\nTOP 10 DEVICES')
for device, count in devices.most_common(10):
    print(f'{device}: {count}')

print('\nANALYSIS SUMMARY')
print(f'Valid records: {valid_records}')
print(f'Invalid records: {invalid_records}')
```

**Technical limitation:** This was the initial counting method. The depot parser extracts fields but does not yet normalise timestamps or rigorously validate every field. Results are preliminary and should be cross-checked with the project's intended parser before the final submission.

## 6. Results Obtained

### 6.1 Record totals

| Metric | Observed result |
|---|---:|
| Valid records counted | **120,664** |
| Invalid records skipped | **3** |

**Important:** Three records were excluded. We have not yet inspected their contents or determined whether their omission affects any finding.

### 6.2 Top requesting devices

The screenshot of the combined run showed:

| Rank | Client IP | DNS requests |
|---:|---|---:|
| 1 | 10.10.2.40 | 2,121 |
| 2 | 10.10.5.11 | 2,118 |
| 3 | 10.10.5.12 | 2,108 |
| 4 | 10.10.2.49 | 2,060 |
| 5 | 10.10.2.46 | 2,035 |
| 6 | 10.10.2.42 | 2,021 |
| 7 | 10.10.2.37 | 1,995 |
| 8 | 10.10.2.31 | 1,994 |
| 9 | 10.10.2.39 | 1,991 |
| 10 | 10.10.2.47 | 1,990 |

These are IP addresses, **not yet confirmed device identities**. DHCP lease history must be used when mapping a dynamic IP to a hostname at the relevant timestamp.

### 6.3 Domain frequencies visible in screenshots

The initial HQ-only run displayed these high-volume domains:

| Domain | Requests shown |
|---|---:|
| www.ghatpath.example | 3,806 |
| api.ghatpath.example | 3,793 |
| dc01.gcl.internal | 3,580 |
| fonts.typeface.example | 3,014 |
| files.gcl.internal | 2,394 |
| intranet.gcl.internal | 2,329 |
| booking-db.gcl.internal | 2,117 |
| _ldap._tcp.dc._msdcs.gcl.internal | 2,101 |
| wpad.gcl.internal | 2,010 |

A later combined run visibly included these additional entries:

| Domain | Requests shown in combined output |
|---|---:|
| booking-db.gcl.internal | 2,117 |
| teams.officecloud.example | 2,097 |
| outlook.officecloud.example | 2,095 |
| www.jobsbatmya360.example | 2,024 |
| telemetry.osvendor.example | 1,494 |
| safebrowse.browsercorp.example | 1,479 |
| status.cdn-mirror-sync.example | 1,394 |

**Scope note:** These tables include only entries readable in the screenshots. They are **not** a reconstructed complete top-20 list. The full saved terminal output or CSV export is still needed.

## 7. Known-Services Inventory

We inspected the approved-services list with:

```powershell
Get-Content network/known_services.csv -TotalCount 15
```

The CSV columns are:

```text
domain,owner,used_by,expected_behaviour
```

Visible known domain families included:

- `ghatpath.example` - company booking and coach services
- `gcl.internal` - internal DNS and directory services
- `officecloud.example` - office applications
- `avshield.example` - antivirus updates and reputation checks
- `osvendor.example` - operating-system telemetry
- `osupdates.example` - operating-system updates
- `fastcdn.example` - content delivery
- `typeface.example` - web fonts
- `browsercorp.example` - browser safety checks
- `paysetu.example` - payment service
- `vaultbox.example` - backup service
- `camvault.example` - CCTV cloud service
- `timesource.example` - time service
- `fleettrack.example` - fleet tracking

**Critical insight:** Known does not automatically mean harmless. We must compare observed behaviour with the `expected_behaviour` description. For example, a scheduled heartbeat may be normal even when periodic, while unexpected activity from a different device or at unusual times may still require investigation.

### 7.1 Planned filtering method

We discussed adding `import csv` and filtering by exact domain or subdomain suffix:

```python
import csv

known_domains = set()
with open('network/known_services.csv', encoding='utf-8-sig', newline='') as file:
    for row in csv.DictReader(file):
        known_domains.add(row['domain'].strip().lower().rstrip('.'))

def is_known_domain(domain):
    domain = domain.strip().lower().rstrip('.')
    return any(domain == known or domain.endswith('.' + known)
               for known in known_domains)

unknown_domains = Counter({domain: count for domain, count in domains.items()
                           if not is_known_domain(domain)})

print('\nTOP 20 UNKNOWN DOMAINS')
for domain, count in unknown_domains.most_common(20):
    print(f'{domain}: {count}')
```

This is **proposed code**, not a completed analysis result. Multiple subsequent screenshots showed that the executed script still stopped at `Invalid records: 3`, so **known/unknown totals have not been produced or verified**.

## 8. Starter Hunt Script and Timezone Discovery

We attempted:

```powershell
python starter/dnshunt.py --help
```

It returned no help text. We then inspected the source:

```powershell
Get-Content starter/dnshunt.py -TotalCount 60
```

The screenshot showed:

- `parse_hq_line()` parses HQ JSON and produces UTC-aware timestamps.
- `parse_depot_line()` is unfinished and raises `NotImplementedError('parse_depot_line')`.
- Its TODO notes say depot timestamps have **no explicit timezone**, the parser must attach the correct one, fields are `key=value`, and missing/empty fields should be rejected.

We examined `LOG-FORMATS.md` using:

```powershell
Get-Content LOG-FORMATS.md
Get-Content LOG-FORMATS.md -TotalCount 65
```

The visible excerpt confirmed that DHCP lease intervals use UTC and that IP addresses may be reassigned. It did **not** show the depot timestamp timezone. We proposed this targeted search:

```powershell
Select-String -Path "LOG-FORMATS.md" -Pattern "timezone|IST|UTC|depot" -Context 2,2
```

**Status:** The search result has not yet been shared. We must confirm the exact timezone from the project documentation before constructing a cross-site timeline.

## 9. Preliminary Security Observations

### Observation A: High DNS volume

Some domains and devices generated thousands of requests. This is useful for prioritisation but is **not itself an indicator of compromise**. Business services, shared infrastructure, and normal workstation activity can generate high volumes.

### Observation B: Repeated queries may be normal

The known-services file documents expected periodic activity such as kiosk heartbeats, antivirus lookups, CCTV checks, and backup operations. Regular intervals must be compared with the approved behaviour and originating device before classifying them as beaconing.

### Observation C: Long TXT queries require context

The depot sample included a long hexadecimal-looking TXT query under `rep.avshield.example`. The known-services description explicitly lists such reputation checks as expected antivirus behaviour. This is an example of **why contextual filtering prevents false positives**.

### Observation D: Unknown domain candidate

`status.cdn-mirror-sync.example` appeared in the combined output with **1,394** requests. It was not among the first 15 known-service rows displayed, but that does **not** prove it is absent from the full inventory or suspicious. Its source devices, timing, full known-service membership, and expected behaviour remain unverified.

### Observation E: Data quality

The three skipped records and unfinished depot timezone parser are material analysis limitations. Any final claim about exact timing, device ownership, or suspicious regularity should account for them.

## 10. What Has Not Yet Been Completed

- [ ] Review the **3 invalid records** and determine their causes.
- [ ] Confirm the depot timestamp timezone from `LOG-FORMATS.md`.
- [ ] Implement or validate the depot parser with timezone-aware timestamps.
- [ ] Run known-service filtering and record known/unknown totals.
- [ ] Produce and preserve the **full** top-20 domain table.
- [ ] Analyse unknown domains for periodicity and unusual subdomain structure.
- [ ] Use `network/assets.csv` and `network/dhcp_leases.csv` to identify a device at the correct time.
- [ ] Check `network/change_log.csv` for relevant authorised changes.
- [ ] Write one verified 6-8 sentence finding with device, domain, timestamps, and recommendation.
- [ ] Add permitted screenshots and publish the final analysis.

## 11. Screenshot and Evidence Register

The screenshots were shared during the conversation. **Only the most recent screenshot was available as a local image asset when this document was assembled**; the earlier screenshots are described below rather than falsely embedded.

| ID | Screenshot / evidence | Status |
|---|---|---|
| S01 | Initial missing `starter/first_look.py` path error | Seen in conversation |
| S02 | Successful hourly DNS count output | Seen in conversation |
| S03 | `dir logs` showing two compressed files | Seen in conversation |
| S04 | First five HQ JSON records | Seen in conversation |
| S05 | Script creation and initial JSON parsing error | Seen in conversation |
| S06 | Top domains and top devices from HQ | Seen in conversation |
| S07 | First five depot text records | Seen in conversation |
| S08 | Combined analysis: 120,664 valid, 3 invalid | Seen in conversation |
| S09 | `known_services.csv` header and first 15 lines | Seen in conversation |
| S10 | VS Code Explorer showing two `dns_analysis.py` files | Seen in conversation |
| S11 | `dnshunt.py` unfinished depot parser | Seen in conversation |
| S12 | `LOG-FORMATS.md` DHCP and asset documentation | Latest screenshot available locally; included separately in the report package |

## 12. Next Investigation Step

Confirm the depot timezone using:

```powershell
Select-String -Path "LOG-FORMATS.md" -Pattern "timezone|IST|UTC|depot" -Context 2,2
```

Then validate the depot parser and continue known-service filtering. We should not write a final suspicious-domain finding until those checks and the device attribution are complete.

## 13. Lessons Learned

1. Relative file paths depend on the terminal's current directory.
2. PowerShell commands and Python source code belong in different places.
3. Compressed logs can be inspected directly using Python's `gzip` module.
4. Different log formats require different parsing approaches.
5. Damaged records should be counted and reviewed, not silently ignored.
6. DNS request volume alone does not prove malicious activity.
7. Known services can explain behaviour that initially looks suspicious.
8. Timezone normalisation and DHCP history are essential for accurate attribution.
9. A defensible SOC report separates facts, hypotheses, limitations, and recommended next steps.

## 14. Interim Conclusion

We have established a working Python-based analysis environment, read two compressed DNS sources, identified high-volume domains and devices, and documented **120,664 valid records with 3 skipped records**. We also located the known-services inventory and the unfinished starter parser. **No malicious domain, compromised device, or confirmed beaconing activity has yet been established.** The next phase is to validate parsing and timezones, remove expected business traffic, correlate remaining patterns with device identity, and write a single evidence-supported finding.

---

**Publication note:** This report is an original learning record. Before making it public, ensure screenshots and any datasets comply with your internship's sharing rules and do not expose credentials or private information.
