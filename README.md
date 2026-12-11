# sast-spring-boot-study
# Detection rates of free SAST tools on a Spring Boot application

> **Warning:** This application is **intentionally vulnerable**. It was built for a research study. Do not deploy it.

Course project for *Technical Publications and Presentations*, M.Sc. Advanced Engineering and Engineering Management, South Westphalia University of Applied Sciences (winter semester 2026/27).

## Research question
How accurately can four free Static Application Security Testing (SAST) tools detect introduced vulnerabilities and minimize false positives in a Spring Boot web application?

## What is in this repository
| Folder / file | Content |
|---|---|
| `src/` | Spring Boot 3.4.5 application (Java 21) with 12 vulnerable (`V01`–`V12`) and 12 safe (`S01`–`S12`) endpoints |
| `tools/verify.py` | Sends the same crafted attack to both versions of each pair (ground truth) |
| `tools/score.py` | Compares tool findings with the ground truth; computes recall and precision |
| `run_all.sh` | Runs the whole study: build, attacks, four scans, scoring |
| `results/` | Raw tool reports, verification table, detection matrix, summary |

## The 12 vulnerability pairs (OWASP Top 10:2025)
SQL injection, OS command injection, path traversal, server-side request forgery, reflected cross-site scripting, open redirect, MD5 password hashing, DES/ECB encryption, predictable random tokens, hard-coded credentials, insecure deserialisation, and XML external entity processing.

## Tools (default configuration)
- SonarQube Community 26.12
- SpotBugs 4.9.3 with FindSecBugs 1.13.0
- PMD (maven-pmd-plugin 3.26.0)
- Semgrep 1.188.0 (`p/java` rule set)

## Results
All 12 pairs were verified: each vulnerable version was exploited, and each safe version blocked the same attack.

| Tool | Found (of 12) | False positives | Recall | Precision |
|---|---|---|---|---|
| SpotBugs with FindSecBugs | 8 | 1 | 67% | 89% |
| Semgrep | 7 | 0 | 58% | 100% |
| SonarQube Community | 5 | 0 | 42% | 100% |
| PMD | 0 | 0 | 0% | – |

All four tools together found 9 of 12. No tool found the server-side request forgery, the cross-site scripting, or the hard-coded password.

## How to reproduce
Requirements: Java 21, Maven, Python 3, and Docker (for SonarQube). A GitHub Codespace has all of them.

    bash run_all.sh

The script needs 10–20 minutes and writes everything to `results/`.

## Author
Arya Sharma, sharma.arya@fh-swf.de
