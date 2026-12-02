# Security Policy

## Reporting a Vulnerability

This is an open-source research project. If you discover a security vulnerability — in the code, dependencies, Docker configuration, or any other component — please **do not open a public GitHub issue**.

Instead, report it privately:

**Email:** [Open a private security advisory on GitHub](https://github.com/ChandraVerse/xai-network-intrusion-detection/security/advisories/new)

Please include:
- A clear description of the vulnerability
- Steps to reproduce
- Potential impact
- Suggested fix (optional)

You will receive an acknowledgement within **72 hours**. We aim to release a fix within **14 days** for critical issues.

---

## Supported Versions

| Version | Supported |
|---|---|
| `main` (latest) | ✅ Yes |
| Older tags | ❌ No |

---

## Scope

In-scope for security reports:
- Remote code execution via model loading (pickle/joblib deserialization)
- Injection vulnerabilities in the Streamlit dashboard
- Dependency vulnerabilities in `requirements.txt`
- Dockerfile privilege escalation or image poisoning
- Sensitive data exposure in logs or outputs

Out-of-scope:
- Attacks requiring physical access to the machine running this tool
- Vulnerabilities in CICIDS-2017 dataset itself (report to UNB directly)
- Social engineering

---

## Dependency Security

We monitor dependencies using GitHub Dependabot. To check for known CVEs locally:

```bash
pip install safety
safety check -r requirements.txt
```

---

## Note on Model Artifacts

> ⚠️ Never load `.pkl` or `.h5` model files from untrusted sources.

`joblib`/`pickle` deserialisation can execute arbitrary code. The current model registry does not contain trusted release hashes. Do not treat hashes calculated from the same downloaded folder as proof of provenance; obtain expected hashes through a separately trusted release channel before loading artifacts from a mirror or another person.

## Central Sensor Deployment

- Publish the dashboard and ingestion API only through HTTPS. Keep Streamlit (8501) and the ingestion API (8000) bound to localhost behind the reverse proxy.
- Each capture host must use its own sensor token. The central database stores a SHA-256 token hash; the enrollment command prints the secret once. Protect it and revoke exposed credentials with `scripts/manage_sensors.py revoke SENSOR_ID`.
- Sensors send flow records and model/heuristic results, not packet payloads or PCAP files. Flow records can still contain source/destination addresses and traffic metadata; restrict database and backup access and set an appropriate retention policy.
- The current dashboard is single-organization: all authenticated users see the same enrolled-sensor feed. Do not use it for multiple customers requiring tenant separation without adding and reviewing tenant-scoped storage and authorization.
- Place sensors only on networks you own or are explicitly authorized to monitor. A sensor sees only traffic delivered to its interface; site-wide capture requires approved gateway or SPAN/mirror placement.

---

## Acknowledgements

We appreciate responsible disclosure. Reporters who follow this policy will be credited in the relevant release notes (if they wish).
