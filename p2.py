installed = {
    "flask": "2.0.1",
    "requests": "2.31.0",
    "urllib3": "1.26.4",
    "pyyaml": "5.3.1"
}

db = {
    "pyyaml": ("5.1.0", "5.3.1", "CVE-2020-14343", 1, "CRITICAL", "Code execution"),
    "flask": ("2.0.0", "2.2.4", "CVE-2023-30861", 2, "HIGH", "Cookie disclosure"),
    "urllib3": ("1.26.0", "1.26.4", "CVE-2021-33503", 3, "MEDIUM", "ReDoS"),
    "requests": ("2.0.0", "2.30.0", "CVE-2023-32681", 3, "MEDIUM", "Header leak")
}

ver = lambda v: tuple(map(int, v.split(".")))
vulnerable, safe = [], []

for p, v in installed.items():
    if p in db:
        lo, hi, cve, rank, sev, desc = db[p]
        if ver(lo) <= ver(v) <= ver(hi):
            vulnerable.append((rank, p, v, cve, sev, desc))
            continue
    safe.append((p, v))

print("VULNERABLE PACKAGES:")
for _, p, v, cve, sev, desc in sorted(vulnerable):
    print(p, v, cve, sev, desc)

print("\nSAFE PACKAGES:")
for p, v in safe:
    print(p, v)
