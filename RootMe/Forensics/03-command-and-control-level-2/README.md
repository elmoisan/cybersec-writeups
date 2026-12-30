# Command & Control - Niveau 2

`Windows` • `Memory Forensics` • `15 pts`

## TL;DR

Confirm the integrity of a raw RAM dump against its provided MD5 hash, then recover the compromised machine's hostname directly from Windows process environment block strings embedded in physical memory. This can be done without a profile, symbol table, or full memory-forensics framework.

**Flag (machine name):** `[REDACTED]`

---

## Challenge Description

> Thanks to you, the machine has been identified. You requested a RAM dump of the machine and would like to take a look at the antivirus logs. Unfortunately, you did not note down the machine's name.
> Fortunately, that is not a problem: you have the memory dump.
> The validation password is the machine's name.

**File:** `ch2.tbz2` → `ch2.dmp`  
**MD5 (decompressed dump):** `e3a902d4d44e0f7bd9cb29865e0a15de`

**Context:** Part of the Command & Control series — a RAM dump from a Windows workstation believed to be compromised, with antivirus telemetry present in memory.

---

## Recon

### Step 1 — Decompress and verify the dump

```bash
tar -xjf ch2.tbz2
file ch2.dmp
md5sum ch2.dmp
```

```text
ch2.dmp: data
536870912 bytes (512 MiB)
e3a902d4d44e0f7bd9cb29865e0a15de  ch2.dmp
```

The MD5 matches the value in the challenge statement exactly. The dump is therefore intact and uncorrupted.

### Step 2 — Attempt profile identification with Volatility 3

```bash
vol -f ch2.dmp windows.info
```

Volatility scans the raw pages and finds a kernel PDB signature, indicating a 32-bit PAE-enabled NT kernel consistent with an older Windows system. Resolving the matching Windows symbol table requires access to a Microsoft symbol server, which may be unavailable in a restricted analysis environment. Fully symbolized plugins therefore cannot run.

### Step 3 — Fall back to raw string carving

A Windows process environment block is duplicated in plaintext dozens of times throughout live system memory. It exists once per process and in both ASCII and UTF-16LE encodings. It includes `COMPUTERNAME`, `USERDOMAIN`, and `LOGONSERVER`, so a simple raw string scan can reveal the host identity without parsing kernel structures.

---

## Exploitation

### Step 1 — Search for the COMPUTERNAME environment variable

```bash
strings -el ch2.dmp | grep -i "COMPUTERNAME=" | sort -u
strings -a  ch2.dmp | grep -i "COMPUTERNAME=" | sort -u
```

```text
COMPUTERNAME=[REDACTED]
```

The longest complete match is the machine name. Shorter matches found in memory are truncated copies or partial representations of the same environment variable.

### Step 2 — Cross-validate with independent environment variables

A machine name from one environment variable should be corroborated by other independent values stored in the process environment:

```bash
strings -el ch2.dmp | grep -iE "USERDOMAIN=|LOGONSERVER=|UserInitLogonServer=" | sort -u
```

```text
LOGONSERVER=\\[REDACTED]
USERDOMAIN=[REDACTED]
UserInitLogonServer=[REDACTED]
```

Multiple independent sources agree on the same hostname, making a coincidental match unlikely.

### Step 3 — Confirm OS and antivirus context

```bash
strings -a ch2.dmp | grep -iE "Windows 7|Service Pack|Build 7600"
strings -a ch2.dmp | grep -i avast
```

This context indicates a Windows 7 Enterprise 32-bit workstation running Avast! Free Antivirus. Memory artifacts and browsing history can also reveal the suspected initial infection vector, such as a fake antivirus alert leading to an unofficial installer download.

### Step 4 — Submit the flag

```text
[REDACTED]
```

---

## Impact & Mitigation

### Real-World Implications

| Weakness | Impact |
|----------|--------|
| **CWE-200** | Sensitive hostnames, usernames and domain membership remain in plaintext in process memory and can be recovered by anyone able to obtain a RAM dump |
| **CWE-451** | A spoofed antivirus alert can impersonate a trusted security product and deceive a user |
| **CWE-494** | An installer downloaded from an unofficial source may have no integrity or authenticity verification |

**Attack Scenarios:**

1. **Memory disclosure without credentials**: a RAM, hibernation or crash dump can reveal host, domain and user context without first gaining a login session.
2. **Scareware-driven malware delivery**: fake antivirus alert pages can trick users into downloading and executing malicious or unwanted installers.
3. **Environment variables as a forensic goldmine**: API keys, tokens and other secrets stored in process environments may also remain recoverable in RAM.

**Why this matters:**

- A fully profiled, symbol-resolved memory-forensics pipeline is useful but not mandatory for every high-value fact.
- Raw string carving can work quickly and reliably even in an air-gapped environment.
- Fake security alerts exploit the user's desire to protect their system and can bypass technical skepticism.

---

### Secure Practices

**❌ NEVER rely on this:**

```text
Download security software from a popup, advertisement, or scareware browser page.
```

**✅ DO this instead:**

**Option 1: Download security tools only from the vendor's verified domain**

```text
Use a bookmarked or independently verified vendor URL rather than an alert-page link.
```

**Option 2: Verify installer integrity**

```bash
sha256sum installer.exe
# Compare the result with the vendor-published checksum.
```

**Option 3: Treat memory dumps as highly sensitive artifacts**

```text
Encrypt RAM dumps at rest and restrict access. A memory image can expose usernames,
hostnames, open documents and potentially credentials or application secrets.
```

**Best Practices:**

1. Train users to recognize that real antivirus alerts generally originate from the installed product's interface, not a random web page.
2. Use DNS and web filtering to block scareware, typosquatted domains and known malicious landing pages.
3. Maintain offline symbol caches for forensic workstations that cannot reach Microsoft symbol servers.
4. Restrict and audit access to memory-acquisition tools and forensic images.

---

## Key Takeaways

**Technical Skills:**

- Verified the memory dump integrity against a provided MD5.
- Attempted profile-based triage with Volatility 3 and diagnosed symbol-server dependency issues.
- Used raw string carving in ASCII and UTF-16LE encodings to recover Windows environment variables.
- Cross-validated `COMPUTERNAME` against `USERDOMAIN` and `LOGONSERVER`.

**Windows / Forensics Concepts:**

- Every Windows process carries an environment block containing values such as `COMPUTERNAME`, `USERDOMAIN`, `USERNAME`, and `LOGONSERVER`.
- A profile is required for structured memory parsing but not for every unstructured string-based triage task.
- Antivirus logs and browser history can persist in memory and reconstruct an initial infection vector.

---

## References

- [Volatility 3 Documentation](https://volatility3.readthedocs.io/)
- [Microsoft Symbol Server](https://msdl.microsoft.com/download/symbols)
- [CWE-200: Exposure of Sensitive Information to an Unauthorized Actor](https://cwe.mitre.org/data/definitions/200.html)
- [CWE-451: User Interface (Mis)representation of Critical Information](https://cwe.mitre.org/data/definitions/451.html)
- [CWE-494: Download of Code Without Integrity Check](https://cwe.mitre.org/data/definitions/494.html)
