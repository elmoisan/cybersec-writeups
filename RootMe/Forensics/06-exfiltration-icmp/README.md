# Exfiltration ICMP

`Covert Channel` • `Reverse Engineering` • `Network Forensics` • `20 pts`

## TL;DR

Reverse-engineer a Linux ELF and analyze a packet capture to identify an ICMP covert channel. The echo-request payloads are constant; the encoded information is carried by packet timing. Recover the channel's symbol mapping from the binary, then correlate timestamps and timing phases in the capture to reconstruct the message.

**Flag:** `[REDACTED]`

---

## Challenge Description

> Your SOC detected a successful intrusion on an admin server. It came from outside using the admin's password, yet that password was never typed at the time of the incident. Prior compromise of the password is suspected, but there's no trace of it on the probes.
> N1 analysts isolated suspicious ICMP traffic the day before. The alert criterion was the payload's length and shape, inconsistent with Linux.
> The CSIRT team on site recovered a suspicious binary whose name seems directly tied to what the SOC detected.
> Find the exfiltrated data!

**Files:** `icmp_emission` (ELF 64-bit, not stripped), `capture.pcapng`

**Context:** The payload-based alert is a hint that payload content alone is not where the message is carried. The recovered binary and packet capture should be analyzed together.

---

## Recon

### Step 1 — Triage the binary

```bash
file icmp_emission
nm icmp_emission
strings -n 5 icmp_emission
```

The executable is an unstripped 64-bit Linux ELF with symbols and debug information. Function and data names suggest ICMP generation, text transformation, and embedded lookup tables. Embedded Base64-like fragments decode to decoy text, so their presence should not be mistaken for the actual exfiltrated message.

### Step 2 — Inspect the capture

```bash
tshark -r capture.pcapng -Y "icmp.type==8" \
  -T fields -e frame.number -e frame.time_epoch -e ip.src -e ip.dst -e data.len
```

The suspicious echo requests share the same source, destination, and payload length. This consistency is evidence that content is held constant while a different packet property carries the signal.

---

## Analysis

### Step 1 — Recover the binary's encoding model

Use static analysis (`objdump`, symbol inspection, and data-section inspection) to trace how input text is transformed before the send loop. The lookup table identifies the character-to-symbol mapping; the send loop then links each encoded symbol to a clock-dependent packet schedule.

The important forensic conclusion is that this is a timing channel, not a payload-content channel. The exact timing behavior and table should be derived from the supplied binary rather than inferred from the ICMP payload.

### Step 2 — Classify packets from timestamps

For each echo request, compare its timestamp with the behavior established from the binary. Build a sequence of encoded symbols while preserving the original packet order. Do not rely on payload bytes or sequence numbers to carry the message: they are effectively constant in this capture.

### Step 3 — Determine message boundaries

Packet gaps alone can be ambiguous because ordinary symbol scheduling and message-separator delays overlap. Use both the whole-second timing behavior and the fractional timestamp phase, then validate candidate boundaries against the encoding table recovered from the ELF.

A reliable reconstruction should account for every relevant request and produce a complete, valid message with no unexplained packets or leftover symbols.

### Step 4 — Recover and submit the message

Combining the binary-derived mapping with the capture's timing sequence yields the exfiltrated text. Apply the challenge's flag formatting and submit the result.

```text
[REDACTED]
```

---

## Impact & Mitigation

### Real-World Implications

| Weakness | Impact |
|----------|--------|
| **CWE-514** | A covert timing channel can move information through packet scheduling while keeping payload content constant |
| **CWE-200** | Outbound ICMP traffic can disclose sensitive information if it is not monitored in context |
| **CWE-1188** | Detection focused on one property, such as payload shape, can miss behavior encoded in another observable |

**Attack Scenarios:**

1. **Payload-only monitoring gap**: fixed-size, repetitive packet data can appear uninformative while timing patterns carry a signal.
2. **Low-volume exfiltration**: a slow channel can leak small secrets while avoiding volume-based thresholds.
3. **Legitimate protocol camouflage**: ICMP echo traffic may blend with routine diagnostics if monitoring ignores its timing and process origin.

**Why this matters:**

- Content inspection is only one dimension of network detection; timing, frequency, destination, and process context also matter.
- Reverse engineering a recovered executable provides an evidence-based model for interpreting a capture.
- A constant payload does not prove that a packet stream is semantically empty.

---

### Secure Practices

**❌ NEVER rely on this alone:**

```text
Detect or block ICMP only by payload length or byte-pattern rules.
```

**✅ DO this instead:**

**Option 1: Apply an egress policy**

```text
Allow outbound ICMP only where operationally required, with appropriate rate limits
and destination controls.
```

**Option 2: Monitor behavioral features**

```text
Correlate packet timing, frequency, destination, and host baselines. Investigate
unusually structured or periodic traffic even when payloads are constant.
```

**Option 3: Correlate network and endpoint telemetry**

```text
Review process provenance and raw-socket activity alongside network captures;
unexpected binaries generating ICMP are a useful investigation lead.
```

**Best Practices:**

1. Avoid basing a protocol alert on a single observable.
2. Baseline legitimate ICMP use and alert on deviations in timing, volume, destination, or process origin.
3. Preserve the executable and packet capture as evidence and analyze them together.
4. Treat unexplained outbound traffic as potentially meaningful even when packet contents appear repetitive.

---

## Key Takeaways

**Technical Skills:**

- Triaged an unstripped ELF with `file`, `nm`, and `strings`.
- Used static analysis to understand the binary's text transformation and timing behavior.
- Isolated ICMP echo requests from a `.pcapng` capture with `tshark`.
- Correlated packet timing with a binary-derived mapping to reconstruct a message.

**Covert Channel / Forensics Concepts:**

- A covert channel can encode information in when packets are sent rather than in their contents.
- Sub-second timestamp phase can provide useful evidence when distinguishing message separators from normal scheduling gaps.
- Combining reverse engineering and network forensics is often more reliable than interpreting traffic shape in isolation.

---

## References

- [CWE-514: Covert Channel](https://cwe.mitre.org/data/definitions/514.html)
- [CWE-200: Exposure of Sensitive Information to an Unauthorized Actor](https://cwe.mitre.org/data/definitions/200.html)
- [CWE-1188: Insecure Default Initialization of Resource](https://cwe.mitre.org/data/definitions/1188.html)
- [International Morse Code reference (ITU-R M.1677-1)](https://www.itu.int/rec/R-REC-M.1677-1-200910-I/)
- [Wireshark/tshark display filter reference](https://www.wireshark.org/docs/dfref/)
