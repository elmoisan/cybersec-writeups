# Capture This

`Forensics` • `Medium` • `15 pts`

## TL;DR

Detect that a shared screenshot was saved with a vulnerable version of the Windows Snipping Tool (**CVE-2023-28303, “aCropalypse”**), recover the leftover, uncropped pixel data hidden after the PNG's `IEND` chunk, read the KeePass master password that had been cropped out of the visible picture, and use it to unlock the victim's `Database.kdbx` to retrieve the flag.

**Flag:** `REDACTED`

---

## Challenge Description

> An employee lost his KeePass password. He can't remember it and can't find his password file anymore. After hours of searching, it turns out he once sent a screenshot of his passwords to a colleague — but that screenshot is nowhere to be found either.
> He's asking for your help to recover it. It's up to you.

**Files:** `Capture.png`, `Database.kdbx`  
**SHA256 (challenge archive):** `028c8561f087da873b08968d55141dcfc8f10a47e787f79c35b2da611a5e07ce`

**Context:** A cropped screenshot of a password spreadsheet and the KeePass database it was supposed to protect — but the master password is not visible anywhere in the visible picture.

---

## Recon

**Step 1: Inspect the screenshot's visible content**

`Capture.png` shows an Excel-style spreadsheet (columns Website / Username / Password) with four entries — Google, Event, Amazon, and Root-me — plus a visible Windows taskbar, indicating that the picture was taken with the Windows 11 **Snipping Tool**. None of the four visible passwords is a KeePass master password, and the Root-me entry is a decoy.

**Step 2: Check the PNG's structural integrity**

```python
data = open("Capture.png", "rb").read()
idx = data.find(b"IEND")
print(len(data), idx + 8)
```

```text
file size: 581420 bytes
offset of (end of) first IEND chunk: 162168
```

**419,252 bytes remain after the file's first, logically complete `IEND` chunk.** Normal PNG decoders stop at `IEND`, so this trailing data is invisible to normal viewers. The file is not a clean, truncated PNG.

**Step 3: Recognize the vulnerability**

A 2023 screenshot containing bytes after its first `IEND` matches the signature of **CVE-2023-28303**. When the Snipping Tool overwrites an existing PNG after cropping it, it writes the smaller file over the larger one but fails to truncate the leftover tail. That tail contains data from the original, uncropped image.

---

## Exploitation

### Step 1: Extract the orphaned IDAT chunks

The bytes after the first `IEND` can be parsed as PNG chunks again. They contain extra `IDAT` chunks from the original file, terminated by that original file's own `IEND`.

```python
trailer = data[162168:]                    # 419252 bytes
next_idat = trailer.index(b"IDAT", 12)
idat = trailer[12:next_idat - 8]

# Walk all remaining chunks and concatenate every IDAT body.
# The result should exclude the final zlib Adler-32 trailer.
```

This produces the leftover compressed pixel data from the original screenshot.

### Step 2: Recover bit-level alignment and decompress

DEFLATE blocks do not need to start on byte boundaries, so the recovered `IDAT` bytes must be tested at all 8 possible bit shifts. For each shift, try raw `zlib` inflation and prefix placeholder bytes so that LZ77 back-references into the missing start of the stream do not fail immediately:

```python
import zlib

candidate = ...  # Extracted compressed data shifted at a candidate bit offset
prefix = b"\x00" * 32768
d = zlib.decompressobj(wbits=-15)
decompressed = d.decompress(prefix + candidate) + d.flush(zlib.Z_FINISH)
```

A viable parse can recover the raw, filtered RGBA scanline data from the tail of the original uncropped screenshot.

### Step 3: Recover the original image width

The visible PNG is 1298×977, RGBA (PNG color type 6). The original screenshot has an unknown width, so candidate widths must be tested and the recovered bytes unfiltered using PNG's None/Sub/Up/Average/Paeth scanline filters.

- Wrong widths produce diagonal noise bands.
- The correct width reconstructs a coherent Windows/Excel interface without diagonal drift.
- In this challenge, **1920** is the width that recovers the complete Full HD original.

### Step 4: Read the recovered KeePass master password

The reconstructed right-hand region, hidden from the shared screenshot, contains the KeePass master password.

```text
[REDACTED]
```

The recovered password is then used to open the supplied database.

### Step 5: Unlock the database and read the flag

```python
from pykeepass import PyKeePass

kp = PyKeePass("Database.kdbx", password="[REDACTED]")
for entry in kp.entries:
    print(entry.group.name, entry.title, entry.password)
```

The database unlocks, and the appropriate entry in the `Internet` group holds the flag.

```text
[REDACTED]
```

---

## Impact & Mitigation

### Real-World Implications

| Weakness | Impact |
|----------|--------|
| **CWE-459** | Incomplete Cleanup: an editor overwrites a file without truncating it and leaves stale data on disk |
| **CWE-212** | Improper Removal of Sensitive Information Before Storage or Transfer: a visually cropped-out secret remains present in the shared file |
| **CWE-200** | Exposure of Sensitive Information to an Unauthorized Actor: a master password assumed to be hidden becomes recoverable by the recipient |

**Attack Scenarios:**

1. **Screenshot sharing as a silent leak channel**: PNGs saved by overwriting an existing, larger file with a vulnerable editor can retain invisible remnants of cropped-out content.
2. **Credential exposure chain**: exposing the KeePass master password defeats the database's encryption without cracking because the database is immediately unlocked.
3. **Low attacker cost**: no brute force or GPU is required—PNG chunk parsing, bit-alignment search, and an image-width guess can recover the secret.

**Why this matters:**

- Redaction and cropping are visual operations, not guarantees that data has been removed.
- Saving over the original file is especially risky because it may trigger the non-truncating write path.
- Once a master password or vault key is exposed, every protected secret is compromised immediately.

---

### Secure Practices

**❌ NEVER rely on this:**

```text
Crop a screenshot and “Save” it by overwriting the original with a vulnerable Snipping Tool / Markup version.
```

**✅ DO this instead:**

**Option 1: Always use “Save As”**

```text
Crop -> Save As -> new_filename.png
```

**Option 2: Patch the editor**

```text
Snipping Tool >= 11.2302.20.0 (Windows 11)
Snip & Sketch >= 10.2008.3001.0 (Windows 10)
```

**Option 3: Re-encode screenshots before sharing**

Open and resave an image with a tool that writes a brand-new file and strips trailing bytes. This is especially important after any crop or redaction.

**Best Practices:**

1. Never screenshot a password manager; use purpose-built export or sharing features instead.
2. Re-encode visually redacted images before publishing or sending them.
3. Rotate exposed master passwords immediately.
4. Audit screenshot tools for CVE-2023-28303 and CVE-2023-21036.

---

## Key Takeaways

**Technical Skills:**

- Detected a PNG with excess bytes beyond its first `IEND` chunk.
- Extracted orphaned `IDAT` chunks and recovered DEFLATE bit alignment.
- Found the original image width by testing candidates and looking for coherent de-filtered output.
- Used the recovered region to read a KeePass master password and unlock a `.kdbx` database.

**Forensics/File-Format Concepts:**

- A logical file end is a parser convention, not a guarantee that no bytes follow it on disk.
- DEFLATE streams are not necessarily byte-aligned.
- PNG scanline filters require the correct row width to reconstruct meaningful pixels.
- A password manager's security can collapse if its single master secret is exposed through an indirect channel.

---

## References

- [CVE-2023-28303 — Windows Snipping Tool Information Disclosure Vulnerability](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-28303)
- [David Buchanan — original aCropalypse PNG recovery script](https://gist.github.com/DavidBuchanan314/93de9d07f7fab494bcdf17c2bd6cef02)
- [Simon Aarons and David Buchanan — aCropalypse](https://en.wikipedia.org/wiki/ACropalypse)
- [BleepingComputer — Windows 11 Snipping Tool privacy bug exposes cropped image content](https://www.bleepingcomputer.com/news/microsoft/windows-11-snipping-tool-privacy-bug-exposes-cropped-image-content/)
- [CWE-459: Incomplete Cleanup](https://cwe.mitre.org/data/definitions/459.html)
- [CWE-212: Improper Removal of Sensitive Information Before Storage or Transfer](https://cwe.mitre.org/data/definitions/212.html)
- [CWE-200: Exposure of Sensitive Information to an Unauthorized Actor](https://cwe.mitre.org/data/definitions/200.html)
