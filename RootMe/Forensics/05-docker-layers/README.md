# Docker Layers

`Docker` • `Container Image Forensics` • `Boot Security` • `20 pts`

## TL;DR

Recover a password accidentally baked into an intermediate Docker image layer, even though it was deleted in a later layer, then use it to decrypt a secret file encrypted with that password.

**Password:** `[REDACTED]`  
**Flag:** `[REDACTED]`

---

## Challenge Description

> I lost the password used to encrypt my secret file. Can you help me recover it?

**File:** `ch29.tar`

**Context:** A `docker save` export of a single-image repository (`rootme/docker_layer:latest`) — a tarball containing the image manifest, config, and six layer archives. No container needs to be run; everything is available in the export.

---

## Recon

### Step 1 — Identify the archive

```bash
file ch29.tar
```

```text
ch29.tar: POSIX tar archive
```

### Step 2 — Extract it

```bash
mkdir -p extracted
tar xf ch29.tar -C extracted
```

The archive contains `manifest.json`, `repositories`, an image config JSON, and the layer tarballs. Legacy per-layer directories may also be present with equivalent layer data.

### Step 3 — Read the manifest to get layer order

```bash
cat extracted/manifest.json
```

The manifest lists the image tag and its layer archives in bottom-to-top order, matching the order in which the image filesystem was built.

### Step 4 — Read the image config's build history

```bash
jq '.history' extracted/*.json
```

The history records the effective build instructions:

```text
1. ADD rootfs
2. CMD ["bash"]                         (empty_layer: true)
3. RUN apt update -y
4. RUN apt install -y curl openssl
5. COPY file -> /pass.txt
6. RUN ... openssl enc ... -out flag.enc
7. RUN rm /pass.txt
```

The password file is added in one layer, used to encrypt the secret in a later layer, and removed in a final layer. Deleting it from the merged filesystem does not erase its earlier layer.

---

## Exploitation

### Step 1 — Map history entries to layer tarballs

Skip history entries marked `empty_layer: true`; the remaining entries correspond to filesystem layers in the order shown by the manifest.

| Layer | Instruction |
|---|---|
| Layer 1 | `ADD` rootfs |
| Layer 2 | `apt update` |
| Layer 3 | Install `curl` and `openssl` |
| Layer 4 | `COPY` to `/pass.txt` |
| Layer 5 | Run `openssl enc` to create `flag.enc` |
| Layer 6 | Remove `/pass.txt` |

### Step 2 — Confirm the password file exists in its own layer

Use the actual layer filename corresponding to the `COPY` instruction from `manifest.json`:

```bash
tar tvf extracted/<copy-layer>.tar
```

```text
-rw-rw-r-- 0/0  64  2021-10-20 20:32 pass.txt
```

### Step 3 — Confirm the deletion is a whiteout marker

```bash
tar tvf extracted/<remove-layer>.tar
```

```text
-rw------- 0/0  0  2021-10-20 20:37 .wh.pass.txt
```

Docker layers are immutable. A deletion in a later layer is represented by a zero-byte whiteout entry such as `.wh.pass.txt`; it tells the merged filesystem to hide the lower-layer file, but does not erase the file from the earlier archive.

### Step 4 — Extract the password from the original layer

```bash
tar xOf extracted/<copy-layer>.tar pass.txt
```

```text
[REDACTED]
```

There is no need to reconstruct the complete container filesystem: `tar` can extract the file directly from the relevant layer archive.

### Step 5 — Extract the encrypted secret from its layer

```bash
tar xOf extracted/<encrypt-layer>.tar flag.enc > flag.enc
xxd flag.enc | head
```

```text
00000000: 5361 6c74 6564 5f5f ...   Salted__...
```

The `Salted__` header is consistent with salted output from OpenSSL `enc`.

### Step 6 — Decrypt with the parameters from the history

Use the same cipher, iteration count, and password-derivation options shown in the image history:

```bash
PASS="$(tar xOf extracted/<copy-layer>.tar pass.txt)"
openssl enc -d -aes-256-cbc -iter 10 \
  -pass pass:"$PASS" -in flag.enc
```

```text
[REDACTED]
```

The encryption parameters must match the original command. A mismatch may produce unreadable output rather than a clear error.

---

## Impact & Mitigation

### Real-World Implications

| Weakness | Impact |
|----------|--------|
| **CWE-200** | Secrets written during a build remain recoverable from the resulting image even after a later step deletes them |
| **CWE-312** | A password is stored in plaintext in an image layer rather than supplied through a non-persisted build secret mechanism |
| **CWE-798** | A leaked credential can be reused to decrypt the data it was intended to protect |

**Attack Scenarios:**

1. **Public or shared registries**: anyone able to pull an image can inspect secret-bearing layers, even if the final merged filesystem does not show the secret.
2. **CI/CD artifact retention**: build caches, saved image archives, and registry blobs can outlive the cleanup step that was meant to remove a credential.
3. **False sense of security from `RUN rm`**: deleting a file in a later instruction hides it in the merged view but does not remove its contents from an earlier image layer.

**Why this matters:**

- Docker images are ordered stacks of independently inspectable layers; deleting data later is not data destruction.
- Anyone with the image can inspect its layers using ordinary archive tools.
- The same mistake often occurs when credentials are copied into an image for a build-time download or package-install step.

---

### Secure Practices

**❌ NEVER rely on this:**

```dockerfile
COPY secret.txt /secret.txt
RUN some-command --using /secret.txt
RUN rm /secret.txt
```

**✅ DO this instead:**

**Option 1: Use Docker BuildKit secret mounts**

```dockerfile
# syntax=docker/dockerfile:1
RUN --mount=type=secret,id=mypass \
    some-command --using /run/secrets/mypass
```

```text
docker build --secret id=mypass,src=./pass.txt .
```

The secret is mounted only for the duration of that build step and is not committed to an image layer.

**Option 2: Use multi-stage builds**

```dockerfile
FROM base AS builder
# Use a build secret mount for credentials; copy only required outputs.
RUN --mount=type=secret,id=mypass some-command

FROM base
COPY --from=builder /only/the/needed/output /output
```

Multi-stage builds can keep build-only files and tooling out of the final image. They do not replace secret mounts: avoid placing secrets in any stage layer or cache.

**Option 3: Audit images before pushing**

```bash
docker save myimage -o image.tar
# Inspect all layer archives or use a dedicated image scanner.
```

Treat any secret found in an image or its build cache as compromised and rotate it, even if a later instruction appears to delete it.

**Best Practices:**

1. Prefer secret mounts or a secure external secret manager instead of writing credentials into build layers.
2. Scan built images and build caches layer-by-layer, not only the final merged filesystem.
3. Rotate any credential ever committed to an image layer; assume it remains recoverable.
4. Review build history and image archives before publishing them.

---

## Key Takeaways

**Technical Skills:**

- Parsed a `docker save` export's `manifest.json` to determine layer order.
- Read the image config's `history` as a reconstruction of build instructions.
- Mapped instructions to layer archives while skipping `empty_layer` entries.
- Identified Docker's whiteout-file (`.wh.*`) deletion mechanism.
- Extracted files directly from individual layer tarballs.
- Decrypted an OpenSSL `enc` file using the parameters from the image history.

**Docker / Container Concepts:**

- An image is a stack of immutable layers; a later whiteout hides a lower-layer file from the merged view but does not remove the earlier bytes.
- The image config's history can expose build instructions and accidental secrets.
- Anything written to an image layer should be treated as potentially recoverable by anyone with the image.

---

## References

- [Docker Image Specification v1.2 (OCI/Moby)](https://github.com/moby/moby/blob/master/image/spec/v1.2.md)
- [BuildKit secret mounts documentation](https://docs.docker.com/build/building/secrets/)
- [OpenSSL enc(1) manual page](https://docs.openssl.org/master/man1/openssl-enc/)
- [CWE-200: Exposure of Sensitive Information to an Unauthorized Actor](https://cwe.mitre.org/data/definitions/200.html)
- [CWE-312: Cleartext Storage of Sensitive Information](https://cwe.mitre.org/data/definitions/312.html)
- [CWE-798: Use of Hard-coded Credentials](https://cwe.mitre.org/data/definitions/798.html)
