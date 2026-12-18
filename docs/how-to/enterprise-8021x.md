# 802.1X Enterprise Wi-Fi and Certificates

Kestrel supports WPA2-Enterprise (`wpa-enterprise`) and WPA3-Enterprise (`wpa3-enterprise`, SHA-256 / Suite-B without downgrade) using EAP-TLS, PEAP, EAP-TTLS, and EAP-PWD.

> **Backend requirement:** 802.1X enterprise security requires the **`wpa_supplicant`** backend. `iwd` cannot enforce enterprise profiles and rejects them with `NotSupported`. Verify support on your device first:
>
> ```sh
> kestrel --json status | jq '.devices[] | {interface, supported_security}'
> ```

---

## 1. Security Model for Certificates and Private Keys

Kestrel separates public trust anchors from private secrets:

- **Public certificates** (CA bundles and EAP-TLS client certificates) are automatically imported by `kestrel network add` / `kestrel network edit` when you pass a local PEM file path to `--ca-cert` or `--client-cert`, and stored as `0600` TOML records under `/var/lib/kestrel/certs/<uuid>.toml`. Public PEM text is never readable back over D-Bus; only metadata and SHA-256 fingerprints are exposed.
- **Private keys and passwords** are never stored in the certificate store. `kestrel` reads `--private-key-file` locally (maximum 256 KiB), sends it over D-Bus as a write-only secret bundle, and `kestrel-daemon` seals it with `systemd-creds` under `/var/lib/kestrel/secrets/<uuid>.cred`.
- At association time, Kestrel injects certificates and private keys into `wpa_supplicant` as in-memory `blob://kestrel-*` blobs and deletes those blobs on disconnect and during crash-recovery sweeps.

---

## 2. Create Enterprise Networks

Enterprise networks are created with `kestrel network add` (not `kestrel connect`, which creates personal/open networks only). `--ca-cert` and `--client-cert` accept either a local PEM file path (auto-imported into the daemon's certificate store) or an already-imported certificate UUID/prefix/name.

### PEAP + MSCHAPv2 (Username & Password with Pinned CA)

```sh
kestrel network add "CorpWiFi" \
  --security wpa-enterprise \
  --eap peap \
  --identity "alice@corp.example" \
  --anonymous-identity "anonymous@corp.example" \
  --phase2 mschapv2 \
  --ca-cert ./corp-ca.pem \
  --domain-suffix-match corp.example \
  --ask-secret
```

### EAP-TTLS + PAP (Using the Host CA Store)

If your RADIUS server uses a publicly trusted certificate instead of a private CA, pass `--system-ca` instead of `--ca-cert`:

```sh
kestrel network add "Eduroam" \
  --security wpa-enterprise \
  --eap ttls \
  --identity "alice@uni.example" \
  --anonymous-identity "anonymous@uni.example" \
  --phase2 pap \
  --system-ca \
  --domain-suffix-match uni.example \
  --ask-secret
```

> **Mutual exclusion:** Setting both `--ca-cert` and `--system-ca` on the same network is rejected so server verification policy is never ambiguous. When switching an existing network via `network edit`, combine `--clear-ca-cert --system-ca true` (or `--system-ca false --ca-cert ./corp-ca.pem`).

### EAP-TLS (Client Certificate + Sealed Private Key)

```sh
kestrel network add "CorpTLS" \
  --security wpa3-enterprise \
  --eap tls \
  --identity "alice@corp.example" \
  --ca-cert ./corp-ca.pem \
  --client-cert ./alice-cert.pem \
  --private-key-file ./alice.key \
  --domain-suffix-match corp.example
```

If `./alice.key` is encrypted with a passphrase, supply that key passphrase on stdin (non-interactively) or omit `--private-key-password-stdin` to be prompted when running in a terminal:

```sh
printf '%s\n' "$KEY_PASSPHRASE" | kestrel network add "CorpTLS" \
  --security wpa3-enterprise \
  --eap tls \
  --identity "alice@corp.example" \
  --ca-cert ./corp-ca.pem \
  --client-cert ./alice-cert.pem \
  --private-key-file ./alice.key \
  --private-key-password-stdin
```

### EAP-PWD

```sh
kestrel network add "CampusPWD" \
  --security wpa3-enterprise \
  --eap pwd \
  --identity "alice@campus.example" \
  --ask-secret
```

### Additional RADIUS Identity Checks

Use `--altsubject-match` (repeatable) to enforce specific `SubjectAltName` patterns on the RADIUS server certificate, and `--clear-altsubject-match` to remove them when editing:

```sh
kestrel network edit "CorpWiFi" \
  --altsubject-match "DNS:radius1.corp.example" \
  --altsubject-match "DNS:radius2.corp.example"
```

---

## 3. Connect and Verify

Connect using the saved network and verify the configuration:

```sh
kestrel network show "CorpWiFi"
kestrel connect "CorpWiFi"
kestrel status wlp0s20f3
```

---

## 4. Rotate Certificates or Credentials

To rotate a CA or client certificate, pass the new PEM file to `network edit`:

```sh
kestrel network edit "CorpWiFi" --ca-cert ./corp-ca-2027.pem
```

Changing `--eap` or `--security` on an existing network clears its stored secret bundle automatically; pass `--ask-secret`, `--secret-stdin`, or `--private-key-file` to install new credentials. Direct certificate store management (`ImportCertificate`, `Delete`) is also available over D-Bus (`com.hihusky.Kestrel.Certificate`).
