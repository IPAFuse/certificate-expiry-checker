# Certificate Expiry Checker

Check a signing certificate's validity in your browser before you rely on it. Drop a raw X.509 certificate (`.cer`/`.crt`/`.pem`/`.der`, PEM or DER), a provisioning profile (its `DeveloperCertificates` are read), or a P12 container (`.p12`/`.pfx`) and the page shows subject, issuer, validity window, key type and the SHA-256 fingerprint. The file never leaves your device; P12 passwords are used in memory only and never saved or sent.

**Website version:** https://ipafuse.com/en/tools/certificate-expiry-checker (available once the page is released; until then, run this package locally as shown below)

## What it reads

| Field | Source |
|---|---|
| Subject / Issuer | certificate DN (RFC 5280 attribute names) |
| Serial number | hex-encoded |
| Not Before / Not After / days remaining | validity |
| Status | valid / expired / not yet valid |
| Signature algorithm | e.g. `SHA-256 with RSA`, `SHA-256 with ECDSA` |
| Public key | e.g. `RSA 2048 bits`, `EC P-256` |
| SHA-256 fingerprint | over the full DER certificate |
| Apple issuer | string check: issuer name starts with “Apple” — **not** verified online |

For a provisioning profile input, every `DeveloperCertificates` entry is summarized. For a P12, all `CertBag` X.509 entries are read and the number of (never decrypted, never displayed) private key entries is reported.

## Password handling for P12

- The password is used **only in memory** to (a) check the file's built-in HMAC integrity data via the RFC 7292 KDF and (b) decrypt PBES2-protected contents with WebCrypto (PBKDF2 + AES-CBC).
- Password verified / mismatched / unverifiable is reported explicitly; certificates readable without decryption are always shown.
- Files with legacy PBE encryption (`pbeWithSHA1And3-KeyTripleDES`, RC2/RC4 variants) cannot be decrypted by browsers; the tool reports this clearly instead of crashing. Check the `.mobileprovision` from the same certificate package instead.
- Modern OpenSSL (≥ 3.5) derives PBES2 keys from UTF-8 passwords (RFC 9579); older tools use BMPString (RFC 7292). Both encodings are tried.

## What it deliberately does not do

- **No chain/signature verification** — Apple's chain lives in system keychains; this is a static viewer.
- **No revocation checks** — nothing is fetched. The demo page blocks network access entirely (`connect-src 'none'`).

## Use

```html
<script type="module">
  import { inspectCertificates } from "./dist/certificate-expiry-checker.js";
  const result = await inspectCertificates(fileInput.files[0], passwordInput.value);
  if (result.ok) console.log(result.info);
  else console.log(result.reason); // machine-readable failure code
</script>
```

`pkijs`/`asn1js` are bundled into `dist/` (license comments preserved). `node build.mjs` regenerates `dist/` from `src/`.

## Demo page

`index.html` is a self-contained demo with a password field for P12 files. Serve the folder over local HTTP — the page's CSP blocks all network access.

## About

Maintained by [IPAFuse](https://ipafuse.com), a paid iOS signing-certificate service. This tool is free and open source: it works fully without buying anything, runs entirely in your browser, and sends nothing anywhere. For vendor-neutral background on certificates, provisioning profiles and sideloading, see the [iOS sideloading guide](https://github.com/ds0515/ios-sideload-guide).

## License

MIT — see [LICENSE](LICENSE).
