# Security policy

## Data handling

This tool parses files entirely in the browser. There is no upload, no network request from the demo page (enforced by its Content-Security-Policy `connect-src 'none'`), and no analytics. Parsing results are shown on the page only.

Device UDIDs inside a provisioning profile are never rendered or logged. P12 passwords are used in memory only for decryption and are never stored or sent.

## Supported versions

Only the latest published version of this package is supported.

## Reporting a vulnerability

Please report it privately and do not open a public issue for an unfixed vulnerability. Use the IPAFuse support form at https://ipafuse.com/en/support or the support email address published on https://ipafuse.com, with “security: certificate-expiry-checker” in the subject line. Never send real certificates, passwords or device identifiers.
