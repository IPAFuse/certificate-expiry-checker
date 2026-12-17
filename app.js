import { inspectCertificates } from "./dist/certificate-expiry-checker.js";

const out = document.getElementById("out");
const input = document.getElementById("file");
const drop = document.getElementById("drop");
const passwordBox = document.getElementById("passwordbox");
const passwordInput = document.getElementById("pw");
const recheck = document.getElementById("re");
let current = 0;
let currentFile = null;

const FAILURES = {
  EMPTY: "This file is empty.",
  TOO_LARGE: "This file is larger than the 16 MiB limit.",
  UNRECOGNIZED: "This is not a certificate, provisioning profile or P12 this tool can read.",
  CERT_CORRUPT: "A certificate in this file is damaged and could not be parsed.",
  NO_CERTIFICATES: "No X.509 certificate was found in this file.",
  P12_CORRUPT: "This P12 container is damaged or not readable.",
  P12_LEGACY_ENCRYPTION: "Legacy PBE encryption that browsers cannot decrypt locally. Check the .mobileprovision from the same certificate package instead.",
  P12_DECRYPT_FAILED: "No certificate could be decrypted from this P12. The password may be wrong, or the file uses encryption this tool cannot decrypt locally.",
  FILE_UNREADABLE: "The browser could not read the file.",
};

const STATUS_CLASS = { valid: "ok", expired: "expired", not_yet_valid: "warn" };

function row(label, value) {
  const tr = document.createElement("tr");
  const th = document.createElement("th");
  const td = document.createElement("td");
  th.textContent = label;
  td.textContent = value ?? "Not set";
  tr.append(th, td);
  return tr;
}

function render(info) {
  out.replaceChildren();
  for (const cert of info.certificates) {
    const card = document.createElement("div");
    card.className = "card";
    const table = document.createElement("table");
    table.append(
      row("Subject", cert.subjectDn),
      row("Issuer", cert.issuerDn),
      row("Serial number", cert.serialNumberHex),
      row("Not Before", new Intl.DateTimeFormat().format(cert.notBefore)),
      row("Not After", new Intl.DateTimeFormat().format(cert.notAfter)),
      row("Days remaining", cert.daysRemaining),
      row("Status", cert.status),
      row("Signature algorithm", cert.signatureAlgorithm),
      row("Public key", cert.publicKeyType),
      row("SHA-256 fingerprint", cert.sha256Fingerprint),
      row("Apple issuer", cert.issuerIsApple ? "Issuer name starts with “Apple” (string check only)" : "Issuer name does not start with “Apple”"),
    );
    const statusRow = table.lastChild;
    const statusCell = statusRow.lastChild;
    statusCell.className = STATUS_CLASS[cert.status] ?? "";
    card.append(table);
    out.append(card);
  }
  if (info.unreadableCertificates > 0) {
    const warn = document.createElement("p");
    warn.className = "warn";
    warn.textContent = `${info.unreadableCertificates} certificate entr(ies) could not be read; counted but not shown.`;
    out.append(warn);
  }
  if (info.legacyEncryptionSeen) {
    const warn = document.createElement("p");
    warn.className = "warn";
    warn.textContent = FAILURES.P12_LEGACY_ENCRYPTION;
    out.append(warn);
  }
  if (info.encryptedKeyCount > 0) {
    const note = document.createElement("p");
    note.className = "muted";
    note.textContent = `${info.encryptedKeyCount} private key entr(ies) detected. Keys are never decrypted or shown.`;
    out.append(note);
  }
}

function fail(reason) {
  out.replaceChildren();
  const p = document.createElement("p");
  p.className = "error";
  p.textContent = FAILURES[reason] ?? "This file could not be read.";
  out.append(p);
}

async function handle(file, password) {
  if (!file) return;
  const pick = ++current;
  currentFile = file;
  out.replaceChildren(Object.assign(document.createElement("p"), { textContent: "Reading locally…", className: "muted" }));
  const result = await inspectCertificates(file, password);
  if (pick !== current) return;
  passwordBox.hidden = !["pkcs12", "P12_DECRYPT_FAILED", "P12_LEGACY_ENCRYPTION", "NO_CERTIFICATES"].includes(result.ok ? result.info.source : result.reason);
  if (result.ok) render(result.info);
  else fail(result.reason);
  if (result.ok && result.info.source === "pkcs12") {
    const note = document.createElement("p");
    note.className = result.info.passwordVerified ? "ok" : "warn";
    note.textContent = result.info.passwordVerified === true
      ? "Password matches the file's integrity data (checked locally, nothing sent)."
      : result.info.passwordVerified === false
        ? "Password does not match this file; certificates from unencrypted parts are still shown."
        : "Password could not be verified.";
    out.prepend(note);
  }
}

input.addEventListener("change", () => { void handle(input.files?.[0], passwordInput.value); input.value = ""; });
recheck.addEventListener("click", () => { void handle(currentFile, passwordInput.value); });
passwordInput.addEventListener("keydown", (event) => { if (event.key === "Enter") void handle(currentFile, passwordInput.value); });
for (const [kind, mark] of [["dragover", true], ["dragleave", false], ["drop", false]]) {
  drop.addEventListener(kind, (event) => {
    event.preventDefault();
    drop.classList.toggle("over", mark);
    if (kind === "drop") void handle(event.dataTransfer.files?.[0], passwordInput.value);
  });
}
