// Synced from the IPAFuse website source. Edit upstream, then re-run the export.
/**
 * PEM 文本解析（client-only）：从文本里找出 CERTIFICATE 块并解码成 DER。
 *
 * 支持 -----BEGIN CERTIFICATE-----，也接受老工具输出的 X509 CERTIFICATE / TRUSTED CERTIFICATE。
 * 只解析块，不读私钥块（PRIVATE KEY / ENCRYPTED PRIVATE KEY 会被忽略，私钥不进结果）。
 */

const CERTIFICATE_LABEL = /-----BEGIN ((?:[A-Z0-9]+ )?CERTIFICATE)-----/;

export type PemParseResult =
  | { ok: true; certificates: Uint8Array[]; malformedBlocks: number }
  | { ok: false };

/** 看起来是不是 PEM 文本（容忍开头的空白与 BOM）。 */
export function looksLikePem(bytes: Uint8Array): boolean {
  const text = decodeText(bytes);
  return CERTIFICATE_LABEL.test(text);
}

export function parsePemCertificates(bytes: Uint8Array): PemParseResult {
  const text = decodeText(bytes);
  const certificates: Uint8Array[] = [];
  let malformedBlocks = 0;
  const pattern = /-----BEGIN (?:[A-Z0-9]+ )?CERTIFICATE-----([A-Za-z0-9+/=\s]+?)-----END (?:[A-Z0-9]+ )?CERTIFICATE-----/g;
  let match = pattern.exec(text);
  let foundAny = false;
  while (match) {
    foundAny = true;
    const base64 = match[1].replace(/\s+/g, "");
    const decoded = decodeBase64(base64);
    if (decoded) certificates.push(decoded);
    else malformedBlocks += 1;
    match = pattern.exec(text);
  }
  if (!foundAny) return { ok: false };
  return certificates.length || malformedBlocks ? { ok: true, certificates, malformedBlocks } : { ok: false };
}

function decodeText(bytes: Uint8Array): string {
  return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
}

function decodeBase64(base64: string): Uint8Array | null {
  if (!base64) return null;
  try {
    const binary = atob(base64);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) out[i] = binary.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}
