// Synced from the IPAFuse website source. Edit upstream, then re-run the export.
/**
 * 证书有效期检查器的统一入口（client-only，零网络请求）。
 *
 * 按内容自动识别输入类型：
 * - PEM 文本（.pem/.crt，可含多张证书）；
 * - DER 的 X.509 证书（.cer/.der/.crt）；
 * - CMS SignedData + plist（.mobileprovision / .provisionprofile）：读 DeveloperCertificates；
 * - PKCS#12（.p12/.pfx）：口令只在内存里使用，绝不保存、不发送；
 *   读出的证书照常展示，密码是否通过完整性校验单独标注。
 *
 * 输入没有私钥块可读：PEM 里的 PRIVATE KEY 块被忽略，PKCS#12 的私钥条目只统计数量。
 * 不验证任何签名链，也不联网验证吊销状态——这只是一个静态查看器。
 */
import { looksLikePem, parsePemCertificates } from "./pem";
import { extractCmsDataPayload } from "./cms";
import { inspectPkcs12 } from "./pkcs12";
import { PlistParseError, parsePlist } from "./plist";
import { summarizeCertificate, type CertSummary } from "./x509";

export type CertsInspectFailure =
  | "EMPTY"
  | "TOO_LARGE"
  | "UNRECOGNIZED"
  | "CERT_CORRUPT"
  | "NO_CERTIFICATES"
  | "P12_CORRUPT"
  | "P12_LEGACY_ENCRYPTION"
  | "P12_DECRYPT_FAILED"
  | "FILE_UNREADABLE";

export type CertsSource = "pem" | "der" | "profile" | "pkcs12";

export type CertsInfo = {
  source: CertsSource;
  certificates: CertSummary[];
  /** PKCS#12 密码校验结果；其他来源为 null。 */
  passwordVerified: boolean | null;
  /** PKCS#12 里加密私钥条目的数量；其他来源为 null。只统计，不解密不展示。 */
  encryptedKeyCount: number | null;
  legacyEncryptionSeen: boolean;
  /** 结构在但读不出来的证书条目数（含 PEM 里的坏块）。 */
  unreadableCertificates: number;
};

export type CertsInspection =
  | { ok: true; info: CertsInfo }
  | { ok: false; reason: CertsInspectFailure; detail?: string };

/** 证书类文件都很小；16 MiB 是兜底上限，不是内存边界。 */
export const CERTS_MAX_FILE_BYTES = 16 * 1024 * 1024;

const OID_SIGNED_DATA = "1.2.840.113549.1.7.2";

export async function inspectCertificates(
  input: Blob | ArrayBuffer | Uint8Array,
  password: string
): Promise<CertsInspection> {
  let bytes: Uint8Array;
  try {
    bytes = input instanceof Blob ? new Uint8Array(await input.arrayBuffer()) : input instanceof Uint8Array ? input : new Uint8Array(input);
  } catch {
    return { ok: false, reason: "FILE_UNREADABLE" };
  }
  if (bytes.byteLength === 0) return { ok: false, reason: "EMPTY" };
  if (bytes.byteLength > CERTS_MAX_FILE_BYTES) return { ok: false, reason: "TOO_LARGE", detail: `${bytes.byteLength} bytes` };

  // 1) PEM 文本（容忍开头的说明文字，常见于 openssl 输出拼接的文件）。
  if (looksLikePem(bytes)) {
    const pem = parsePemCertificates(bytes);
    if (!pem.ok) return { ok: false, reason: "CERT_CORRUPT", detail: "PEM CERTIFICATE block is damaged" };
    const summarized = await summarizeAll(pem.certificates);
    if (!summarized.list.length) return { ok: false, reason: "CERT_CORRUPT", detail: "no readable PEM certificate" };
    return {
      ok: true,
      info: {
        source: "pem",
        certificates: summarized.list,
        passwordVerified: null,
        encryptedKeyCount: null,
        legacyEncryptionSeen: false,
        unreadableCertificates: pem.malformedBlocks + summarized.unreadable
      }
    };
  }

  if (bytes[0] !== 0x30) return { ok: false, reason: "UNRECOGNIZED", detail: "not a certificate, profile or PKCS#12 container" };

  // 2) DER：首子元素是 SEQUENCE 的 X.509 证书。
  if (await looksLikeDerCertificate(bytes)) {
    const summary = await summarizeCertificate(bytes);
    if (!summary) return { ok: false, reason: "CERT_CORRUPT", detail: "DER certificate is damaged" };
    return {
      ok: true,
      info: {
        source: "der",
        certificates: [summary],
        passwordVerified: null,
        encryptedKeyCount: null,
        legacyEncryptionSeen: false,
        unreadableCertificates: 0
      }
    };
  }

  // 3) 首子元素是 OID 的容器：CMS SignedData（描述文件）或 PKCS#12（PFX 的 authSafe 在第二个位置，
  //    但 PFX 首子元素是 version INTEGER，不会走到这里）。
  const containerKind = await detectContainer(bytes);
  if (containerKind === "cms") {
    const cms = await extractCmsDataPayload(bytes);
    if (cms.ok) {
      const certificates = await certificatesFromProfilePayload(cms.payload);
      if (!certificates.isProfile) return { ok: false, reason: "NO_CERTIFICATES", detail: "CMS payload is not a provisioning profile plist" };
      if (certificates.list.length === 0) {
        return { ok: false, reason: "NO_CERTIFICATES", detail: "profile has no readable DeveloperCertificates" };
      }
      return {
        ok: true,
        info: {
          source: "profile",
          certificates: certificates.list,
          passwordVerified: null,
          encryptedKeyCount: null,
          legacyEncryptionSeen: false,
          unreadableCertificates: certificates.unreadable
        }
      };
    }
    return { ok: false, reason: cms.reason === "corrupt" ? "CERT_CORRUPT" : "UNRECOGNIZED", detail: cms.reason };
  }

  // 4) PKCS#12：首子元素是 version INTEGER（v3）。
  const p12 = await inspectPkcs12(bytes, password);
  if (!p12.ok) return { ok: false, reason: "P12_CORRUPT" };
  const info = p12.info;
  const summarized = await summarizeAll(info.certificates);
  if (!summarized.list.length) {
    if (info.legacyEncryptionSeen) return { ok: false, reason: "P12_LEGACY_ENCRYPTION" };
    if (info.decryptionFailed || info.unsupportedEncryptionSeen) return { ok: false, reason: "P12_DECRYPT_FAILED" };
    return { ok: false, reason: "NO_CERTIFICATES", detail: "no X.509 certificate bags" };
  }
  return {
    ok: true,
    info: {
      source: "pkcs12",
      certificates: summarized.list,
      passwordVerified: info.passwordVerified,
      encryptedKeyCount: info.encryptedKeyCount,
      legacyEncryptionSeen: info.legacyEncryptionSeen,
      unreadableCertificates: info.unreadableCertificateCount + summarized.unreadable
    }
  };
}

/** pkijs 的 Certificate.fromBER 对结构要求很严，直接试一次就能区分“DER 证书”和其他 SEQUENCE。 */
async function looksLikeDerCertificate(bytes: Uint8Array): Promise<boolean> {
  try {
    const pkijs = await import("pkijs");
    const certificate = pkijs.Certificate.fromBER(toArrayBuffer(bytes));
    // 描述文件的 CMS 结构也以 SEQUENCE 开头，但 pkijs.Certificate 解析不出 tbsCertificate。
    return Boolean(certificate?.subject && certificate?.notBefore && certificate?.notAfter);
  } catch {
    return false;
  }
}

/** 首子元素是 OID（1.2.840.113549.1.7.2 = SignedData）→ CMS；否则不是我们认识的容器。 */
async function detectContainer(bytes: Uint8Array): Promise<"cms" | null> {
  const asn1 = await import("asn1js");
  try {
    const parsed = asn1.fromBER(toArrayBuffer(bytes));
    if (parsed.offset === -1) return null;
    // asn1js 块级 toString() 带 “OBJECT IDENTIFIER : ” 前缀，点分串在 valueBlock.toString()。
    const kids = (parsed.result as { valueBlock?: { value?: Array<{ valueBlock?: { toString?(): string } }> } }).valueBlock?.value ?? [];
    const contentType = kids[0]?.valueBlock?.toString?.();
    return contentType === OID_SIGNED_DATA ? "cms" : null;
  } catch {
    return null;
  }
}

type ProfileCertResult =
  | { isProfile: true; list: CertSummary[]; unreadable: number }
  | { isProfile: false };

async function certificatesFromProfilePayload(payload: Uint8Array): Promise<ProfileCertResult> {
  let root: unknown;
  try {
    root = parsePlist(payload);
  } catch (error) {
    void (error instanceof PlistParseError ? error.code : "plist");
    return { isProfile: false };
  }
  if (root === null || typeof root !== "object" || Array.isArray(root)) return { isProfile: false };
  const fields = root as Record<string, unknown>;
  if (!("Name" in fields) && !("UUID" in fields) && !("DeveloperCertificates" in fields) && !("Entitlements" in fields)) {
    return { isProfile: false };
  }
  const raw = Array.isArray(fields["DeveloperCertificates"]) ? fields["DeveloperCertificates"] : [];
  const readable = raw.filter((entry): entry is Uint8Array => entry instanceof Uint8Array && entry.byteLength > 0);
  const missing = raw.length - readable.length;
  const summarized = await summarizeAll(readable);
  return { isProfile: true, list: summarized.list, unreadable: summarized.unreadable + missing };
}

async function summarizeAll(derList: Uint8Array[]): Promise<{ list: CertSummary[]; unreadable: number }> {
  const list: CertSummary[] = [];
  let unreadable = 0;
  for (const der of derList) {
    const summary = await summarizeCertificate(der);
    if (summary) list.push(summary);
    else unreadable += 1;
  }
  return { list, unreadable };
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}
