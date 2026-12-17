// Synced from the IPAFuse website source. Edit upstream, then re-run the export.
/**
 * PKCS#12 (.p12 / .pfx) 本地读取（client-only，零网络请求）。
 *
 * 没有现成的高层 API：这里用 asn1js 直接按 RFC 7292 走结构，
 * 解密用浏览器 WebCrypto（PBES2 = PBKDF2 + AES-CBC）。
 *
 * - 完整性（MAC）用 RFC 7292 的 PKCS#12 KDF + HMAC 本地比对，这是“密码对不对”
 *   的权威判断；结果只用于展示，密码本身不落盘、不发送。
 * - 新版（RFC 9579，OpenSSL ≥ 3.5）PBES2 用 UTF-8 口令，老实现用 BMPString
 *   （UTF-16BE + 两个 0 字节）；两种都试，谁解密成功用谁。
 * - 老式 PBE（pbeWithSHA1And3DES/RC2/RC4、DES 系列）WebCrypto 不支持：给出结构化的
 *   legacy 标记，由界面提示“改用同一套证书材料里的 .mobileprovision 查看”。
 * - 证书（CertBag）通常不加密：即使密码不对也常能读出证书——读出来就展示，
 *   但界面会标注“密码未验证或有误，私钥未解密”。
 *
 * 不验证任何 CMS/X.509 签名，只提取内容。asn1js 是 pkijs 的官方依赖，随它一起动态加载。
 */

/** RFC 7292 PKCS#12 口令派生函数（id=1 加密、id=3 MAC），用 WebCrypto 逐块实现。 */
export async function pkcs12DeriveKey(
  hashName: "SHA-1" | "SHA-256" | "SHA-384" | "SHA-512",
  id: number,
  passwordBmp: Uint8Array,
  salt: Uint8Array,
  iterations: number,
  derivedLength: number
): Promise<Uint8Array> {
  const u = { "SHA-1": 20, "SHA-256": 32, "SHA-384": 48, "SHA-512": 64 }[hashName];
  const v = { "SHA-1": 64, "SHA-256": 64, "SHA-384": 128, "SHA-512": 128 }[hashName];
  const D = new Uint8Array(v).fill(id);
  const repeatToBlock = (input: Uint8Array) => {
    const blocks = Math.max(Math.ceil(input.length / v), 1);
    const output = new Uint8Array(blocks * v);
    for (let i = 0; i < output.length; i += 1) output[i] = input.length ? input[i % input.length] : 0;
    return output;
  };
  const I = new Uint8Array(v + v);
  I.set(repeatToBlock(salt), 0);
  I.set(repeatToBlock(passwordBmp), v);
  const digest = async (input: Uint8Array) => new Uint8Array(await crypto.subtle.digest(hashName, input as BufferSource));
  let A = await digest(new Uint8Array([...D, ...I]));
  for (let round = 1; round < iterations; round += 1) A = await digest(A);
  const output = new Uint8Array(derivedLength);
  let filled = 0;
  while (filled < derivedLength) {
    const take = Math.min(A.length, derivedLength - filled);
    output.set(A.subarray(0, take), filled);
    filled += take;
    if (filled >= derivedLength) break;
    // I ← I + B + 1（按 RFC 7292 B.2 的模 256 加法），B 是 A 重复铺满 I 的长度。
    const B = new Uint8Array(I.length);
    for (let i = 0; i < B.length; i += 1) B[i] = A[i % A.length];
    for (let i = 0; i < I.length; i += 1) I[i] = (I[i] + B[i] + 1) & 0xff;
    A = await digest(A);
  }
  return output;
}

/** RFC 7292 口令编码：BMPString = 每个 UTF-16 码元按大端写入，末尾补两个 0 字节。 */
export function pkcs12PasswordToBmp(password: string): Uint8Array {
  const chars = Array.from(password);
  const out = new Uint8Array(chars.length * 2 + 2);
  for (let i = 0; i < chars.length; i += 1) {
    const code = chars[i].charCodeAt(0);
    out[i * 2] = code >> 8;
    out[i * 2 + 1] = code & 0xff;
  }
  return out;
}

export type Pkcs12Info = {
  /** true = 密码通过了文件自带的完整性校验；false = 没通过（密码可能有误）；null = 文件没有 MAC 数据。 */
  passwordVerified: boolean | null;
  /** 读出来的 X.509 证书（DER 字节）。 */
  certificates: Uint8Array[];
  /** 结构在但内容不是可解析证书的条目数。 */
  unreadableCertificateCount: number;
  /** 加密存放的私钥条目数（PKCS8ShroudedKeyBag）。本工具不解密、不展示私钥。 */
  encryptedKeyCount: number;
  /** 未加密私钥条目数（KeyBag）。 */
  plainKeyCount: number;
  /** 遇到 WebCrypto 不支持的老式 PBE 加密。 */
  legacyEncryptionSeen: boolean;
  /** 遇到其他无法本地解密的算法（如 AES-192、RC4 under PBES2）。 */
  unsupportedEncryptionSeen: boolean;
  /** 至少一段加密内容因密码不对而解密失败。 */
  decryptionFailed: boolean;
};

export type Pkcs12Inspection =
  | { ok: true; info: Pkcs12Info }
  | { ok: false; reason: "P12_CORRUPT" };

const OID_CONTENT_TYPE_DATA = "1.2.840.113549.1.7.1";
const OID_CONTENT_TYPE_ENCRYPTED = "1.2.840.113549.1.7.6";
const OID_PBES2 = "1.2.840.113549.1.5.13";
const OID_PBKDF2 = "1.2.840.113549.1.5.12";
const OID_AES128_CBC = "2.16.840.1.101.3.4.1.2";
const OID_AES256_CBC = "2.16.840.1.101.3.4.1.42";
const OID_BAG_KEY = "1.2.840.113549.1.12.10.1.1";
const OID_BAG_SHROUDED_KEY = "1.2.840.113549.1.12.10.1.2";
const OID_BAG_CERT = "1.2.840.113549.1.12.10.1.3";
const OID_CERT_X509 = "1.2.840.113549.1.9.22.1";
/** 老式 PBE（WebCrypto 不支持）：PKCS#12 PBE 全家 + PKCS#5 v1 的 DES 系列。 */
const LEGACY_PBE_OIDS: ReadonlySet<string> = new Set([
  "1.2.840.113549.1.12.1.1", // pbeWithSHAAnd128BitRC4
  "1.2.840.113549.1.12.1.2", // pbeWithSHAAnd40BitRC4
  "1.2.840.113549.1.12.1.3", // pbeWithSHAAnd3-KeyTripleDES-CBC
  "1.2.840.113549.1.12.1.4", // pbeWithSHAAnd2-KeyTripleDES-CBC
  "1.2.840.113549.1.12.1.5", // pbeWithSHAAnd128BitRC2-CBC
  "1.2.840.113549.1.12.1.6", // pbeWithSHAAnd40BitRC2-CBC
  "1.2.840.113549.1.5.1",    // pbeWithMD2AndDES-CBC
  "1.2.840.113549.1.5.3",    // pbeWithMD5AndDES-CBC
  "1.2.840.113549.1.5.10",   // pbeWithSHA1AndDES-CBC
  "1.2.840.113549.1.5.11",   // pbeWithSHA1AndRC2-CBC?（RFC 8018 列出的别名按老式处理）
  "1.2.840.113549.1.5.14"    // pbeWithSHA1AndRC4-CBC?（同上）
]);
const MAC_HASH_NAMES: Record<string, "SHA-1" | "SHA-256" | "SHA-384" | "SHA-512"> = {
  "1.3.14.3.2.26": "SHA-1",
  "2.16.840.1.101.3.4.2.1": "SHA-256",
  "2.16.840.1.101.3.4.2.2": "SHA-384",
  "2.16.840.1.101.3.4.2.3": "SHA-512"
};
const PBKDF2_PRF_NAMES: Record<string, "SHA-1" | "SHA-256" | "SHA-384" | "SHA-512"> = {
  "1.2.840.113549.2.7": "SHA-1",
  "1.2.840.113549.2.8": "SHA-1", // hmacWithSHA224：WebCrypto 不支持，按 SHA-1 试不出结果，走解密失败分支
  "1.2.840.113549.2.9": "SHA-256",
  "1.2.840.113549.2.10": "SHA-384",
  "1.2.840.113549.2.11": "SHA-512"
};
const AES_KEY_BITS: Record<string, number> = {
  [OID_AES128_CBC]: 128,
  [OID_AES256_CBC]: 256
};

export async function inspectPkcs12(bytes: Uint8Array, password: string): Promise<Pkcs12Inspection> {
  if (bytes.byteLength === 0 || bytes[0] !== 0x30) { return { ok: false, reason: "P12_CORRUPT" }; }
  const asn1 = await import("asn1js");
  const fromBer = (block: Uint8Array) => {
    const parsed = asn1.fromBER(toArrayBuffer(block));
    if (parsed.offset === -1) throw new Error("not DER");
    return parsed.result;
  };
  let root: AsnBlock;
  try {
    root = fromBer(bytes) as unknown as AsnBlock;
  } catch { return { ok: false, reason: "P12_CORRUPT" }; }
  const top = childrenOf(root);
  // PFX ::= SEQUENCE { version INTEGER, authSafe ContentInfo, macData MacData OPTIONAL }
  if (top.length < 2 || !isInteger(top[0])) { return { ok: false, reason: "P12_CORRUPT" }; }

  const passwordBmp = pkcs12PasswordToBmp(password);
  const info: Pkcs12Info = {
    passwordVerified: null,
    certificates: [],
    unreadableCertificateCount: 0,
    encryptedKeyCount: 0,
    plainKeyCount: 0,
    legacyEncryptionSeen: false,
    unsupportedEncryptionSeen: false,
    decryptionFailed: false
  };

  const authSafe = parseContentInfo(top[1]);
  if (!authSafe || authSafe.contentType !== OID_CONTENT_TYPE_DATA || !authSafe.content) {
    return { ok: false, reason: "P12_CORRUPT" };
  }

  // 完整性校验：MacData ::= SEQUENCE { mac DigestInfo, macSalt OCTET STRING, iterations INTEGER DEFAULT 1 }
  if (top[2] && authSafe.content) {
    info.passwordVerified = await verifyMac(top[2], rawBytesOf(authSafe.content), passwordBmp);
  }

  // AuthenticatedSafe ::= SEQUENCE OF ContentInfo（整体再 DER 编码进 authSafe 的内容里）
  let authenticatedSafe: AsnBlock;
  try {
    authenticatedSafe = fromBer(rawBytesOf(authSafe.content)) as unknown as AsnBlock;
  } catch (e) {
    return { ok: false, reason: "P12_CORRUPT" };
  }
  for (const contentInfoBlock of childrenOf(authenticatedSafe)) {
    const contentInfo = parseContentInfo(contentInfoBlock);
    if (!contentInfo) continue;
    if (contentInfo.contentType === OID_CONTENT_TYPE_DATA && contentInfo.content) {
      const safeContents = fromBer(rawBytesOf(contentInfo.content)) as unknown as AsnBlock;
      readSafeContents(safeContents, info);
      continue;
    }
    if (contentInfo.contentType === OID_CONTENT_TYPE_ENCRYPTED && contentInfo.content) {
      const decrypted = await decryptEncryptedContents(contentInfo.content, password, passwordBmp);
      if (decrypted.legacy) info.legacyEncryptionSeen = true;
      if (decrypted.unsupported) info.unsupportedEncryptionSeen = true;
      if (decrypted.failed) info.decryptionFailed = true;
      if (decrypted.plain) readSafeContents(decrypted.plain, info);
    }
  }
  return { ok: true, info };
}

/* ---------------- asn1js 最小结构视图 ---------------- */

interface AsnBlock {
  idBlock: { tagClass: number; tagNumber: number; isConstructed: boolean };
  valueBlock: { value?: AsnBlock[]; valueHexView?: Uint8Array; valueDec?: number };
  toString?(): string;
}

const TAG_UNIVERSAL = 1;
const TAG_CONTEXT = 3;

function childrenOf(block: AsnBlock): AsnBlock[] {
  return (block as AsnBlock | undefined)?.valueBlock?.value ?? [];
}

function isInteger(block: AsnBlock): boolean {
  return block.idBlock.tagClass === TAG_UNIVERSAL && block.idBlock.tagNumber === 2;
}

function isSequence(block: AsnBlock | undefined): boolean {
  return Boolean(block && block.idBlock.tagClass === TAG_UNIVERSAL && block.idBlock.tagNumber === 16);
}

function isOctetString(block: AsnBlock): boolean {
  return block.idBlock.tagClass === TAG_UNIVERSAL && block.idBlock.tagNumber === 4;
}

function oidOf(block: AsnBlock): string {
  const first = childrenOf(block)[0];
  // 注意：asn1js 的块级 toString() 带 “OBJECT IDENTIFIER : ” 前缀，点分串在 valueBlock.toString()。
  const text = first?.valueBlock?.toString?.();
  return typeof text === "string" ? text : "";
}

function rawBytesOf(block: AsnBlock): Uint8Array {
  // 构造块（SEQUENCE / [0] 包着整段结构）：用 toBER 重建完整 DER。
  // 注意 asn1js 解析出来的构造块 valueHexView 只有子元素内容、不含块头，直接用会截掉头。
  if (block.idBlock?.isConstructed && typeof (block as unknown as { toBER?: unknown }).toBER === "function") {
    return new Uint8Array((block as unknown as { toBER: (sizeOnly: boolean) => ArrayBuffer }).toBER(false));
  }
  // OCTET STRING 之类的原始块：值就是内容本体。
  const view = block.valueBlock?.valueHexView;
  if (view instanceof Uint8Array && view.byteLength) return new Uint8Array(view);
  return new Uint8Array(0);
}

/** [0] EXPLICIT / [0] IMPLICIT 两种包装都能剥开。 */
function unwrapContextTag(block: AsnBlock | undefined): AsnBlock | null {
  if (!block || block.idBlock.tagClass !== TAG_CONTEXT || block.idBlock.tagNumber !== 0) return null;
  return block.idBlock.isConstructed ? childrenOf(block)[0] ?? null : block;
}

/** ContentInfo ::= SEQUENCE { contentType OID, content [0] EXPLICIT ANY OPTIONAL } */
function parseContentInfo(block: AsnBlock): { contentType: string; content: AsnBlock | null } | null {
  const kids = childrenOf(block);
  if (!isSequence(block) || kids.length < 1) return null;
  const contentType = kids[0]?.valueBlock?.toString?.() ?? "";
  const content = unwrapContextTag(kids[1]);
  return { contentType, content };
}

/* ---------------- MAC ---------------- */

/** MacData ::= SEQUENCE { mac DigestInfo, macSalt OCTET STRING, iterations INTEGER DEFAULT 1 } */
async function verifyMac(macDataBlock: AsnBlock, authSafeBytes: Uint8Array, passwordBmp: Uint8Array): Promise<boolean | null> {
  try {
    const macData = childrenOf(macDataBlock);
    const digestInfo = childrenOf(macData[0]);
    const hashName = MAC_HASH_NAMES[oidOf(digestInfo[0])];
    if (!hashName) return null;
    const salt = rawBytesOf(macData[1]);
    const iterations = Number(macData[2]?.valueBlock.valueDec ?? 1);
    const macLength = { "SHA-1": 20, "SHA-256": 32, "SHA-384": 48, "SHA-512": 64 }[hashName];
    const expected = rawBytesOf(digestInfo[1]);
    // RFC 7292 用 BMPString 口令；少数实现写成 UTF-8。两者都试，命中即认为密码正确。
    const encodings: Uint8Array[] = [passwordBmp, new TextEncoder().encode(bmpToText(passwordBmp))];
    for (const encoding of encodings) {
      const key = await pkcs12DeriveKey(hashName, 3, encoding, salt, iterations, macLength);
      const hmacKey = await crypto.subtle.importKey("raw", key as BufferSource, { name: "HMAC", hash: hashName }, false, ["sign"]);
      const computed = new Uint8Array(await crypto.subtle.sign("HMAC", hmacKey, toArrayBuffer(authSafeBytes)));
      if (constantTimeEqual(computed, expected)) return true;
    }
    return false;
  } catch {
    return null;
  }
}

function bmpToText(bmp: Uint8Array): string {
  let text = "";
  for (let at = 0; at + 1 < bmp.length; at += 2) text += String.fromCharCode((bmp[at] << 8) | bmp[at + 1]);
  return text.replace(/\u0000+$/, "");
}

function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) diff |= a[i] ^ b[i];
  return diff === 0;
}

/* ---------------- 解密 ---------------- */

async function decryptEncryptedContents(
  encryptedDataBlock: AsnBlock,
  password: string,
  passwordBmp: Uint8Array
): Promise<{ plain: AsnBlock | null; legacy: boolean; unsupported: boolean; failed: boolean }> {
  const outcome = { plain: null as AsnBlock | null, legacy: false, unsupported: false, failed: false };
  try {
    // CMS ContentInfo 的 content 是包在 OctetString 里的 EncryptedData DER，先剥出来再解析。
    const asn1 = await import("asn1js");
    const rawEnc = rawBytesOf(encryptedDataBlock);
    const parsed = asn1.fromBER(toArrayBuffer(rawEnc));
    if (parsed.offset === -1) {
      outcome.failed = true;
      return outcome;
    }
    // EncryptedData ::= SEQUENCE { version INTEGER, encryptedContentInfo SEQUENCE { … } }
    const seq = childrenOf(parsed.result as unknown as AsnBlock);
    const eci = childrenOf(seq[1]);
    // encryptedContentInfo ::= SEQUENCE { contentType OID, algorithm AlgorithmIdentifier, encryptedContent [0] OPTIONAL }
    const algorithmIdentifier = childrenOf(eci[1]);
    const encryptionOid = algorithmIdentifier[0]?.valueBlock?.toString?.() ?? "";
    if (LEGACY_PBE_OIDS.has(encryptionOid)) {
      outcome.legacy = true;
      return outcome;
    }
    if (encryptionOid !== OID_PBES2) {
      outcome.unsupported = true;
      return outcome;
    }
    const params = childrenOf(algorithmIdentifier[1]); // PBES2-params ::= SEQUENCE { kdf, scheme }
    const kdfOid = oidOf(params[0]);
    if (kdfOid !== OID_PBKDF2) {
      outcome.unsupported = true;
      return outcome;
    }
    const kdfParams = childrenOf(childrenOf(params[0])[1]); // { salt, iterations, keyLength?, prf? }
    const salt = rawBytesOf(kdfParams[0]);
    const iterations = Number(kdfParams[1]?.valueBlock.valueDec ?? 1);
    let prf: "SHA-1" | "SHA-256" | "SHA-384" | "SHA-512" = "SHA-1";
    const prfBlock = kdfParams.slice(2).find(isSequence);
    if (prfBlock) prf = PBKDF2_PRF_NAMES[oidOf(prfBlock)] ?? "SHA-1";
    const scheme = childrenOf(params[1]);
    const schemeOid = scheme[0]?.valueBlock?.toString?.() ?? "";
    const keyBits = AES_KEY_BITS[schemeOid];
    if (!keyBits) {
      outcome.unsupported = true;
      return outcome;
    }
    const iv = rawBytesOf(scheme[1]);
    const encrypted = unwrapContextTag(eci[2]);
    if (!encrypted) {
      outcome.failed = true;
      return outcome;
    }
    const ciphertext = rawBytesOf(encrypted);
    // RFC 9579（OpenSSL ≥ 3.5）用 UTF-8 口令做 PBKDF2；老实现用 BMPString。两种都试。
    const candidates: Uint8Array[] = [new TextEncoder().encode(password), passwordBmp];
    let lastError: unknown = null;
    for (const encoding of candidates) {
      try {
        const baseKey = await crypto.subtle.importKey("raw", encoding as BufferSource, "PBKDF2", false, ["deriveKey"]);
        const key = await crypto.subtle.deriveKey(
          { name: "PBKDF2", hash: prf, salt: salt as BufferSource, iterations },
          baseKey,
          { name: "AES-CBC", length: keyBits },
          false,
          ["decrypt"]
        );
        const plain = await crypto.subtle.decrypt({ name: "AES-CBC", iv: iv as BufferSource }, key, toArrayBuffer(ciphertext));
        const asn1 = await import("asn1js");
        outcome.plain = asn1.fromBER(plain).result as unknown as AsnBlock;
        return outcome;
      } catch (error) {
        lastError = error;
      }
    }
    if (lastError) outcome.failed = true;
    return outcome;
  } catch (error) {
    outcome.failed = true;
    return outcome;
  }
}

/* ---------------- SafeBags ---------------- */

function readSafeContents(safeContents: AsnBlock, info: Pkcs12Info): void {
  try {
    for (const bagBlock of childrenOf(safeContents)) {
      const kids = childrenOf(bagBlock); // SafeBag ::= SEQUENCE { bagId OID, bagValue [0], attributes? }
      if (kids.length < 2) continue;
      const bagId = kids[0]?.valueBlock?.toString?.() ?? "";
      const bagValue = unwrapContextTag(kids[1]);
      if (!bagValue) continue;
      if (bagId === OID_BAG_CERT) {
        const certBag = childrenOf(bagValue); // CertBag ::= SEQUENCE { certId OID, certValue [0] }
        const certId = certBag[0]?.valueBlock?.toString?.() ?? "";
        const certValue = unwrapContextTag(certBag[1]);
        if (certId === OID_CERT_X509 && certValue && isOctetString(certValue)) {
          info.certificates.push(rawBytesOf(certValue));
        } else {
          info.unreadableCertificateCount += 1;
        }
        continue;
      }
      if (bagId === OID_BAG_SHROUDED_KEY) {
        info.encryptedKeyCount += 1;
        continue;
      }
      if (bagId === OID_BAG_KEY) {
        info.plainKeyCount += 1;
      }
    }
  } catch (error) {
    // 结构被破坏的 SafeContents 里能读多少是多少；上层用读到的条目数判断够不够展示。
  }
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}
