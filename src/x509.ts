// Synced from the IPAFuse website source. Edit upstream, then re-run the export.
/**
 * X.509 证书摘要（client-only，供两个免费浏览器本地工具共用）。
 *
 * 只提取证书里的静态内容并做纯本地计算（SHA-256 指纹、剩余天数、公钥长度），
 * 不验证签名链——Apple 的证书链在系统钥匙串里，浏览器无法也不需要验证。
 * 颁发者是否以 “Apple” 开头只是字符串判断，不做任何联网查询。
 *
 * 隐私：不发起网络请求；pkijs 按需动态加载，首屏不带上它。
 */

export type CertValidityStatus = "valid" | "expired" | "not_yet_valid";

export type CertSummary = {
  /** 主题 DN，如 "CN=iPhone Distribution: Example Team (ABCDEFGHIJ), O=Example" */
  subjectDn: string;
  issuerDn: string;
  /** 颁发者名（CN 或整个 DN）以 “Apple” 开头——仅字符串判断，不代表已验证。 */
  issuerIsApple: boolean;
  serialNumberHex: string;
  notBefore: Date;
  notAfter: Date;
  /** 距过期的天数（按解析那一刻的本地时钟计算，向上取整；过期后为 0 或负数）。 */
  daysRemaining: number;
  status: CertValidityStatus;
  /** 如 "SHA-256 with RSA"；未收录的算法显示 OID。 */
  signatureAlgorithm: string;
  /** 如 "RSA 2048 bits"、"EC P-256"；未收录的算法显示 OID。 */
  publicKeyType: string;
  /** "AB:CD:…" 形式的 SHA-256 指纹（对整张 DER 证书计算）。 */
  sha256Fingerprint: string;
};

/** 解析单张证书失败时返回 null，让调用方统计后跳过，不因一张坏证书丢掉整份结果。 */
export async function summarizeCertificate(derBytes: Uint8Array): Promise<CertSummary | null> {
  try {
    const pkijs = await import("pkijs");
    const certificate = pkijs.Certificate.fromBER(toArrayBuffer(derBytes));
    const subjectDn = formatDn(certificate.subject.typesAndValues);
    const issuerDn = formatDn(certificate.issuer.typesAndValues);
    const notBefore = certificate.notBefore.value;
    const notAfter = certificate.notAfter.value;
    const now = Date.now();
    const status: CertValidityStatus = now > notAfter.getTime()
      ? "expired"
      : now < notBefore.getTime() ? "not_yet_valid" : "valid";
    return {
      subjectDn,
      issuerDn,
      issuerIsApple: dnStartsWithApple(certificate.issuer.typesAndValues, issuerDn),
      serialNumberHex: toHex(certificate.serialNumber.valueBlock.valueHexView),
      notBefore,
      notAfter,
      daysRemaining: daysUntil(notAfter),
      status,
      signatureAlgorithm: signatureAlgorithmName(certificate.signatureAlgorithm.algorithmId),
      publicKeyType: publicKeyTypeName(certificate.subjectPublicKeyInfo),
      sha256Fingerprint: await sha256Fingerprint(derBytes)
    };
  } catch {
    return null;
  }
}

const MS_PER_DAY = 24 * 60 * 60 * 1000;

/** “还剩多少天”：不足一天按一天算；刚过期显示 0，过期更久显示负数。 */
export function daysUntil(date: Date, now: number = Date.now()): number {
  return Math.ceil((date.getTime() - now) / MS_PER_DAY);
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes).map(byte => byte.toString(16).padStart(2, "0")).join("").toUpperCase();
}

async function sha256Fingerprint(bytes: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", toArrayBuffer(bytes));
  return (Array.from(new Uint8Array(digest)) as number[])
    .map(byte => byte.toString(16).padStart(2, "0").toUpperCase())
    .join(":");
}

const DN_OID_NAMES: Record<string, string> = {
  "2.5.4.3": "CN",
  "2.5.4.6": "C",
  "2.5.4.7": "L",
  "2.5.4.8": "ST",
  "2.5.4.10": "O",
  "2.5.4.11": "OU",
  "2.5.4.5": "serialNumber",
  "2.5.4.42": "GN",
  "2.5.4.4": "SN",
  "2.5.4.12": "title",
  "2.5.4.46": "dnQualifier",
  "2.5.4.65": "pseudonym",
  "1.2.840.113549.1.9.1": "emailAddress",
  "0.9.2342.19200300.100.1.25": "DC",
  "0.9.2342.19200300.100.1.1": "UID"
};

type DnValue = { type: string; value?: { valueBlock?: { value?: unknown } } };

function formatDn(typesAndValues: readonly DnValue[]): string {
  if (!typesAndValues.length) return "";
  return typesAndValues.map(entry => {
    const name = DN_OID_NAMES[entry.type] ?? entry.type;
    const raw = entry.value?.valueBlock?.value;
    return `${name}=${typeof raw === "string" ? raw : ""}`;
  }).join(", ");
}

/** 颁发者名以 “Apple” 开头：优先看 CN（Apple 的描述文件签发者形如 “Apple iPhone OS: …”）。 */
function dnStartsWithApple(typesAndValues: readonly DnValue[], fullDn: string): boolean {
  const cn = typesAndValues.find(entry => entry.type === "2.5.4.3");
  const cnValue = cn?.value?.valueBlock?.value;
  if (typeof cnValue === "string" && cnValue.trim().length > 0) return cnValue.trimStart().startsWith("Apple");
  return fullDn.trimStart().startsWith("Apple");
}

const SIGNATURE_ALGORITHM_NAMES: Record<string, string> = {
  "1.2.840.113549.1.1.1": "RSA",
  "1.2.840.113549.1.1.4": "MD5 with RSA",
  "1.2.840.113549.1.1.5": "SHA-1 with RSA",
  "1.2.840.113549.1.1.10": "RSA-PSS",
  "1.2.840.113549.1.1.11": "SHA-256 with RSA",
  "1.2.840.113549.1.1.12": "SHA-384 with RSA",
  "1.2.840.113549.1.1.13": "SHA-512 with RSA",
  "1.2.840.113549.1.1.14": "SHA-224 with RSA",
  "1.2.840.10045.2.1": "ECDSA",
  "1.2.840.10045.4.1": "SHA-1 with ECDSA",
  "1.2.840.10045.4.3.1": "SHA-224 with ECDSA",
  "1.2.840.10045.4.3.2": "SHA-256 with ECDSA",
  "1.2.840.10045.4.3.3": "SHA-384 with ECDSA",
  "1.2.840.10045.4.3.4": "SHA-512 with ECDSA",
  "1.3.101.112": "Ed25519",
  "1.3.101.113": "Ed448"
};

function signatureAlgorithmName(oid: string): string {
  return SIGNATURE_ALGORITHM_NAMES[oid] ?? oid;
}

const EC_CURVE_NAMES: Record<string, string> = {
  "1.2.840.10045.3.1.1": "P-192",
  "1.2.840.10045.3.1.7": "P-256",
  "1.3.132.0.10": "secp256k1",
  "1.3.132.0.33": "P-224",
  "1.3.132.0.34": "P-384",
  "1.3.132.0.35": "P-521"
};

type SpkiShape = {
  algorithm: { algorithmId: string; algorithmParams?: unknown };
  subjectPublicKey: { valueBlock: { valueHexView: Uint8Array } };
};

function publicKeyTypeName(spki: SpkiShape): string {
  const oid = spki.algorithm.algorithmId;
  switch (oid) {
    case "1.2.840.113549.1.1.1":
      return `RSA ${rsaModulusBits(spki.subjectPublicKey.valueBlock.valueHexView)} bits`;
    case "1.2.840.113549.1.1.10":
      return "RSA-PSS";
    case "1.2.840.10045.2.1": {
      const curve = curveOidOf(spki.algorithm.algorithmParams);
      return `EC ${curve ? EC_CURVE_NAMES[curve] ?? curve : ""}`.trimEnd();
    }
    case "1.3.101.110":
      return "X25519";
    case "1.3.101.111":
      return "X448";
    case "1.3.101.112":
      return "Ed25519";
    case "1.3.101.113":
      return "Ed448";
    default:
      return oid;
  }
}

/** EC 曲线藏在算法参数（OID）里；取不出来时返回 null。 */
function curveOidOf(algorithmParams: unknown): string | null {
  const valueBlock = (algorithmParams as { valueBlock?: { toString?(): unknown } } | undefined)?.valueBlock;
  const text = typeof valueBlock?.toString === "function" ? String(valueBlock.toString()) : null;
  return text && /^[0-9]+(\.[0-9]+)+$/.test(text) ? text : null;
}

/**
 * RSA 模长：subjectPublicKey 是 BitString，包着 SEQUENCE { INTEGER modulus, INTEGER e }。
 * DER 的正整数前可能补一个 0x00，先去掉再数位数。
 */
function rsaModulusBits(bitStringBytes: Uint8Array): number | null {
  try {
    // 不想把 asn1js 提升为本文件的首选接口：这里只做一次最简单的 DER 读头。
    const bytes = bitStringBytes;
    if (bytes.length < 2 || bytes[0] !== 0x30) return null;
    let modulus: Uint8Array | null = null;
    // 长度字节数：短形式 1 字节，长形式首字节低 7 位是长度字节数。
    let at = 1;
    if (bytes[1] & 0x80) {
      const lengthBytes = bytes[1] & 0x7f;
      if (lengthBytes === 0 || lengthBytes > 4 || at + 1 + lengthBytes > bytes.length) return null;
      at += 1 + lengthBytes;
    } else {
      at += 1;
    }
    // 第一个元素是 INTEGER (0x02)，内容从 tag+length 之后开始。
    if (at + 2 > bytes.length || bytes[at] !== 0x02) return null;
    const innerLengthBytes = bytes[at + 1] & 0x80;
    if (innerLengthBytes) {
      const count = bytes[at + 1] & 0x7f;
      if (count === 0 || count > 4 || at + 2 + count > bytes.length) return null;
      let length = 0;
      for (let i = 0; i < count; i += 1) length = length * 256 + bytes[at + 2 + i];
      modulus = bytes.subarray(at + 2 + count, at + 2 + count + length);
    } else {
      modulus = bytes.subarray(at + 2, at + 2 + bytes[at + 1]);
    }
    if (!modulus || modulus.length === 0) return null;
    let start = 0;
    while (start < modulus.length - 1 && modulus[start] === 0) start += 1;
    let bits = (modulus.length - start) * 8;
    let first = modulus[start];
    let mask = 0x80;
    while (first > 0 && (first & mask) === 0) {
      bits -= 1;
      mask >>= 1;
    }
    return bits;
  } catch {
    return null;
  }
}
