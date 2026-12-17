// Synced from the IPAFuse website source. Edit upstream, then re-run the export.
/**
 * CMS / PKCS#7 SignedData 载荷提取（client-only）。
 *
 * .mobileprovision / .provisionprofile 是 CMS SignedData，内层载荷是一个 XML plist。
 * 这里只取出内容（encapContentInfo.eContent），不做签名验证——Apple 的签名链
 * 在系统钥匙串里，浏览器验证不了，也不需要：本工具只展示静态内容。
 * 用法与 src/lib/profile-service-payload.ts 相同，但这里是纯提取、零网络请求。
 * pkijs 用动态 import 加载：选中文件后才进浏览器包，首屏不带上它。
 */

export type CmsExtractResult =
  | { ok: true; payload: Uint8Array }
  | { ok: false; reason: "not_cms" | "corrupt" | "no_payload" };

export async function extractCmsDataPayload(bytes: Uint8Array): Promise<CmsExtractResult> {
  if (bytes.byteLength === 0 || bytes[0] !== 0x30) return { ok: false, reason: "not_cms" };
  let contentInfo: import("pkijs").ContentInfo;
  try {
    const pkijs = await import("pkijs");
    contentInfo = pkijs.ContentInfo.fromBER(toArrayBuffer(bytes));
    if (contentInfo.contentType !== pkijs.ContentInfo.SIGNED_DATA) return { ok: false, reason: "not_cms" };
  } catch {
    return { ok: false, reason: "not_cms" };
  }
  try {
    const pkijs = await import("pkijs");
    const signedData = new pkijs.SignedData({ schema: contentInfo.content });
    const eContent = signedData.encapContentInfo.eContent;
    if (!eContent) return { ok: false, reason: "no_payload" };
    return { ok: true, payload: new Uint8Array(eContent.getValue()) };
  } catch {
    return { ok: false, reason: "corrupt" };
  }
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}
