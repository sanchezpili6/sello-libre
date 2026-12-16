// Par de llaves RSA 2048 con WebCrypto.

export const ALGORITMO_FIRMA: RsaHashedImportParams = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-1" };

/**
 * RSA 2048, exponente 65537 (como Certifica). La llave queda ligada a SHA-1 porque el
 * .req de Certifica se firma con SHA1withRSA; el hash no forma parte del .key ni del
 * certificado que emite el SAT.
 */
export async function generarLlaves(): Promise<CryptoKeyPair> {
  return crypto.subtle.generateKey(
    {
      ...ALGORITMO_FIRMA,
      modulusLength: 2048,
      publicExponent: new Uint8Array([0x01, 0x00, 0x01]),
    },
    true,
    ["sign", "verify"],
  );
}

/** PKCS#8 PrivateKeyInfo sin cifrar (DER). No debe salir de la memoria así. */
export async function exportarPkcs8(llaves: CryptoKeyPair): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.exportKey("pkcs8", llaves.privateKey));
}

/** SubjectPublicKeyInfo (DER). */
export async function exportarSpki(llaves: CryptoKeyPair): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.exportKey("spki", llaves.publicKey));
}
