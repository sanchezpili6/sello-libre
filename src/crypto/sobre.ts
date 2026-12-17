// El .sdg: CMS SignedData firmado con la e.firma, con el ZIP de requerimientos adentro.
// Misma forma que el de Certifica (BouncyCastle CMSSignedDataStreamGenerator): BER de
// longitud indefinida por fuera, SHA-1, atributos firmados contentType, signingTime y
// messageDigest. Ver docs/formato-sat.md, sección .sdg.

import { buffer, deBinario } from "./bytes";
import forge from "./forge";
import type { Certificado } from "./verificar";

const OID = {
  sha1: "1.3.14.3.2.26",
  rsa: "1.2.840.113549.1.1.1",
  data: "1.2.840.113549.1.7.1",
  signedData: "1.2.840.113549.1.7.2",
  contentType: "1.2.840.113549.1.9.3",
  messageDigest: "1.2.840.113549.1.9.4",
  signingTime: "1.2.840.113549.1.9.5",
};

function unir(...partes: Uint8Array[]): Uint8Array {
  const r = new Uint8Array(partes.reduce((t, p) => t + p.length, 0));
  let o = 0;
  for (const p of partes) {
    r.set(p, o);
    o += p.length;
  }
  return r;
}

/** TLV con longitud definida (DER). */
function der(tag: number, ...contenido: Uint8Array[]): Uint8Array {
  const c = unir(...contenido);
  let largo: number[];
  if (c.length < 0x80) largo = [c.length];
  else {
    const bytes: number[] = [];
    for (let n = c.length; n > 0; n >>>= 8) bytes.unshift(n & 0xff);
    largo = [0x80 | bytes.length, ...bytes];
  }
  return unir(Uint8Array.of(tag, ...largo), c);
}

/** TLV construido con longitud indefinida (BER): 0x80 y al final dos ceros. */
function ber(tag: number, ...contenido: Uint8Array[]): Uint8Array {
  return unir(Uint8Array.of(tag, 0x80), ...contenido, Uint8Array.of(0, 0));
}

const oid = (o: string) => der(0x06, deBinario(forge.asn1.oidToDer(o).getBytes()));
const NULO = Uint8Array.of(0x05, 0x00);
const entero = (n: number) => der(0x02, Uint8Array.of(n));
const algoritmo = (o: string) => der(0x30, oid(o), NULO);

/** UTCTime AAMMDDhhmmssZ, como BouncyCastle. */
function utcTime(f: Date): Uint8Array {
  const d = (n: number) => String(n).padStart(2, "0");
  const t = `${d(f.getUTCFullYear() % 100)}${d(f.getUTCMonth() + 1)}${d(f.getUTCDate())}${d(f.getUTCHours())}${d(f.getUTCMinutes())}${d(f.getUTCSeconds())}Z`;
  return der(0x17, new TextEncoder().encode(t));
}

/** Orden de un SET OF en DER: por los bytes de cada elemento. */
function ordenDer(a: Uint8Array, b: Uint8Array): number {
  for (let i = 0; i < Math.min(a.length, b.length); i++) if (a[i] !== b[i]) return a[i]! - b[i]!;
  return a.length - b.length;
}

export type OpcionesSobre = { fecha?: Date };

/**
 * Firma `contenido` (el ZIP) con la llave de la e.firma y devuelve el .sdg.
 * `llave` es una CryptoKey RSASSA-PKCS1-v1_5 con SHA-1 que corresponde a `certificado`.
 */
export async function ensobretar(
  contenido: Uint8Array,
  certificado: Pick<Certificado, "der" | "emisorDer" | "serialDer">,
  llave: CryptoKey,
  opciones: OpcionesSobre = {},
): Promise<Uint8Array> {
  const fecha = opciones.fecha ?? new Date();
  const resumen = new Uint8Array(await crypto.subtle.digest("SHA-1", buffer(contenido)));

  const atributos = [
    der(0x30, oid(OID.contentType), der(0x31, oid(OID.data))),
    der(0x30, oid(OID.signingTime), der(0x31, utcTime(fecha))),
    der(0x30, oid(OID.messageDigest), der(0x31, der(0x04, resumen))),
  ].sort(ordenDer);

  // Se firma el SET (etiqueta 0x31); en el SignerInfo va como [0] IMPLICIT (0xA0).
  const firma = new Uint8Array(
    await crypto.subtle.sign("RSASSA-PKCS1-v1_5", llave, buffer(der(0x31, ...atributos))),
  );

  const signerInfo = der(
    0x30,
    entero(1),
    der(0x30, deBinario(certificado.emisorDer), deBinario(certificado.serialDer)),
    algoritmo(OID.sha1),
    der(0xa0, ...atributos),
    algoritmo(OID.rsa),
    der(0x04, firma),
  );

  const signedData = ber(
    0x30,
    entero(1),
    der(0x31, algoritmo(OID.sha1)),
    ber(0x30, oid(OID.data), ber(0xa0, ber(0x24, der(0x04, contenido)))),
    ber(0xa0, deBinario(certificado.der)),
    der(0x31, signerInfo),
  );

  return ber(0x30, oid(OID.signedData), ber(0xa0, signedData));
}
