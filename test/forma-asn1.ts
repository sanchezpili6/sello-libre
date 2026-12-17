// "Forma" de un DER: árbol con tipos, OIDs, textos y enteros pequeños, sin el contenido
// de llaves, firmas ni datos cifrados. Dos archivos con la misma forma tienen la misma
// estructura ASN.1 aunque cambien la llave, la firma, la sal o el IV.

import forge from "node-forge";
import { aBinario } from "../src/crypto/bytes";

export type Nodo = { tipo: string; valor?: string; hijos?: Nodo[] };

const T = forge.asn1.Type;
const NOMBRES: Record<number, string> = {
  [T.BOOLEAN]: "BOOLEAN",
  [T.INTEGER]: "INTEGER",
  [T.BITSTRING]: "BIT STRING",
  [T.OCTETSTRING]: "OCTET STRING",
  [T.NULL]: "NULL",
  [T.OID]: "OID",
  [T.UTF8]: "UTF8String",
  [T.SEQUENCE]: "SEQUENCE",
  [T.SET]: "SET",
  [T.PRINTABLESTRING]: "PrintableString",
  [T.IA5STRING]: "IA5String",
};

export function parsear(der: Uint8Array): forge.asn1.Asn1 {
  // decodeBitStrings: false para no interpretar una firma como si fuera ASN.1.
  const fromDer = forge.asn1.fromDer as unknown as (
    b: string,
    o: { strict: boolean; decodeBitStrings: boolean; parseAllBytes: boolean },
  ) => forge.asn1.Asn1;
  return fromDer(aBinario(der), { strict: true, decodeBitStrings: false, parseAllBytes: true });
}

export function forma(der: Uint8Array): Nodo {
  return nodo(parsear(der));
}

function nodo(a: forge.asn1.Asn1): Nodo {
  const universal = a.tagClass === forge.asn1.Class.UNIVERSAL;
  const tipo = universal
    ? (NOMBRES[a.type] ?? `UNIVERSAL ${a.type}`)
    : `[${a.type}] clase ${a.tagClass}`;

  if (a.constructed) {
    return { tipo, hijos: (a.value as forge.asn1.Asn1[]).map(nodo) };
  }
  const v = a.value as string;
  if (!universal) return { tipo, valor: `<${v.length} bytes>` };
  switch (a.type) {
    case T.OID:
      return { tipo, valor: forge.asn1.derToOid(v) };
    case T.UTF8:
      return { tipo, valor: forge.util.decodeUtf8(v) };
    case T.PRINTABLESTRING:
    case T.IA5STRING:
      return { tipo, valor: v };
    case T.NULL:
      return { tipo };
    case T.INTEGER:
      // Enteros pequeños (versión, iteraciones, exponente) sí importan; los grandes no.
      return { tipo, valor: v.length <= 4 ? String(forge.asn1.derToInteger(v)) : "<entero grande>" };
    case T.OCTETSTRING:
      // Sal e IV: importa el largo, no el contenido.
      return { tipo, valor: v.length <= 16 ? `<${v.length} bytes>` : "<bytes>" };
    default:
      return { tipo, valor: "<bytes>" };
  }
}

/**
 * Esqueleto BER: etiquetas en orden, con profundidad y si la longitud es indefinida.
 * No mira largos ni contenido de primitivos, así compara la *codificación* (BER indefinido
 * vs DER) de dos archivos aunque cambien firmas, fechas o el tamaño del ZIP.
 */
export function esqueleto(bytes: Uint8Array): string[] {
  const salida: string[] = [];
  const leer = (o: number, prof: number): number => {
    const tag = bytes[o]!;
    let i = o + 1;
    let largo = bytes[i++]!;
    const indefinida = largo === 0x80;
    if (largo > 0x80) {
      let n = 0;
      for (let k = 0; k < (largo & 0x7f); k++) n = (n << 8) | bytes[i++]!;
      largo = n;
    }
    salida.push(`${"  ".repeat(prof)}${tag.toString(16).padStart(2, "0")}${indefinida ? " ∞" : ""}`);
    if (!(tag & 0x20)) return i + largo; // primitivo
    if (indefinida) {
      while (!(bytes[i] === 0 && bytes[i + 1] === 0)) i = leer(i, prof + 1);
      return i + 2;
    }
    const fin = i + largo;
    while (i < fin) i = leer(i, prof + 1);
    return fin;
  };
  const fin = leer(0, 0);
  if (fin !== bytes.length) throw new Error(`sobran ${bytes.length - fin} bytes`);
  return salida;
}
