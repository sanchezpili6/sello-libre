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
