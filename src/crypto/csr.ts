// .req: PKCS#10 CertificationRequest en DER, idéntico en estructura al de Certifica:
// subject con x500UniqueIdentifier, serialNumber, CN|O y OU; atributo challengePassword;
// firma SHA1withRSA. Ver docs/formato-sat.md.

import forge from "node-forge";
import { aBinario, buffer, deBinario, utf8 } from "./bytes";
import { ALGORITMO_FIRMA, exportarSpki } from "./llaves";
import { challengePassword, type SubjectSAT } from "../sat/subject";

const OID = {
  x500UniqueIdentifier: "2.5.4.45",
  serialNumber: "2.5.4.5",
  commonName: "2.5.4.3",
  organizationName: "2.5.4.10",
  organizationalUnitName: "2.5.4.11",
  challengePassword: "1.2.840.113549.1.9.7",
  sha1WithRSA: "1.2.840.113549.1.1.5",
};

const A = forge.asn1;
const U = A.Class.UNIVERSAL;
const T = A.Type;

const seq = (...v: forge.asn1.Asn1[]) => A.create(U, T.SEQUENCE, true, v);
const set = (...v: forge.asn1.Asn1[]) => A.create(U, T.SET, true, v);
const oid = (o: string) => A.create(U, T.OID, false, A.oidToDer(o).getBytes());
const nulo = () => A.create(U, T.NULL, false, "");

// PrintableString: A–Z a–z 0–9 espacio ' ( ) + , - . / : = ?
const PRINTABLE = /^[A-Za-z0-9 '()+,\-./:=?]*$/;

function imprimible(texto: string, campo: string) {
  if (!PRINTABLE.test(texto)) {
    const raro = [...texto].find((c) => !PRINTABLE.test(c));
    throw new Error(
      `El ${campo} contiene "${raro}", que no se puede escribir en el requerimiento del SAT. ` +
        "Si tu RFC tiene Ñ o &, esta herramienta todavía no lo soporta.",
    );
  }
  return A.create(U, T.PRINTABLESTRING, false, texto);
}

const utf8String = (texto: string) => A.create(U, T.UTF8, false, aBinario(utf8(texto)));

const rdn = (tipo: string, valor: forge.asn1.Asn1) => set(seq(oid(tipo), valor));

export async function crearRequerimiento(subject: SubjectSAT, llaves: CryptoKeyPair): Promise<Uint8Array> {
  const nombre = seq(
    rdn(OID.x500UniqueIdentifier, imprimible(subject.uniqueIdentifier, "RFC")),
    rdn(OID.serialNumber, imprimible(subject.serialNumber, "CURP")),
    rdn(subject.atributoNombre === "CN" ? OID.commonName : OID.organizationName, utf8String(subject.nombre)),
    rdn(OID.organizationalUnitName, utf8String(subject.sucursal)),
  );
  const spki = A.fromDer(aBinario(await exportarSpki(llaves)), true);
  const challenge = await challengePassword(subject.uniqueIdentifier);
  const atributos = A.create(A.Class.CONTEXT_SPECIFIC, 0, true, [
    seq(oid(OID.challengePassword), set(imprimible(challenge, "challengePassword"))),
  ]);

  const info = seq(A.create(U, T.INTEGER, false, "\x00"), nombre, spki, atributos);
  const infoDer = deBinario(A.toDer(info).getBytes());
  const firma = new Uint8Array(await crypto.subtle.sign(ALGORITMO_FIRMA, llaves.privateKey, buffer(infoDer)));

  const req = seq(
    info,
    seq(oid(OID.sha1WithRSA), nulo()),
    A.create(U, T.BITSTRING, false, "\x00" + aBinario(firma)),
  );
  return deBinario(A.toDer(req).getBytes());
}

/**
 * Verifica la firma de un .req (SHA1withRSA) con su propia llave pública.
 * Si se da `modulo` (base64url, como el campo `n` de un JWK), además exige que la llave
 * pública del .req tenga ese módulo.
 */
export async function verificarRequerimiento(der: Uint8Array, modulo?: string): Promise<boolean> {
  try {
    const raiz = A.fromDer(aBinario(der), { strict: true, decodeBitStrings: false } as never);
    const [info, alg, firma] = raiz.value as forge.asn1.Asn1[];
    if (!info || !alg || !firma) return false;
    const algOid = A.derToOid((alg.value as forge.asn1.Asn1[])[0]!.value as string);
    if (algOid !== OID.sha1WithRSA) return false;

    const spki = (info.value as forge.asn1.Asn1[])[2]!;
    const llave = await crypto.subtle.importKey(
      "spki",
      buffer(deBinario(A.toDer(spki).getBytes())),
      ALGORITMO_FIRMA,
      true,
      ["verify"],
    );
    if (modulo !== undefined) {
      const jwk = await crypto.subtle.exportKey("jwk", llave);
      if (jwk.n !== modulo) return false;
    }
    const infoDer = deBinario(A.toDer(info).getBytes());
    const bits = firma.value as string;
    if (bits[0] !== "\x00") return false;
    return crypto.subtle.verify(ALGORITMO_FIRMA, llave, buffer(deBinario(bits.slice(1))), buffer(infoDer));
  } catch {
    return false;
  }
}
