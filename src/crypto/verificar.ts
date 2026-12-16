// Comprueba que un .cer (el certificado que entrega el SAT) corresponde a un .key.
// Todo local: compara el módulo y el exponente RSA del certificado con los de la llave.
// Lee el ASN.1 directamente (sin forge.pki, que es pesado).

import forge from "./forge";
import { aBinario } from "./bytes";
import { descifrarLlavePrivada } from "./pkcs8";

export type DatosCertificado = {
  rfc?: string;
  curp?: string;
  nombre?: string;
  sucursal?: string;
  /** Número de certificado de 20 dígitos (el SAT lo guarda en ASCII en el número de serie). */
  numeroCertificado: string;
  desde: Date;
  hasta: Date;
  vigente: boolean;
  /** Los CSD llevan sucursal (OU); la e.firma no. */
  esCSD: boolean;
};

export type ResultadoVerificacion = { coinciden: boolean; certificado: DatosCertificado };

type Asn1 = import("node-forge").asn1.Asn1;
const A = forge.asn1;
const T = A.Type;
const U = A.Class.UNIVERSAL;

const NO_ES_CER = "Ese archivo no es un certificado (.cer) o está dañado.";

function parsear(binario: string): Asn1 {
  const fromDer = A.fromDer as unknown as (b: string, o: object) => Asn1;
  return fromDer(binario, { strict: true, decodeBitStrings: false, parseAllBytes: true });
}

function hijos(a: Asn1 | undefined, error = NO_ES_CER): Asn1[] {
  if (!a?.constructed || !Array.isArray(a.value)) throw new Error(error);
  return a.value as Asn1[];
}

function primitivo(a: Asn1 | undefined, error = NO_ES_CER): string {
  if (!a || a.constructed || typeof a.value !== "string") throw new Error(error);
  return a.value;
}

/** Entero ASN.1 sin ceros a la izquierda, para comparar. */
function entero(a: Asn1 | undefined, error?: string): string {
  return primitivo(a, error).replace(/^\x00+/, "");
}

function derDelCertificado(bytes: Uint8Array): string {
  const texto = aBinario(bytes);
  const pem = /-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/.exec(texto);
  if (pem) {
    try {
      return atob(pem[1]!.replace(/\s+/g, ""));
    } catch {
      throw new Error(NO_ES_CER);
    }
  }
  if (texto.includes("-----BEGIN")) throw new Error("Ese archivo no es un certificado (.cer).");
  return texto;
}

type Certificado = { serial: string; desde: Date; hasta: Date; subject: Map<string, string>; n: string; e: string };

function leerCertificado(bytes: Uint8Array): Certificado {
  let raiz: Asn1;
  try {
    raiz = parsear(derDelCertificado(bytes));
  } catch (e) {
    throw e instanceof Error && e.message.startsWith("Ese archivo") ? e : new Error(NO_ES_CER);
  }

  // Pistas para los errores típicos: subir el .req o el .key donde va el .cer.
  const primero = hijos(raiz)[0];
  const nieto = Array.isArray(primero?.value) ? (primero.value as Asn1[])[0] : undefined;
  if (primero?.type === T.SEQUENCE && nieto?.tagClass === U && nieto.type === T.INTEGER) {
    throw new Error("Ese archivo parece un .req (el requerimiento), no el .cer. El .cer lo descargas de CertiSAT Web.");
  }
  if (primero?.type === T.SEQUENCE && nieto?.type === T.OID) {
    throw new Error("Ese archivo parece un .key (la llave privada), no el .cer.");
  }

  // TBSCertificate: [0] versión (opcional), serial, firma, emisor, vigencia, sujeto, llave pública…
  const tbs = hijos(primero);
  const campos = tbs[0]?.tagClass === A.Class.CONTEXT_SPECIFIC ? tbs.slice(1) : tbs;
  const [serial, , , vigencia, sujeto, spki] = campos;

  const fecha = (a: Asn1 | undefined) => {
    const v = primitivo(a);
    if (a!.type === T.UTCTIME) return A.utcTimeToDate(v);
    if (a!.type === T.GENERALIZEDTIME) return A.generalizedTimeToDate(v);
    throw new Error(NO_ES_CER);
  };
  const [desde, hasta] = hijos(vigencia);

  const subject = new Map<string, string>();
  for (const rdn of hijos(sujeto)) {
    for (const atv of hijos(rdn)) {
      const [tipo, valor] = hijos(atv);
      const crudo = primitivo(valor);
      let texto = crudo;
      if (valor!.type === T.UTF8) {
        try {
          texto = forge.util.decodeUtf8(crudo);
        } catch {
          /* se deja como viene */
        }
      }
      subject.set(A.derToOid(primitivo(tipo)), texto);
    }
  }

  // SubjectPublicKeyInfo: { algoritmo, BIT STRING { RSAPublicKey { n, e } } }
  const bits = primitivo(hijos(spki)[1]);
  const [n, e] = hijos(parsear(bits.slice(1)), "El certificado no tiene una llave RSA.");

  return {
    serial: forge.util.bytesToHex(primitivo(serial)),
    desde: fecha(desde),
    hasta: fecha(hasta),
    subject,
    n: entero(n),
    e: entero(e),
  };
}

function numeroCertificado(serialHex: string): string {
  const bytes = forge.util.hexToBytes(serialHex);
  return /^[0-9]+$/.test(bytes) ? bytes : serialHex.replace(/^(00)+/, "").toUpperCase();
}

export async function verificarParCerKey(cer: Uint8Array, key: Uint8Array, contrasena: string): Promise<ResultadoVerificacion> {
  const cert = leerCertificado(cer);
  const pkcs8 = await descifrarLlavePrivada(key, contrasena);
  let n: string;
  let e: string;
  try {
    // PrivateKeyInfo { versión, algoritmo, OCTET STRING { RSAPrivateKey { 0, n, e, … } } }
    const rsa = hijos(parsear(primitivo(hijos(parsear(aBinario(pkcs8)))[2])));
    n = entero(rsa[1]);
    e = entero(rsa[2]);
  } finally {
    pkcs8.fill(0);
  }
  const coinciden = n === cert.n && e === cert.e;

  const uid = cert.subject.get("2.5.4.45");
  const serial = cert.subject.get("2.5.4.5");
  const sucursal = cert.subject.get("2.5.4.11");
  const ahora = new Date();
  return {
    coinciden,
    certificado: {
      rfc: uid?.split("/")[0]?.trim(),
      curp: serial?.split("/")[0]?.trim() || undefined,
      nombre: cert.subject.get("2.5.4.3") ?? cert.subject.get("2.5.4.10"),
      sucursal,
      numeroCertificado: numeroCertificado(cert.serial),
      desde: cert.desde,
      hasta: cert.hasta,
      vigente: cert.desde <= ahora && ahora <= cert.hasta,
      esCSD: Boolean(sucursal),
    },
  };
}

