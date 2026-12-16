// Comprueba que un .cer (el certificado que entrega el SAT) corresponde a un .key.
// Todo local: compara el módulo RSA del certificado con el de la llave privada.

import forge from "node-forge";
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

function leerCertificado(bytes: Uint8Array): forge.pki.Certificate {
  const texto = aBinario(bytes);
  let der = texto;
  if (texto.includes("-----BEGIN CERTIFICATE-----")) {
    der = forge.pem.decode(texto)[0]?.body ?? "";
  } else if (texto.includes("-----BEGIN")) {
    throw new Error("Ese archivo no es un certificado (.cer).");
  }

  let asn1: forge.asn1.Asn1;
  try {
    asn1 = forge.asn1.fromDer(der, true);
  } catch {
    throw new Error("Ese archivo no es un certificado (.cer) o está dañado.");
  }
  const raiz = asn1.value as forge.asn1.Asn1[];
  // Pistas para los errores típicos: subir el .key o el .req donde va el .cer.
  const primero = raiz[0];
  const nieto = Array.isArray(primero?.value) ? (primero.value as forge.asn1.Asn1[])[0] : undefined;
  if (primero?.type === forge.asn1.Type.SEQUENCE && nieto?.tagClass === forge.asn1.Class.UNIVERSAL && nieto.type === forge.asn1.Type.INTEGER) {
    throw new Error("Ese archivo parece un .req (el requerimiento), no el .cer. El .cer lo descargas de CertiSAT Web.");
  }
  if (primero?.type === forge.asn1.Type.SEQUENCE && nieto?.type === forge.asn1.Type.OID) {
    throw new Error("Ese archivo parece un .key (la llave privada), no el .cer.");
  }
  try {
    return forge.pki.certificateFromAsn1(asn1);
  } catch {
    // forge no lee la versión de .req con atributos como certificado; si llega aquí, no es un .cer.
    throw new Error("Ese archivo no es un certificado (.cer) o usa un formato que no se reconoce.");
  }
}

function atributo(cert: forge.pki.Certificate, oid: string): string | undefined {
  const a = cert.subject.attributes.find((x) => x.type === oid);
  if (!a || typeof a.value !== "string") return undefined;
  // forge deja los UTF8String como bytes crudos al leer; los PrintableString son ASCII.
  if ((a.valueTagClass as number | undefined) === forge.asn1.Type.UTF8) {
    try {
      return forge.util.decodeUtf8(a.value);
    } catch {
      return a.value;
    }
  }
  return a.value;
}

function numeroCertificado(serialHex: string): string {
  const bytes = forge.util.hexToBytes(serialHex.length % 2 ? `0${serialHex}` : serialHex);
  return /^[0-9]+$/.test(bytes) ? bytes : serialHex.toUpperCase();
}

export async function verificarParCerKey(cer: Uint8Array, key: Uint8Array, contrasena: string): Promise<ResultadoVerificacion> {
  const cert = leerCertificado(cer);
  const pkcs8 = await descifrarLlavePrivada(key, contrasena);
  let privada: forge.pki.rsa.PrivateKey;
  try {
    privada = forge.pki.privateKeyFromAsn1(forge.asn1.fromDer(aBinario(pkcs8), true)) as forge.pki.rsa.PrivateKey;
  } finally {
    pkcs8.fill(0);
  }
  const publica = cert.publicKey as forge.pki.rsa.PublicKey;
  const coinciden = Boolean(publica.n) && publica.n.equals(privada.n) && publica.e.equals(privada.e);

  const uid = atributo(cert, "2.5.4.45");
  const serial = atributo(cert, "2.5.4.5");
  const ahora = new Date();
  const sucursal = atributo(cert, "2.5.4.11");
  return {
    coinciden,
    certificado: {
      rfc: uid?.split("/")[0]?.trim(),
      curp: serial?.split("/")[0]?.trim() || undefined,
      nombre: atributo(cert, "2.5.4.3") ?? atributo(cert, "2.5.4.10"),
      sucursal,
      numeroCertificado: numeroCertificado(cert.serialNumber),
      desde: cert.validity.notBefore,
      hasta: cert.validity.notAfter,
      vigente: cert.validity.notBefore <= ahora && ahora <= cert.validity.notAfter,
      esCSD: Boolean(sucursal),
    },
  };
}
