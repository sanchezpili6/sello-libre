// .key: PKCS#8 EncryptedPrivateKeyInfo en DER, con la estructura que usa Certifica:
// PBES2 + PBKDF2-HMAC-SHA1 (2048 iteraciones, sal de 8 bytes) + DES-EDE3-CBC.
// A diferencia de Certifica, la sal y el IV son aleatorios. Ver docs/formato-sat.md.
//
// PBKDF2 con WebCrypto; 3DES y ASN.1 con node-forge (WebCrypto no tiene 3DES).

import forge from "node-forge";
import { aBinario, buffer, deBinario, latin1, utf8 } from "./bytes";

const OID = {
  pbes2: "1.2.840.113549.1.5.13",
  pbkdf2: "1.2.840.113549.1.5.12",
  hmacWithSHA1: "1.2.840.113549.2.7",
  hmacWithSHA256: "1.2.840.113549.2.9",
  desEde3Cbc: "1.2.840.113549.3.7",
  aes128Cbc: "2.16.840.1.101.3.4.1.2",
  aes256Cbc: "2.16.840.1.101.3.4.1.42",
};

export const ITERACIONES = 2048;
const LARGO_SAL = 8;
const LARGO_IV_3DES = 8;
const LARGO_LLAVE_3DES = 24;

export const CONTRASENA_MIN = 8;
export const CONTRASENA_MAX = 256;

/**
 * Solo ASCII imprimible: Certifica convierte la contraseña a bytes con el charset del
 * sistema, así que con acentos o ñ la misma llave abre en una computadora y no en otra.
 */
export function validarContrasena(c: string): { ok: true } | { ok: false; error: string } {
  if (c.length < CONTRASENA_MIN || c.length > CONTRASENA_MAX) {
    return { ok: false, error: `La contraseña debe tener entre ${CONTRASENA_MIN} y ${CONTRASENA_MAX} caracteres.` };
  }
  if (!/^[\x20-\x7e]+$/.test(c)) {
    return {
      ok: false,
      error: "Usa solo letras sin acento, números, espacios y símbolos comunes. Sin ñ ni acentos: otros programas los leen distinto y la llave podría no abrir.",
    };
  }
  return { ok: true };
}

const A = forge.asn1;
const U = A.Class.UNIVERSAL;
const T = A.Type;

const seq = (...v: forge.asn1.Asn1[]) => A.create(U, T.SEQUENCE, true, v);
const oid = (o: string) => A.create(U, T.OID, false, A.oidToDer(o).getBytes());
const octetos = (b: Uint8Array) => A.create(U, T.OCTETSTRING, false, aBinario(b));
const entero = (n: number) => A.create(U, T.INTEGER, false, A.integerToDer(n).getBytes());

async function pbkdf2(contrasena: Uint8Array, sal: Uint8Array, iteraciones: number, bytes: number, hash: string) {
  const base = await crypto.subtle.importKey("raw", buffer(contrasena), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: buffer(sal), iterations: iteraciones, hash },
    base,
    bytes * 8,
  );
  return new Uint8Array(bits);
}

export type OpcionesCifrado = { sal?: Uint8Array; iv?: Uint8Array };

export async function cifrarLlavePrivada(
  pkcs8: Uint8Array,
  contrasena: string,
  opciones: OpcionesCifrado = {},
): Promise<Uint8Array> {
  const v = validarContrasena(contrasena);
  if (!v.ok) throw new Error(v.error);

  const sal = opciones.sal ?? crypto.getRandomValues(new Uint8Array(LARGO_SAL));
  const iv = opciones.iv ?? crypto.getRandomValues(new Uint8Array(LARGO_IV_3DES));
  const llave = await pbkdf2(latin1(contrasena), sal, ITERACIONES, LARGO_LLAVE_3DES, "SHA-1");

  const cifrador = forge.cipher.createCipher("3DES-CBC", forge.util.createBuffer(aBinario(llave)));
  cifrador.start({ iv: forge.util.createBuffer(aBinario(iv)) });
  cifrador.update(forge.util.createBuffer(aBinario(pkcs8)));
  if (!cifrador.finish()) throw new Error("No se pudo cifrar la llave.");
  const cifrado = deBinario(cifrador.output.getBytes());

  const der = seq(
    seq(
      oid(OID.pbes2),
      seq(
        seq(oid(OID.pbkdf2), seq(octetos(sal), entero(ITERACIONES))),
        seq(oid(OID.desEde3Cbc), octetos(iv)),
      ),
    ),
    octetos(cifrado),
  );
  return deBinario(A.toDer(der).getBytes());
}

export class ContrasenaIncorrecta extends Error {
  constructor() {
    super("La contraseña no es correcta para este archivo .key.");
    this.name = "ContrasenaIncorrecta";
  }
}

/**
 * Descifra un .key con PBES2 (PBKDF2 con HMAC-SHA1 o SHA-256; 3DES o AES-CBC).
 * Sirve para las llaves de Certifica, las nuestras y las de OpenSSL.
 */
export async function descifrarLlavePrivada(der: Uint8Array, contrasena: string): Promise<Uint8Array> {
  const p = leerPbes2(der);

  // Certifica usa el charset del sistema: probar UTF-8 y, si es distinto, Latin-1 (Windows).
  const candidatas = [utf8(contrasena)];
  if (/[^\x00-\x7f]/.test(contrasena) && /^[\x00-\xff]*$/.test(contrasena)) candidatas.push(latin1(contrasena));

  for (const c of candidatas) {
    const llave = await pbkdf2(c, p.sal, p.iteraciones, p.largoLlave, p.hash);
    const claro = descifrar(p, llave);
    if (claro && esPrivateKeyInfo(claro)) return claro;
  }
  throw new ContrasenaIncorrecta();
}

type ParametrosPbes2 = {
  sal: Uint8Array;
  iteraciones: number;
  hash: "SHA-1" | "SHA-256";
  cifrador: "3DES-CBC" | "AES-CBC";
  largoLlave: number;
  iv: Uint8Array;
  cifrado: Uint8Array;
};

function noEsKey(): never {
  throw new Error("El archivo no parece un .key cifrado (PKCS#8 con contraseña).");
}

function leerPbes2(der: Uint8Array): ParametrosPbes2 {
  let raiz: forge.asn1.Asn1;
  try {
    raiz = A.fromDer(aBinario(der), true);
  } catch {
    noEsKey();
  }
  const [alg, datos] = hijos(raiz);
  const [algOid, algParams] = hijos(alg);
  if (leerOid(algOid) !== OID.pbes2) {
    throw new Error("Este .key usa un cifrado antiguo que no se reconoce (se esperaba PBES2).");
  }
  const [kdf, esquema] = hijos(algParams);
  const [kdfOid, kdfParams] = hijos(kdf);
  if (leerOid(kdfOid) !== OID.pbkdf2) noEsKey();
  const kp = hijos(kdfParams);
  const sal = deBinario(valor(kp[0]));
  const iteraciones = A.derToInteger(valor(kp[1]));
  let hash: ParametrosPbes2["hash"] = "SHA-1";
  for (const extra of kp.slice(2)) {
    // keyLength (INTEGER) opcional, luego prf (AlgorithmIdentifier) opcional.
    if (extra?.type === T.SEQUENCE) {
      const prf = leerOid(hijos(extra)[0]);
      if (prf === OID.hmacWithSHA256) hash = "SHA-256";
      else if (prf !== OID.hmacWithSHA1) throw new Error("Este .key usa una función de derivación no soportada.");
    }
  }
  const [esqOid, esqIv] = hijos(esquema);
  const cif = leerOid(esqOid);
  const iv = deBinario(valor(esqIv));
  const cifrado = deBinario(valor(datos));
  if (cif === OID.desEde3Cbc) return { sal, iteraciones, hash, cifrador: "3DES-CBC", largoLlave: 24, iv, cifrado };
  if (cif === OID.aes128Cbc) return { sal, iteraciones, hash, cifrador: "AES-CBC", largoLlave: 16, iv, cifrado };
  if (cif === OID.aes256Cbc) return { sal, iteraciones, hash, cifrador: "AES-CBC", largoLlave: 32, iv, cifrado };
  throw new Error("Este .key usa un cifrador no soportado.");
}

function descifrar(p: ParametrosPbes2, llave: Uint8Array): Uint8Array | null {
  const d = forge.cipher.createDecipher(p.cifrador, forge.util.createBuffer(aBinario(llave)));
  d.start({ iv: forge.util.createBuffer(aBinario(p.iv)) });
  d.update(forge.util.createBuffer(aBinario(p.cifrado)));
  return d.finish() ? deBinario(d.output.getBytes()) : null; // false: relleno inválido
}

function esPrivateKeyInfo(der: Uint8Array): boolean {
  try {
    const [version, alg] = hijos(A.fromDer(aBinario(der), true));
    return valor(version) === "\x00" && hijos(alg).length >= 1;
  } catch {
    return false;
  }
}

function hijos(a: forge.asn1.Asn1 | undefined): forge.asn1.Asn1[] {
  if (!a || !a.constructed || !Array.isArray(a.value)) noEsKey();
  return a.value as forge.asn1.Asn1[];
}

function valor(a: forge.asn1.Asn1 | undefined): string {
  if (!a || a.constructed || typeof a.value !== "string") noEsKey();
  return a.value as string;
}

function leerOid(a: forge.asn1.Asn1 | undefined): string {
  if (!a || a.type !== T.OID) noEsKey();
  return A.derToOid(valor(a));
}
