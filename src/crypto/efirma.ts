// Abre la e.firma (.cer + .key + contraseña) para firmar el .sdg. Todo local.
// Certifica solo revisa que la contraseña abra la llave y que la llave corresponda al
// certificado; aquí además se revisa que sea e.firma (no un CSD) y que esté vigente,
// para avisar antes de que el SAT rechace la solicitud.

import { ALGORITMO_FIRMA } from "./llaves";
import { buffer } from "./bytes";
import { descifrarLlavePrivada } from "./pkcs8";
import { datosDelCertificado, leerCertificado, moduloDePkcs8, type Certificado, type DatosCertificado } from "./verificar";

/**
 * Quién tramita, tal como lo dice su e.firma. Certifica no deja escribir estos datos: los
 * copia del certificado de la e.firma, y CertiSAT rechaza el .sdg si el .req no coincide
 * («Requerimiento de Sellos generado con datos diferentes del certificado que lo ensobreta»).
 */
export type Titular = {
  tipo: "fisica" | "moral";
  /** CN del certificado, tal cual (Certifica usa el CN también para persona moral). */
  nombre: string;
  rfc: string;
  /** Vacía en persona moral. */
  curp: string;
  /** Solo si la e.firma trae representante (siempre en persona moral). */
  rfcRepresentante?: string;
  curpRepresentante?: string;
};

export type Efirma = { certificado: Certificado; datos: DatosCertificado; titular: Titular; llave: CryptoKey };

export class ErrorEfirma extends Error {
  constructor(
    readonly campo: "efirmaCer" | "efirmaKey" | "efirmaContrasena",
    mensaje: string,
  ) {
    super(mensaje);
    this.name = "ErrorEfirma";
  }
}

/** Parte un valor "A / B" del SAT en la primera "/", como mx.sat.gob.f.e de Certifica. */
function partir(valor: string): [string, string] {
  const i = valor.indexOf("/");
  return i < 0 ? [valor, ""] : [valor.slice(0, i), valor.slice(i + 1)];
}

/** Los datos del sello, sacados del certificado de la e.firma con las reglas de Certifica. */
export function titularDeEfirma(certificado: Certificado): Titular {
  const nombre = (certificado.subject.get("2.5.4.3") ?? "").trim();
  const [rfcCrudo, rfcRepCrudo] = partir(certificado.subject.get("2.5.4.45") ?? "");
  const [curpCruda, curpRepCruda] = partir(certificado.subject.get("2.5.4.5") ?? "");
  const rfc = rfcCrudo.trim();
  const rfcRepresentante = rfcRepCrudo.trim();
  const sinEspacios = (x: string) => x.replace(/\s+/g, "");

  if (!rfc || !nombre) {
    throw new ErrorEfirma("efirmaCer", "Ese certificado no trae RFC o nombre: no parece una e.firma del SAT.");
  }
  const tipo = rfc.length === 12 ? "moral" : "fisica";
  const titular: Titular = { tipo, nombre, rfc, curp: sinEspacios(curpCruda) };
  if (rfcRepresentante) {
    titular.rfcRepresentante = rfcRepresentante;
    titular.curpRepresentante = sinEspacios(curpRepCruda);
  }
  if (tipo === "fisica" && !titular.curp) {
    throw new ErrorEfirma("efirmaCer", "Ese certificado no trae CURP: no parece una e.firma del SAT.");
  }
  if (tipo === "moral" && (!titular.rfcRepresentante || !titular.curpRepresentante)) {
    throw new ErrorEfirma("efirmaCer", "Esa e.firma de persona moral no trae los datos del representante legal.");
  }
  return titular;
}

/**
 * Lee el .cer de la e.firma y revisa lo que se puede revisar sin la contraseña: que sea
 * un certificado, que no sea un CSD, que esté vigente y que traiga los datos del sello.
 */
export function leerEfirmaCer(cer: Uint8Array, ahora = new Date()): { certificado: Certificado; datos: DatosCertificado; titular: Titular } {
  let certificado: Certificado;
  try {
    certificado = leerCertificado(cer);
  } catch (e) {
    throw new ErrorEfirma("efirmaCer", e instanceof Error ? e.message : String(e));
  }
  const datos = datosDelCertificado(certificado);
  if (datos.esCSD) {
    throw new ErrorEfirma(
      "efirmaCer",
      "Ese certificado es un sello digital (CSD), no tu e.firma. Usa el .cer de tu e.firma (antes FIEL).",
    );
  }
  if (ahora > certificado.hasta) {
    throw new ErrorEfirma("efirmaCer", `Tu e.firma venció el ${fechaCorta(certificado.hasta)}. Renuévala antes de tramitar el CSD.`);
  }
  if (ahora < certificado.desde) {
    throw new ErrorEfirma("efirmaCer", `Tu e.firma es válida a partir del ${fechaCorta(certificado.desde)}.`);
  }
  return { certificado, datos, titular: titularDeEfirma(certificado) };
}

const fechaCorta = (f: Date) => f.toLocaleDateString("es-MX", { day: "numeric", month: "long", year: "numeric" });

export async function abrirEfirma(cer: Uint8Array, key: Uint8Array, contrasena: string, ahora = new Date()): Promise<Efirma> {
  const { certificado, datos, titular } = leerEfirmaCer(cer, ahora);

  let pkcs8: Uint8Array;
  try {
    pkcs8 = await descifrarLlavePrivada(key, contrasena);
  } catch (e) {
    const mensaje = e instanceof Error ? e.message : String(e);
    if (e instanceof Error && e.name === "ContrasenaIncorrecta") {
      throw new ErrorEfirma("efirmaContrasena", "La contraseña no abre la llave de tu e.firma.");
    }
    throw new ErrorEfirma("efirmaKey", mensaje);
  }

  try {
    const { n, e } = moduloDePkcs8(pkcs8);
    if (n !== certificado.n || e !== certificado.e) {
      throw new ErrorEfirma("efirmaKey", "La llave (.key) no corresponde a ese certificado (.cer). Elige los dos archivos de tu e.firma.");
    }
    // No extraíble: solo sirve para firmar este sobre y no se puede volver a sacar.
    const llave = await crypto.subtle.importKey("pkcs8", buffer(pkcs8), ALGORITMO_FIRMA, false, ["sign"]);
    return { certificado, datos, titular, llave };
  } finally {
    pkcs8.fill(0);
  }
}
