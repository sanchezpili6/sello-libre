// Abre la e.firma (.cer + .key + contraseña) para firmar el .sdg. Todo local.
// Certifica solo revisa que la contraseña abra la llave y que la llave corresponda al
// certificado; aquí además se revisa que sea e.firma (no un CSD) y que esté vigente,
// para avisar antes de que el SAT rechace la solicitud.

import { ALGORITMO_FIRMA } from "./llaves";
import { buffer } from "./bytes";
import { descifrarLlavePrivada } from "./pkcs8";
import { datosDelCertificado, leerCertificado, moduloDePkcs8, type Certificado, type DatosCertificado } from "./verificar";

export type Efirma = { certificado: Certificado; datos: DatosCertificado; llave: CryptoKey };

export class ErrorEfirma extends Error {
  constructor(
    readonly campo: "efirmaCer" | "efirmaKey" | "efirmaContrasena",
    mensaje: string,
  ) {
    super(mensaje);
    this.name = "ErrorEfirma";
  }
}

const fechaCorta = (f: Date) => f.toLocaleDateString("es-MX", { day: "numeric", month: "long", year: "numeric" });

export async function abrirEfirma(cer: Uint8Array, key: Uint8Array, contrasena: string, ahora = new Date()): Promise<Efirma> {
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
    return { certificado, datos, llave };
  } finally {
    pkcs8.fill(0);
  }
}
