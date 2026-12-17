// Del formulario a los dos archivos. Sin DOM, para probarlo en Node.
// Como en Certifica, el nombre, RFC y CURP del sello no se escriben: salen de la e.firma.

import { crearRequerimiento } from "./crypto/csr";
import { abrirEfirma, ErrorEfirma, type Titular } from "./crypto/efirma";
import { ensobretar } from "./crypto/sobre";
import { crearZip } from "./crypto/zip";
import { exportarPkcs8, generarLlaves } from "./crypto/llaves";
import { cifrarLlavePrivada, validarContrasena } from "./crypto/pkcs8";
import { armarSubject, MAX_SUCURSAL } from "./sat/subject";
import { medirFuerza } from "./ui/fuerza";
import { nombreArchivo, nombreEnZip } from "./ui/nombres";

export type Solicitud = {
  sucursal: string;
  contrasena: string;
  confirmacion: string;
  /** e.firma de quien tramita: da los datos del sello y firma la solicitud (.sdg). Nunca sale del navegador. */
  efirmaCer: Uint8Array | null;
  efirmaKey: Uint8Array | null;
  efirmaContrasena: string;
};

export type Campo = keyof Solicitud;
export type Errores = Partial<Record<Campo, string>>;

/** Error que corresponde a un campo del formulario, para mostrarlo junto a él. */
export class ErrorCampo extends Error {
  constructor(
    readonly campo: Campo,
    mensaje: string,
  ) {
    super(mensaje);
    this.name = "ErrorCampo";
  }
}

/** `titular`: los datos de la e.firma, si ya se leyó el .cer (para el medidor de contraseña). */
export function validarSolicitud(s: Solicitud, titular?: Titular): Errores {
  const e: Errores = {};

  const sucursal = s.sucursal.trim();
  if (!sucursal) e.sucursal = "Escribe un nombre para la sucursal o unidad (por ejemplo, Matriz).";
  else if (sucursal.length > MAX_SUCURSAL) e.sucursal = `Máximo ${MAX_SUCURSAL} caracteres (llevas ${sucursal.length}).`;
  else if (/[\x00-\x1f\x7f]/.test(sucursal)) e.sucursal = "El nombre de la sucursal tiene caracteres no válidos.";

  if (!s.contrasena) e.contrasena = "Elige una contraseña para tu llave.";
  else {
    const v = validarContrasena(s.contrasena);
    if (!v.ok) e.contrasena = v.error;
    else {
      const f = medirFuerza(s.contrasena, contextoContrasena(titular));
      // El porqué ya lo dice el medidor; aquí solo el error.
      if (f.nivel === 0) e.contrasena = "Esa contraseña es muy fácil de adivinar. Elige otra.";
      else if (s.efirmaContrasena && s.contrasena === s.efirmaContrasena) {
        e.contrasena = "Usa una contraseña distinta a la de tu e.firma.";
      } else if (s.contrasena !== s.confirmacion) e.confirmacion = "Las contraseñas no coinciden.";
    }
  }

  if (!s.efirmaCer?.length) e.efirmaCer = "Elige el certificado (.cer) de tu e.firma.";
  if (!s.efirmaKey?.length) e.efirmaKey = "Elige la llave (.key) de tu e.firma.";
  if (!s.efirmaContrasena) e.efirmaContrasena = "Escribe la contraseña de tu e.firma.";

  return e;
}

/** Datos de la persona que no deben aparecer en la contraseña. */
export function contextoContrasena(t?: Titular): string[] {
  if (!t) return [];
  return [t.rfc, t.curp, t.rfcRepresentante ?? "", t.curpRepresentante ?? "", ...t.nombre.split(/\s+/)].filter(Boolean);
}

export type ArchivosCSD = {
  key: Uint8Array;
  /** Lo que se sube a CertiSAT Web: el .req en un ZIP, firmado con la e.firma. */
  sdg: Uint8Array;
  /** El requerimiento suelto, solo para pruebas: Certifica tampoco lo guarda. */
  req: Uint8Array;
  nombreKey: string;
  nombreSdg: string;
  titular: Titular;
};

export async function generarCSD(s: Solicitud, ahora = new Date()): Promise<ArchivosCSD> {
  const errores = validarSolicitud(s);
  const primero = Object.entries(errores)[0];
  if (primero) throw new ErrorCampo(primero[0] as Campo, primero[1]);

  // Primero la e.firma: si algo falla, se avisa antes de generar nada.
  let efirma;
  try {
    efirma = await abrirEfirma(s.efirmaCer!, s.efirmaKey!, s.efirmaContrasena, ahora);
  } catch (e) {
    if (e instanceof ErrorEfirma) throw new ErrorCampo(e.campo, e.message);
    throw e;
  }
  const t = efirma.titular;
  const malaContrasena = validarSolicitud(s, t).contrasena;
  if (malaContrasena) throw new ErrorCampo("contrasena", malaContrasena);

  const subject = armarSubject({
    rfc: t.rfc,
    curp: t.curp || undefined,
    rfcRepresentante: t.rfcRepresentante,
    curpRepresentante: t.curpRepresentante,
    nombre: t.nombre,
    sucursal: s.sucursal,
  });

  const llaves = await generarLlaves();
  const pkcs8 = await exportarPkcs8(llaves);
  try {
    const key = await cifrarLlavePrivada(pkcs8, s.contrasena);
    const req = await crearRequerimiento(subject, llaves);
    const zip = await crearZip([{ nombre: nombreEnZip(t.rfc, s.sucursal, ahora), datos: req, fecha: ahora }]);
    const sdg = await ensobretar(zip, efirma.certificado, efirma.llave, { fecha: ahora });
    const base = nombreArchivo(t.rfc, s.sucursal);
    return { key, sdg, req, nombreKey: `${base}.key`, nombreSdg: `${base}.sdg`, titular: t };
  } finally {
    pkcs8.fill(0); // la llave sin cifrar no se queda en memoria más de lo necesario
  }
}
