// Del formulario a los dos archivos. Sin DOM, para probarlo en Node.

import { crearRequerimiento } from "./crypto/csr";
import { abrirEfirma, ErrorEfirma } from "./crypto/efirma";
import { ensobretar } from "./crypto/sobre";
import { crearZip } from "./crypto/zip";
import { exportarPkcs8, generarLlaves } from "./crypto/llaves";
import { cifrarLlavePrivada, validarContrasena } from "./crypto/pkcs8";
import { validarCURP } from "./sat/curp";
import { validarRFC } from "./sat/rfc";
import { armarSubject, MAX_SUCURSAL } from "./sat/subject";
import { medirFuerza } from "./ui/fuerza";
import { nombreArchivo, nombreEnZip } from "./ui/nombres";

export type Solicitud = {
  tipo: "fisica" | "moral";
  rfc: string;
  curp: string;
  /** Solo cuenta para persona física; la moral siempre lleva representante. */
  conRepresentante: boolean;
  rfcRepresentante: string;
  curpRepresentante: string;
  nombre: string;
  sucursal: string;
  contrasena: string;
  confirmacion: string;
  /** e.firma de quien tramita: firma la solicitud (.sdg). Nunca sale del navegador. */
  efirmaCer: Uint8Array | null;
  efirmaKey: Uint8Array | null;
  efirmaContrasena: string;
};

export type Campo = Exclude<keyof Solicitud, "tipo" | "conRepresentante">;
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

export function usaRepresentante(s: Solicitud): boolean {
  return s.tipo === "moral" || s.conRepresentante;
}

export function validarSolicitud(s: Solicitud): Errores {
  const e: Errores = {};

  if (!s.rfc.trim()) e.rfc = "Escribe tu RFC.";
  else {
    const r = validarRFC(s.rfc);
    if (!r.ok) e.rfc = r.error;
    else if (r.tipo !== s.tipo) {
      e.rfc =
        r.tipo === "moral"
          ? "Ese RFC tiene 12 caracteres: es de persona moral. Cambia la opción de arriba."
          : "Ese RFC tiene 13 caracteres: es de persona física. Cambia la opción de arriba.";
    }
  }

  if (s.tipo === "fisica") {
    if (!s.curp.trim()) e.curp = "Escribe tu CURP.";
    else {
      const c = validarCURP(s.curp);
      if (!c.ok) e.curp = c.error;
    }
  }

  if (usaRepresentante(s)) {
    if (!s.rfcRepresentante.trim()) e.rfcRepresentante = "Escribe el RFC del representante legal.";
    else {
      const r = validarRFC(s.rfcRepresentante);
      if (!r.ok) e.rfcRepresentante = r.error;
      else if (r.tipo !== "fisica") e.rfcRepresentante = "El representante legal es una persona física: su RFC tiene 13 caracteres.";
    }
    if (!s.curpRepresentante.trim()) e.curpRepresentante = "Escribe la CURP del representante legal.";
    else {
      const c = validarCURP(s.curpRepresentante);
      if (!c.ok) e.curpRepresentante = c.error;
    }
  }

  const nombre = s.nombre.trim();
  if (!nombre) e.nombre = s.tipo === "moral" ? "Escribe la denominación o razón social." : "Escribe tu nombre.";
  else if (/[\x00-\x1f\x7f]/.test(nombre)) e.nombre = "El nombre tiene caracteres no válidos.";

  const sucursal = s.sucursal.trim();
  if (!sucursal) e.sucursal = "Escribe un nombre para la sucursal o unidad (por ejemplo, Matriz).";
  else if (sucursal.length > MAX_SUCURSAL) e.sucursal = `Máximo ${MAX_SUCURSAL} caracteres (llevas ${sucursal.length}).`;
  else if (/[\x00-\x1f\x7f]/.test(sucursal)) e.sucursal = "El nombre de la sucursal tiene caracteres no válidos.";

  if (!s.contrasena) e.contrasena = "Elige una contraseña para tu llave.";
  else {
    const v = validarContrasena(s.contrasena);
    if (!v.ok) e.contrasena = v.error;
    else {
      const f = medirFuerza(s.contrasena, contextoContrasena(s));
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
export function contextoContrasena(s: Pick<Solicitud, "rfc" | "curp" | "nombre" | "rfcRepresentante" | "curpRepresentante">) {
  return [s.rfc, s.curp, s.rfcRepresentante, s.curpRepresentante, ...s.nombre.split(/\s+/)];
}

export type ArchivosCSD = {
  key: Uint8Array;
  /** Lo que se sube a CertiSAT Web: el .req en un ZIP, firmado con la e.firma. */
  sdg: Uint8Array;
  /** El requerimiento suelto, solo para pruebas: Certifica tampoco lo guarda. */
  req: Uint8Array;
  nombreKey: string;
  nombreSdg: string;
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
  const rfc = s.rfc.trim().toUpperCase();
  const rfcEfirma = efirma.datos.rfc?.toUpperCase();
  const validos = [rfc, usaRepresentante(s) ? s.rfcRepresentante.trim().toUpperCase() : ""].filter(Boolean);
  if (!rfcEfirma || !validos.includes(rfcEfirma)) {
    throw new ErrorCampo(
      "efirmaCer",
      `Esa e.firma es del RFC ${rfcEfirma ?? "(sin RFC)"}, pero el sello es para ${rfc}. Usa la e.firma de quien tramita el CSD.`,
    );
  }

  const rep = usaRepresentante(s);
  const subject = armarSubject({
    rfc: s.rfc,
    curp: s.tipo === "fisica" ? s.curp : undefined,
    rfcRepresentante: rep ? s.rfcRepresentante : undefined,
    curpRepresentante: rep ? s.curpRepresentante : undefined,
    nombre: s.nombre,
    sucursal: s.sucursal,
  });

  const llaves = await generarLlaves();
  const pkcs8 = await exportarPkcs8(llaves);
  try {
    const key = await cifrarLlavePrivada(pkcs8, s.contrasena);
    const req = await crearRequerimiento(subject, llaves);
    const zip = await crearZip([{ nombre: nombreEnZip(rfc, s.sucursal, ahora), datos: req, fecha: ahora }]);
    const sdg = await ensobretar(zip, efirma.certificado, efirma.llave, { fecha: ahora });
    const base = nombreArchivo(s.rfc, s.sucursal);
    return { key, sdg, req, nombreKey: `${base}.key`, nombreSdg: `${base}.sdg` };
  } finally {
    pkcs8.fill(0); // la llave sin cifrar no se queda en memoria más de lo necesario
  }
}
