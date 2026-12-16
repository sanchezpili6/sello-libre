// Del formulario a los dos archivos. Sin DOM, para probarlo en Node.

import { crearRequerimiento } from "./crypto/csr";
import { exportarPkcs8, generarLlaves } from "./crypto/llaves";
import { cifrarLlavePrivada, validarContrasena } from "./crypto/pkcs8";
import { validarCURP } from "./sat/curp";
import { validarRFC } from "./sat/rfc";
import { armarSubject, MAX_SUCURSAL } from "./sat/subject";
import { medirFuerza } from "./ui/fuerza";
import { nombreArchivo } from "./ui/nombres";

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
};

export type Campo = Exclude<keyof Solicitud, "tipo" | "conRepresentante">;
export type Errores = Partial<Record<Campo, string>>;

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
      else if (s.contrasena !== s.confirmacion) e.confirmacion = "Las contraseñas no coinciden.";
    }
  }

  return e;
}

/** Datos de la persona que no deben aparecer en la contraseña. */
export function contextoContrasena(s: Pick<Solicitud, "rfc" | "curp" | "nombre" | "rfcRepresentante" | "curpRepresentante">) {
  return [s.rfc, s.curp, s.rfcRepresentante, s.curpRepresentante, ...s.nombre.split(/\s+/)];
}

export type ArchivosCSD = { key: Uint8Array; req: Uint8Array; nombreKey: string; nombreReq: string };

export async function generarCSD(s: Solicitud): Promise<ArchivosCSD> {
  const errores = validarSolicitud(s);
  const primero = Object.values(errores)[0];
  if (primero) throw new Error(primero);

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
    const base = nombreArchivo(s.rfc, s.sucursal);
    return { key, req, nombreKey: `${base}.key`, nombreReq: `${base}.req` };
  } finally {
    pkcs8.fill(0); // la llave sin cifrar no se queda en memoria más de lo necesario
  }
}
