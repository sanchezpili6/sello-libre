// Datos del subject del .req, armados igual que la pantalla de Certifica.
// Ver docs/formato-sat.md, sección ".req".

import { base64, latin1 } from "../crypto/bytes";

export type DatosCSD = {
  rfc: string;
  /** CURP del contribuyente; obligatoria para persona física. */
  curp?: string;
  /** Representante legal: opcional para persona física, obligatorio para persona moral. */
  rfcRepresentante?: string;
  curpRepresentante?: string;
  /** Nombre, denominación o razón social. */
  nombre: string;
  /** Nombre de la sucursal o unidad (máximo 64 caracteres). */
  sucursal: string;
};

export type SubjectSAT = {
  /** x500UniqueIdentifier (2.5.4.45), PrintableString. */
  uniqueIdentifier: string;
  /** serialNumber (2.5.4.5), PrintableString. */
  serialNumber: string;
  /** CN para persona física (RFC de 13), O para persona moral (RFC de 12). */
  atributoNombre: "CN" | "O";
  nombre: string;
  /** OU. */
  sucursal: string;
};

export const MAX_SUCURSAL = 64;

/**
 * Supone RFC y CURP ya validados (validarRFC / validarCURP); aquí solo se arman.
 */
export function armarSubject(d: DatosCSD): SubjectSAT {
  const rfc = d.rfc.trim().toUpperCase();
  const curp = d.curp?.trim().toUpperCase() ?? "";
  const rfcRL = d.rfcRepresentante?.trim().toUpperCase() ?? "";
  const curpRL = d.curpRepresentante?.trim().toUpperCase() ?? "";
  const moral = rfc.length === 12;
  const nombre = d.nombre.trim();
  const sucursal = d.sucursal.trim();

  if (!nombre) throw new Error("Falta el nombre, denominación o razón social.");
  if (!sucursal) throw new Error("Falta el nombre de la sucursal o unidad.");
  if (sucursal.length > MAX_SUCURSAL) {
    throw new Error(`El nombre de la sucursal o unidad puede tener máximo ${MAX_SUCURSAL} caracteres.`);
  }
  if (moral && (!rfcRL || !curpRL)) {
    throw new Error("Para persona moral se necesitan el RFC y la CURP del representante legal.");
  }
  if (!moral && !curp) throw new Error("Falta la CURP.");
  if (Boolean(rfcRL) !== Boolean(curpRL)) {
    throw new Error("Del representante legal se necesitan tanto el RFC como la CURP.");
  }

  let uniqueIdentifier: string;
  let serialNumber: string;
  if (rfcRL) {
    uniqueIdentifier = `${rfc} / ${rfcRL}`;
    serialNumber = moral ? ` / ${curpRL}` : `${curp} / ${curpRL}`;
  } else {
    uniqueIdentifier = rfc;
    serialNumber = curp;
  }

  return { uniqueIdentifier, serialNumber, atributoNombre: moral ? "O" : "CN", nombre, sucursal };
}

/**
 * Valor del atributo challengePassword que pone Certifica:
 * base64(SHA1(U + base64(SHA1(U + U)))), con U = x500UniqueIdentifier.
 * No tiene nada que ver con la contraseña de la llave.
 */
export async function challengePassword(uniqueIdentifier: string): Promise<string> {
  const h = async (s: string) =>
    base64(new Uint8Array(await crypto.subtle.digest("SHA-1", latin1(s).slice())));
  const u = uniqueIdentifier;
  return h(u + (await h(u + u)));
}
