// Validación de la CURP: formato, fecha, entidad y dígito verificador.

import { fechaValida } from "./rfc";

export type ResultadoCURP = { ok: true; curp: string } | { ok: false; error: string };

const FORMATO = /^[A-Z][AEIOUX][A-Z]{2}(\d{2})(\d{2})(\d{2})[HMX]([A-Z]{2})[B-DF-HJ-NP-TV-Z]{3}[A-Z\d]\d$/;

const ENTIDADES = new Set([
  "AS", "BC", "BS", "CC", "CL", "CM", "CS", "CH", "DF", "DG", "GT", "GR", "HG", "JC", "MC", "MN", "MS",
  "NT", "NL", "OC", "PL", "QT", "QR", "SP", "SL", "SR", "TC", "TS", "TL", "VZ", "YN", "ZS", "NE",
]);

const VALORES = "0123456789ABCDEFGHIJKLMNÑOPQRSTUVWXYZ";

export function validarCURP(entrada: string): ResultadoCURP {
  const curp = entrada.trim().toUpperCase();
  const m = FORMATO.exec(curp);
  if (!m) return { ok: false, error: "La CURP debe tener 18 caracteres, por ejemplo GOMA800101HDFRRN09." };
  const [, aa, mm, dd, entidad] = m as unknown as [string, string, string, string, string];
  if (!fechaValida(aa, mm, dd)) return { ok: false, error: `La fecha de nacimiento de la CURP (${aa}${mm}${dd}) no existe.` };
  if (!ENTIDADES.has(entidad)) return { ok: false, error: `La entidad de nacimiento "${entidad}" no existe.` };

  let suma = 0;
  for (let i = 0; i < 17; i++) suma += VALORES.indexOf(curp[i]!) * (18 - i);
  const dv = (10 - (suma % 10)) % 10;
  if (String(dv) !== curp[17]) {
    return { ok: false, error: "La CURP no es válida: el último dígito (verificador) no coincide. Revisa que esté bien escrita." };
  }
  return { ok: true, curp };
}
