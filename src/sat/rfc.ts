// Validación del RFC: formato, fecha y dígito verificador.

export type ResultadoRFC =
  | { ok: true; tipo: "fisica" | "moral"; rfc: string }
  | { ok: false; error: string };

const FORMATO = /^([A-ZÑ&]{3,4})(\d{2})(\d{2})(\d{2})([A-Z\d]{2})([A\d])$/;

// Valor de cada carácter para el dígito verificador.
const VALORES = "0123456789ABCDEFGHIJKLMN&OPQRSTUVWXYZ Ñ";

export function validarRFC(entrada: string): ResultadoRFC {
  const rfc = entrada.trim().toUpperCase();
  const m = FORMATO.exec(rfc);
  if (!m) {
    return {
      ok: false,
      error: "El RFC debe tener 13 caracteres (persona física) o 12 (persona moral), por ejemplo GOMA800101AB1.",
    };
  }
  if (rfc === "XAXX010101000" || rfc === "XEXX010101000") {
    return { ok: false, error: "Ese es un RFC genérico (público en general o extranjeros); no sirve para tramitar un CSD." };
  }
  const [, letras, aa, mm, dd] = m as unknown as [string, string, string, string, string];
  if (!fechaValida(aa, mm, dd)) {
    return { ok: false, error: `La fecha del RFC (${aa}${mm}${dd}, AAMMDD) no existe.` };
  }
  if (digitoVerificador(rfc) !== rfc.at(-1)) {
    return { ok: false, error: "El RFC no es válido: el último carácter (dígito verificador) no coincide. Revisa que esté bien escrito." };
  }
  return { ok: true, tipo: letras.length === 4 ? "fisica" : "moral", rfc };
}

function digitoVerificador(rfc: string): string {
  const base = rfc.slice(0, -1).padStart(12, " ");
  let suma = 0;
  for (let i = 0; i < 12; i++) suma += VALORES.indexOf(base[i]!) * (13 - i);
  const dv = 11 - (suma % 11);
  return dv === 11 ? "0" : dv === 10 ? "A" : String(dv);
}

/** AAMMDD válido en algún siglo (el RFC no dice si es 19xx o 20xx). */
export function fechaValida(aa: string, mm: string, dd: string): boolean {
  const mes = Number(mm);
  const dia = Number(dd);
  if (mes < 1 || mes > 12 || dia < 1) return false;
  // 2000 es bisiesto, así que con un año 20AA y AA=00 el 29 de febrero vale.
  const anio = 2000 + Number(aa);
  return dia <= new Date(Date.UTC(anio, mes, 0)).getUTCDate();
}
