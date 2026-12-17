// Nombre base de los archivos: CSD_<RFC>_<sucursal>, sin acentos ni símbolos,
// para que funcione en cualquier sistema y en el portal del SAT.

const MAX_SUCURSAL_EN_NOMBRE = 40;

export function nombreArchivo(rfc: string, sucursal: string): string {
  const limpio = sucursal
    .normalize("NFD")
    .replace(/[̀-ͯ]/g, "")
    .replace(/[^A-Za-z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "")
    .slice(0, MAX_SUCURSAL_EN_NOMBRE)
    .replace(/_+$/, "");
  const r = rfc.trim().toUpperCase();
  return limpio ? `CSD_${r}_${limpio}` : `CSD_${r}`;
}

// Lo que hace Certifica con la sucursal para nombrar la entrada del ZIP (mx.sat.gob.f.m.e):
// quita estos acentos, cambia "{}" y "[]" por "__" y los espacios por "_" (la Ñ se queda).
const ACENTOS: [RegExp, string][] = [
  [/[ÀÁÂÃÄÅ]/g, "A"],
  [/[àáâãäå]/g, "a"],
  [/[ÒÓÔÕÖØ]/g, "O"],
  [/[òóôõöø]/g, "o"],
  [/[ÌÍÎÏ]/g, "I"],
  [/[ìíîï]/g, "i"],
  [/[ÈÉÊË]/g, "E"],
  [/[èéêë]/g, "e"],
  [/[ÙÚÛÜ]/g, "U"],
  [/[ùúûü]/g, "u"],
  [/[Çç]/g, "c"], // sí, minúscula también para la Ç
];

/** Nombre del .req dentro del ZIP del .sdg, igual que Certifica: CSD_<sucursal>_<RFC>_<yyyyMMdd>_<HHmmss>s.req */
export function nombreEnZip(rfc: string, sucursal: string, fecha: Date): string {
  let s = sucursal.trim();
  for (const [re, letra] of ACENTOS) s = s.replace(re, letra);
  s = s.replaceAll("{}", "__").replaceAll("[]", "__").replaceAll(" ", "_");
  const d = (n: number) => String(n).padStart(2, "0");
  const dia = `${fecha.getFullYear()}${d(fecha.getMonth() + 1)}${d(fecha.getDate())}`;
  const hora = `${d(fecha.getHours())}${d(fecha.getMinutes())}${d(fecha.getSeconds())}`;
  return `CSD_${s}_${rfc.trim().toUpperCase()}_${dia}_${hora}s.req`;
}
