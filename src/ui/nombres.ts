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
