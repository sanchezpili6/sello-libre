// Medidor de fuerza de contraseña, sin dependencias. Es una estimación sencilla:
// cuenta la variedad de caracteres y descuenta palabras comunes, secuencias
// (1234, abcd, qwerty), repeticiones, años y datos de la persona.

export type Nivel = 0 | 1 | 2 | 3 | 4;
export type Fuerza = { nivel: Nivel; etiqueta: string; consejos: string[] };

export const ETIQUETAS = ["Muy débil", "Débil", "Regular", "Buena", "Muy buena"] as const;

const COMUNES = [
  "password", "contrasena", "qwerty", "admin", "administrador", "factura", "facturacion",
  "mexico", "sello", "digital", "clave", "empresa", "iloveyou", "teamo", "letmein",
  "welcome", "bienvenido", "hola", "amor", "secreto", "usuario", "contpaqi",
];
const FILAS_TECLADO = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890"];

function normalizar(s: string): string {
  return s.normalize("NFD").replace(/[̀-ͯ]/g, "").toLowerCase();
}

/** Largo del patrón que empieza en i (0 si no hay ninguno). */
function patronEn(s: string, i: number): number {
  let mejor = 0;
  for (const w of COMUNES) if (s.startsWith(w, i)) mejor = Math.max(mejor, w.length);

  for (const fila of FILAS_TECLADO) {
    let n = 0;
    while (i + n < s.length && fila.includes(s.slice(i, i + n + 1))) n++;
    if (n >= 4) mejor = Math.max(mejor, n);
  }

  // Secuencias ascendentes o descendentes (abc, 123, 987) de 3 o más.
  for (const paso of [1, -1]) {
    let n = 1;
    while (i + n < s.length && s.charCodeAt(i + n) - s.charCodeAt(i + n - 1) === paso && /[a-z0-9]/.test(s[i + n]!)) n++;
    if (n >= 3 && /[a-z0-9]/.test(s[i]!)) mejor = Math.max(mejor, n);
  }

  // Repeticiones (aaa, 111).
  let r = 1;
  while (i + r < s.length && s[i + r] === s[i]) r++;
  if (r >= 3) mejor = Math.max(mejor, r);

  // Años 19xx / 20xx.
  if (/^(19|20)\d\d/.test(s.slice(i))) mejor = Math.max(mejor, 4);

  return mejor;
}

export function medirFuerza(contrasena: string, contexto: string[] = []): Fuerza {
  const consejos: string[] = [];
  const s = normalizar(contrasena);

  const personal = contexto
    .map(normalizar)
    .map((t) => t.trim())
    .filter((t) => t.length >= 4)
    .some((t) => s.includes(t));
  if (personal) {
    return {
      nivel: 0,
      etiqueta: ETIQUETAS[0],
      consejos: ["No uses tu RFC, tu CURP ni tu nombre en la contraseña: es lo primero que alguien probaría."],
    };
  }

  if (contrasena.length < 8) {
    return { nivel: 0, etiqueta: ETIQUETAS[0], consejos: ["Usa al menos 8 caracteres (mejor 12 o más)."] };
  }

  // Recorre la contraseña: cada patrón cuenta como 1 "pieza" (2 si es palabra larga).
  let piezas = 0;
  let largoEfectivo = 0;
  let hayPatrones = false;
  for (let i = 0; i < s.length; ) {
    const p = patronEn(s, i);
    if (p > 0) {
      hayPatrones = true;
      piezas++;
      largoEfectivo += COMUNES.some((w) => s.startsWith(w, i) && w.length === p) ? 2 : 1;
      i += p;
    } else {
      piezas++;
      largoEfectivo++;
      i++;
    }
  }

  let alfabeto = 0;
  const clases = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^a-zA-Z0-9]/].filter((re) => re.test(contrasena)).length;
  if (/[a-z]/.test(contrasena)) alfabeto += 26;
  if (/[A-Z]/.test(contrasena)) alfabeto += 26;
  if (/[0-9]/.test(contrasena)) alfabeto += 10;
  if (/[^a-zA-Z0-9]/.test(contrasena)) alfabeto += 33;
  const bits = largoEfectivo * Math.log2(Math.max(alfabeto, 2));

  let nivel: Nivel;
  if (piezas <= 2) nivel = 0;
  else if (bits < 40) nivel = 1;
  else if (bits < 60) nivel = 2;
  else if (bits < 80) nivel = 3;
  else nivel = 4;

  if (nivel === 0) consejos.push("Es una palabra o secuencia muy común; alguien la adivinaría rápido.");
  if (hayPatrones && nivel > 0 && nivel < 4) consejos.push("Evita palabras comunes, secuencias (1234, abcd) y repeticiones.");
  if (contrasena.length < 12 && nivel < 4) consejos.push("Usa 12 caracteres o más.");
  if (clases < 3 && contrasena.length < 16 && nivel < 4) {
    consejos.push("Combina mayúsculas, minúsculas, números y símbolos, o usa una frase de varias palabras.");
  }

  return { nivel, etiqueta: ETIQUETAS[nivel], consejos };
}
