// Conversiones entre Uint8Array y las "cadenas binarias" que usa node-forge
// (un carácter por byte, código 0–255).

export function aBinario(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return s;
}

export function deBinario(s: string): Uint8Array {
  const bytes = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c > 0xff) throw new Error("Cadena binaria con un carácter fuera de 0–255");
    bytes[i] = c;
  }
  return bytes;
}

/**
 * Texto a bytes Latin-1 (ISO-8859-1). Para cadenas ASCII es igual que UTF-8.
 * Certifica convierte a bytes con el charset del sistema; en Windows (Cp1252) coincide con
 * Latin-1 en todas las letras que pueden aparecer en un RFC (incluidas Ñ y &).
 */
export function latin1(texto: string): Uint8Array {
  const bytes = new Uint8Array(texto.length);
  for (let i = 0; i < texto.length; i++) {
    const c = texto.charCodeAt(i);
    if (c > 0xff) throw new Error(`Carácter no representable en Latin-1: ${texto[i]}`);
    bytes[i] = c;
  }
  return bytes;
}

export function utf8(texto: string): Uint8Array {
  return new TextEncoder().encode(texto);
}

/** Copia a un ArrayBuffer propio (WebCrypto no acepta vistas sobre SharedArrayBuffer). */
export function buffer(bytes: Uint8Array): ArrayBuffer {
  return bytes.slice().buffer as ArrayBuffer;
}

export function base64(bytes: Uint8Array): string {
  return btoa(aBinario(bytes));
}
