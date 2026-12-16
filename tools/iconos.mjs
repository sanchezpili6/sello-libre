// Genera los íconos PNG de la PWA sin dependencias (zlib de Node).
// Dibujo: fondo verde azulado a sangre (sirve como ícono "maskable") y un sello:
// anillo blanco con un punto al centro, dentro de la zona segura del 80 %.
//
// Uso: node tools/iconos.mjs   (escribe en public/)

import { writeFileSync } from "node:fs";
import { deflateSync } from "node:zlib";

const FONDO = [0x0b, 0x5d, 0x6b];
const TINTA = [0xff, 0xff, 0xff];

function crc32(buf) {
  let c = ~0;
  for (const b of buf) {
    c ^= b;
    for (let k = 0; k < 8; k++) c = (c >>> 1) ^ (0xedb88320 & -(c & 1));
  }
  return ~c >>> 0;
}

function trozo(tipo, datos) {
  const t = Buffer.from(tipo, "ascii");
  const largo = Buffer.alloc(4);
  largo.writeUInt32BE(datos.length);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(Buffer.concat([t, datos])));
  return Buffer.concat([largo, t, datos, crc]);
}

// Cobertura (0–1) de un píxel por una figura, con 4×4 submuestras para suavizar bordes.
function cobertura(x, y, dentro) {
  let n = 0;
  for (let i = 0; i < 4; i++) for (let j = 0; j < 4; j++) if (dentro(x + (i + 0.5) / 4, y + (j + 0.5) / 4)) n++;
  return n / 16;
}

function icono(tam) {
  const c = tam / 2;
  const rExt = tam * 0.3;
  const rInt = tam * 0.23;
  const rPunto = tam * 0.1;
  const figura = (x, y) => {
    const d = Math.hypot(x - c, y - c);
    return (d <= rExt && d >= rInt) || d <= rPunto;
  };
  const filas = [];
  for (let y = 0; y < tam; y++) {
    const fila = Buffer.alloc(1 + tam * 3); // filtro 0 + RGB
    for (let x = 0; x < tam; x++) {
      const a = cobertura(x, y, figura);
      for (let k = 0; k < 3; k++) fila[1 + x * 3 + k] = Math.round(FONDO[k] * (1 - a) + TINTA[k] * a);
    }
    filas.push(fila);
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(tam, 0);
  ihdr.writeUInt32BE(tam, 4);
  ihdr[8] = 8; // bits por canal
  ihdr[9] = 2; // RGB
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    trozo("IHDR", ihdr),
    trozo("IDAT", deflateSync(Buffer.concat(filas), { level: 9 })),
    trozo("IEND", Buffer.alloc(0)),
  ]);
}

const salida = new URL("../public/", import.meta.url);
for (const [nombre, tam] of [["icono-192.png", 192], ["icono-512.png", 512], ["apple-touch-icon.png", 180]]) {
  writeFileSync(new URL(nombre, salida), icono(tam));
  console.log(`public/${nombre}`);
}

const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
  <rect width="64" height="64" rx="14" fill="#0b5d6b"/>
  <circle cx="32" cy="32" r="16.6" fill="none" stroke="#fff" stroke-width="4.5"/>
  <circle cx="32" cy="32" r="6.4" fill="#fff"/>
</svg>
`;
writeFileSync(new URL("favicon.svg", salida), svg);
console.log("public/favicon.svg");
