// ZIP como el que escribe java.util.zip.ZipOutputStream en Certifica (docs/formato-sat.md,
// sección .sdg): entradas deflate, banderas 0x0808 (descriptor de datos + nombre UTF-8),
// tamaños y CRC después de los datos, sin campos extra ni comentarios.
// El deflate lo hace el navegador (CompressionStream "deflate-raw"), sin dependencias.

import { utf8 } from "./bytes";

export type EntradaZip = { nombre: string; datos: Uint8Array; fecha: Date };

const VERSION = 20;
const BANDERAS = 0x0808;
const DEFLATE = 8;

let tablaCrc: Uint32Array | undefined;
export function crc32(datos: Uint8Array): number {
  if (!tablaCrc) {
    tablaCrc = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
      let c = n;
      for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
      tablaCrc[n] = c >>> 0;
    }
  }
  let c = 0xffffffff;
  for (const b of datos) c = tablaCrc[(c ^ b) & 0xff]! ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

async function deflate(datos: Uint8Array): Promise<Uint8Array> {
  if (typeof CompressionStream === "undefined") {
    throw new Error("Tu navegador no puede comprimir archivos. Actualízalo para generar la solicitud.");
  }
  const flujo = new Blob([datos as BlobPart]).stream().pipeThrough(new CompressionStream("deflate-raw"));
  return new Uint8Array(await new Response(flujo).arrayBuffer());
}

/** Hora y fecha en formato DOS, en hora local, como java.util.zip. */
function fechaDos(f: Date): { hora: number; fecha: number } {
  const anio = Math.max(f.getFullYear(), 1980);
  return {
    hora: (f.getHours() << 11) | (f.getMinutes() << 5) | (f.getSeconds() >> 1),
    fecha: ((anio - 1980) << 9) | ((f.getMonth() + 1) << 5) | f.getDate(),
  };
}

class Escritor {
  private partes: Uint8Array[] = [];
  largo = 0;
  u16(v: number) {
    const b = new Uint8Array(2);
    new DataView(b.buffer).setUint16(0, v, true);
    return this.bytes(b);
  }
  u32(v: number) {
    const b = new Uint8Array(4);
    new DataView(b.buffer).setUint32(0, v >>> 0, true);
    return this.bytes(b);
  }
  bytes(b: Uint8Array) {
    this.partes.push(b);
    this.largo += b.length;
    return this;
  }
  unir(): Uint8Array {
    const r = new Uint8Array(this.largo);
    let o = 0;
    for (const p of this.partes) {
      r.set(p, o);
      o += p.length;
    }
    return r;
  }
}

export async function crearZip(entradas: EntradaZip[]): Promise<Uint8Array> {
  const z = new Escritor();
  const central = new Escritor();

  for (const e of entradas) {
    const nombre = utf8(e.nombre);
    const comprimido = await deflate(e.datos);
    const crc = crc32(e.datos);
    const { hora, fecha } = fechaDos(e.fecha);
    const desplazamiento = z.largo;

    // Encabezado local: CRC y tamaños en cero (van en el descriptor de datos).
    z.u32(0x04034b50).u16(VERSION).u16(BANDERAS).u16(DEFLATE).u16(hora).u16(fecha);
    z.u32(0).u32(0).u32(0).u16(nombre.length).u16(0).bytes(nombre);
    z.bytes(comprimido);
    z.u32(0x08074b50).u32(crc).u32(comprimido.length).u32(e.datos.length);

    central.u32(0x02014b50).u16(VERSION).u16(VERSION).u16(BANDERAS).u16(DEFLATE).u16(hora).u16(fecha);
    central.u32(crc).u32(comprimido.length).u32(e.datos.length);
    central.u16(nombre.length).u16(0).u16(0).u16(0).u16(0).u32(0).u32(desplazamiento).bytes(nombre);
  }

  const inicioCentral = z.largo;
  const directorio = central.unir();
  z.bytes(directorio);
  z.u32(0x06054b50).u16(0).u16(0).u16(entradas.length).u16(entradas.length);
  z.u32(directorio.length).u32(inicioCentral).u16(0);
  return z.unir();
}
