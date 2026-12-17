// Lectores mínimos de .sdg y ZIP para las pruebas (independientes de src/).

import forge from "node-forge";
import { expect } from "vitest";
import { deBinario } from "../src/crypto/bytes";
import { parsear } from "./forma-asn1";

/** El ZIP que va dentro de un .sdg (forge junta los fragmentos del OCTET STRING). */
export function zipDe(sdg: Uint8Array): Uint8Array {
  const raiz = parsear(sdg);
  const signedData = (raiz.value as forge.asn1.Asn1[])[1]!.value as forge.asn1.Asn1[];
  const encap = (signedData[0]!.value as forge.asn1.Asn1[])[2]!.value as forge.asn1.Asn1[];
  const octetos = (encap[1]!.value as forge.asn1.Asn1[])[0]!;
  const partes = Array.isArray(octetos.value) ? (octetos.value as forge.asn1.Asn1[]).map((p) => p.value as string) : [octetos.value as string];
  return deBinario(partes.join(""));
}

export type EntradaLeida = { version: number; banderas: number; metodo: number; nombre: string; datos: Uint8Array; crc: number };

/** Lector mínimo de ZIP para las pruebas: encabezado local + descriptor + directorio central. */
export async function leerZip(zip: Uint8Array): Promise<{ entradas: EntradaLeida[]; central: number[] }> {
  const v = new DataView(zip.buffer, zip.byteOffset, zip.byteLength);
  const finCentral = zip.length - 22;
  expect(v.getUint32(finCentral, true)).toBe(0x06054b50);
  const n = v.getUint16(finCentral + 10, true);
  let c = v.getUint32(finCentral + 16, true);
  const entradas: EntradaLeida[] = [];
  const central: number[] = [];
  for (let k = 0; k < n; k++) {
    expect(v.getUint32(c, true)).toBe(0x02014b50);
    central.push(v.getUint16(c + 4, true), v.getUint16(c + 6, true), v.getUint16(c + 8, true), v.getUint16(c + 10, true));
    const crc = v.getUint32(c + 16, true);
    const comprimido = v.getUint32(c + 20, true);
    const largoNombre = v.getUint16(c + 28, true);
    const local = v.getUint32(c + 42, true);
    c += 46 + largoNombre + v.getUint16(c + 30, true) + v.getUint16(c + 32, true);

    expect(v.getUint32(local, true)).toBe(0x04034b50);
    const ln = v.getUint16(local + 26, true);
    const extra = v.getUint16(local + 28, true);
    const nombre = new TextDecoder().decode(zip.subarray(local + 30, local + 30 + ln));
    const inicio = local + 30 + ln + extra;
    const flujo = new Blob([zip.subarray(inicio, inicio + comprimido) as BlobPart]).stream().pipeThrough(new DecompressionStream("deflate-raw"));
    const datos = new Uint8Array(await new Response(flujo).arrayBuffer());
    expect(v.getUint32(inicio + comprimido, true)).toBe(0x08074b50); // descriptor de datos
    entradas.push({ version: v.getUint16(local + 4, true), banderas: v.getUint16(local + 6, true), metodo: v.getUint16(local + 8, true), nombre, datos, crc });
  }
  return { entradas, central };
}

