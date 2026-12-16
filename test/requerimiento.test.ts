import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { generarLlaves } from "../src/crypto/llaves";
import { crearRequerimiento, verificarRequerimiento } from "../src/crypto/csr";
import { descifrarLlavePrivada } from "../src/crypto/pkcs8";
import { armarSubject, type DatosCSD } from "../src/sat/subject";
import { forma } from "./forma-asn1";

const fixture = (nombre: string) => new Uint8Array(readFileSync(new URL(`fixtures/${nombre}`, import.meta.url)));

// Los mismos datos con los que se generaron las referencias (test/fixtures/README.md).
const CASOS: Record<string, DatosCSD> = {
  fisica: { rfc: "CACX7605101P8", curp: "XEXX010101HNEXXXA4", nombre: "MARÍA PRUEBA ÑANDÚ", sucursal: "Matriz Coyoacán" },
  "fisica-rl": {
    rfc: "CACX7605101P8",
    curp: "XEXX010101HNEXXXA4",
    rfcRepresentante: "GOMA800101AB6",
    curpRepresentante: "XEXX010101MNEXXXA4",
    nombre: "MARÍA PRUEBA ÑANDÚ",
    sucursal: "Matriz",
  },
  moral: {
    rfc: "EKU9003173C9",
    rfcRepresentante: "CACX7605101P8",
    curpRepresentante: "XEXX010101HNEXXXA4",
    nombre: "ESCUELA KEMPER URGATE SA DE CV",
    sucursal: "Sucursal Ñuñoa",
  },
};

describe("crearRequerimiento", () => {
  it.each(Object.keys(CASOS))("%s: misma estructura y mismos valores que Certifica", async (caso) => {
    const req = await crearRequerimiento(armarSubject(CASOS[caso]!), await generarLlaves());
    expect(forma(req)).toEqual(forma(fixture(`${caso}.req`)));
  });

  it("la firma es válida", async () => {
    const req = await crearRequerimiento(armarSubject(CASOS.fisica!), await generarLlaves());
    expect(await verificarRequerimiento(req)).toBe(true);
  });

  it("un requerimiento alterado no pasa la verificación", async () => {
    const req = await crearRequerimiento(armarSubject(CASOS.fisica!), await generarLlaves());
    const i = Buffer.from(req).indexOf("Matriz"); // cambiar la sucursal a "Natriz"
    expect(i).toBeGreaterThan(0);
    req[i] = 0x4e;
    expect(await verificarRequerimiento(req)).toBe(false);
  });

  it("rechaza un RFC con Ñ (PrintableString no la admite)", async () => {
    const subject = { ...armarSubject(CASOS.fisica!), uniqueIdentifier: "ÑACX7605101P8" };
    await expect(crearRequerimiento(subject, await generarLlaves())).rejects.toThrow(/Ñ/);
  });
});

describe("referencias de Certifica", () => {
  it.each(Object.keys(CASOS))("%s.req tiene firma válida y la llave de %s.key", async (caso) => {
    const req = fixture(`${caso}.req`);
    expect(await verificarRequerimiento(req)).toBe(true);
    // La llave pública del .req corresponde a la privada del .key.
    const pkcs8 = await descifrarLlavePrivada(fixture(`${caso}.key`), "12345678a");
    const privada = await crypto.subtle.importKey("pkcs8", pkcs8.slice(), { name: "RSASSA-PKCS1-v1_5", hash: "SHA-1" }, true, ["sign"]);
    const jwk = await crypto.subtle.exportKey("jwk", privada);
    expect(await verificarRequerimiento(req, jwk.n)).toBe(true);
  });
});
