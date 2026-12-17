import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { ErrorCampo, generarCSD, validarSolicitud, type Solicitud } from "../src/generar";
import { leerEfirmaCer } from "../src/crypto/efirma";
import { descifrarLlavePrivada } from "../src/crypto/pkcs8";
import { verificarRequerimiento } from "../src/crypto/csr";
import { forma, type Nodo } from "./forma-asn1";
import { leerZip, zipDe } from "./sdg";

const fixture = (nombre: string) => new Uint8Array(readFileSync(new URL(`fixtures/${nombre}`, import.meta.url)));

// e.firmas de prueba (test/fixtures/README.md), contraseña 12345678a.
const FISICA: Solicitud = {
  sucursal: "Matriz Coyoacán",
  contrasena: "tres tristes tigres 42",
  confirmacion: "tres tristes tigres 42",
  efirmaCer: fixture("efirma.cer"),
  efirmaKey: fixture("efirma.key"),
  efirmaContrasena: "12345678a",
};

const MORAL: Solicitud = {
  ...FISICA,
  sucursal: "Sucursal Ñuñoa",
  efirmaCer: fixture("efirma-moral.cer"),
  efirmaKey: fixture("efirma-moral.key"),
};

/** Atributos del subject de un .req: [[oid, valor], …] en orden. */
function subject(req: Uint8Array): [string, string | undefined][] {
  const rdns = forma(req).hijos![0]!.hijos![1]!.hijos!;
  return rdns.map((rdn: Nodo) => {
    const [oid, valor] = rdn.hijos![0]!.hijos!;
    return [oid!.valor!, valor!.valor];
  });
}

describe("datos del sello desde la e.firma (como mx.sat.gob.f.e de Certifica)", () => {
  // Lo mismo que devuelve Certifica con estos .cer (ver docs/formato-sat.md).
  it("persona física: CN, RFC y CURP", () => {
    expect(leerEfirmaCer(fixture("efirma.cer")).titular).toEqual({
      tipo: "fisica",
      nombre: "MARIA PRUEBA NANDU",
      rfc: "CACX7605101P8",
      curp: "XEXX010101HNEXXXA4",
    });
  });

  it("persona moral: RFC y CURP del representante después de la /", () => {
    expect(leerEfirmaCer(fixture("efirma-moral.cer")).titular).toEqual({
      tipo: "moral",
      nombre: "ESCUELA KEMPER URGATE SA DE CV",
      rfc: "EKU9003173C9",
      curp: "",
      rfcRepresentante: "CACX7605101P8",
      curpRepresentante: "XEXX010101HNEXXXA4",
    });
  });
});

describe("validarSolicitud", () => {
  it("sin errores para datos correctos", () => {
    expect(validarSolicitud(FISICA)).toEqual({});
  });

  it("marca cada campo vacío", () => {
    const e = validarSolicitud({ sucursal: "", contrasena: "", confirmacion: "", efirmaCer: null, efirmaKey: new Uint8Array(), efirmaContrasena: "" });
    expect(Object.keys(e).sort()).toEqual(["contrasena", "efirmaCer", "efirmaContrasena", "efirmaKey", "sucursal"]);
  });

  it("las contraseñas deben coincidir", () => {
    expect(validarSolicitud({ ...FISICA, confirmacion: "otra cosa 1234" }).confirmacion).toMatch(/no coinciden/);
  });

  it("rechaza una contraseña con el RFC de la e.firma", () => {
    const c = "CACX7605101P8!";
    const titular = leerEfirmaCer(fixture("efirma.cer")).titular;
    expect(validarSolicitud({ ...FISICA, contrasena: c, confirmacion: c }, titular).contrasena).toMatch(/fácil de adivinar/);
  });

  it("sucursal de más de 64 caracteres", () => {
    expect(validarSolicitud({ ...FISICA, sucursal: "x".repeat(65) }).sucursal).toMatch(/64/);
  });

  it("la contraseña del CSD no puede ser la de la e.firma", () => {
    const c = "tres tristes tigres 42";
    expect(validarSolicitud({ ...FISICA, efirmaContrasena: c }).contrasena).toMatch(/distinta a la de tu e.firma/);
  });
});

describe("generarCSD", () => {
  it("genera un .key que abre con la contraseña y un .req válido de la misma llave", async () => {
    const r = await generarCSD(FISICA);
    expect(r.nombreKey).toBe("CSD_CACX7605101P8_Matriz_Coyoacan.key");
    expect(r.nombreSdg).toBe("CSD_CACX7605101P8_Matriz_Coyoacan.sdg");

    const pkcs8 = await descifrarLlavePrivada(r.key, FISICA.contrasena);
    const privada = await crypto.subtle.importKey("pkcs8", pkcs8.slice(), { name: "RSASSA-PKCS1-v1_5", hash: "SHA-1" }, true, ["sign"]);
    const { n } = await crypto.subtle.exportKey("jwk", privada);
    expect(await verificarRequerimiento(r.req, n)).toBe(true);
  });

  it("persona física: el .req lleva exactamente los datos de la e.firma", async () => {
    const r = await generarCSD(FISICA);
    expect(subject(r.req)).toEqual([
      ["2.5.4.45", "CACX7605101P8"],
      ["2.5.4.5", "XEXX010101HNEXXXA4"],
      ["2.5.4.3", "MARIA PRUEBA NANDU"],
      ["2.5.4.11", "Matriz Coyoacán"],
    ]);
  });

  it("persona moral: RFC / RFC del representante, ' / CURP' y O = CN de la e.firma", async () => {
    const r = await generarCSD(MORAL);
    expect(subject(r.req)).toEqual([
      ["2.5.4.45", "EKU9003173C9 / CACX7605101P8"],
      ["2.5.4.5", " / XEXX010101HNEXXXA4"],
      ["2.5.4.10", "ESCUELA KEMPER URGATE SA DE CV"],
      ["2.5.4.11", "Sucursal Ñuñoa"],
    ]);
    expect(r.nombreSdg).toBe("CSD_EKU9003173C9_Sucursal_Nunoa.sdg");
  });

  it("no genera nada si hay errores", async () => {
    await expect(generarCSD({ ...FISICA, sucursal: "" })).rejects.toThrow(/sucursal/);
  });

  it("el .sdg lleva el .req en un ZIP con el nombre que usa Certifica", async () => {
    // Fecha dentro de la vigencia de la e.firma de prueba (emitida el 16 de diciembre de 2026).
    const ahora = new Date(2027, 0, 5, 18, 30, 12);
    const r = await generarCSD(FISICA, ahora);
    const { entradas } = await leerZip(zipDe(r.sdg));
    expect(entradas).toHaveLength(1);
    expect(entradas[0]!.nombre).toBe("CSD_Matriz_Coyoacan_CACX7605101P8_20270105_183012s.req");
    expect(entradas[0]!.datos).toEqual(r.req);
  });

  it("rechaza una contraseña con datos de la e.firma aunque el formulario no los tenga", async () => {
    const c = "CACX7605101P8!";
    const e = await generarCSD({ ...FISICA, contrasena: c, confirmacion: c }).catch((x: unknown) => x);
    expect(e).toBeInstanceOf(ErrorCampo);
    expect(e).toMatchObject({ campo: "contrasena" });
  });

  it("los errores de la e.firma dicen en qué campo van", async () => {
    const e = await generarCSD({ ...FISICA, efirmaContrasena: "mala" }).catch((x: unknown) => x);
    expect(e).toMatchObject({ campo: "efirmaContrasena" });
  });
});
