import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { ErrorCampo, generarCSD, validarSolicitud, type Solicitud } from "../src/generar";
import { descifrarLlavePrivada } from "../src/crypto/pkcs8";
import { verificarRequerimiento } from "../src/crypto/csr";
import { forma } from "./forma-asn1";
import { leerZip, zipDe } from "./sdg";

const fixture = (nombre: string) => new Uint8Array(readFileSync(new URL(`fixtures/${nombre}`, import.meta.url)));

const FISICA: Solicitud = {
  tipo: "fisica",
  rfc: "CACX7605101P8",
  curp: "XEXX010101HNEXXXA4",
  conRepresentante: false,
  rfcRepresentante: "",
  curpRepresentante: "",
  nombre: "MARÍA PRUEBA ÑANDÚ",
  sucursal: "Matriz Coyoacán",
  contrasena: "tres tristes tigres 42",
  confirmacion: "tres tristes tigres 42",
  // e.firma de prueba (test/fixtures/README.md): RFC CACX7605101P8.
  efirmaCer: fixture("efirma.cer"),
  efirmaKey: fixture("efirma.key"),
  efirmaContrasena: "12345678a",
};

const MORAL: Solicitud = {
  ...FISICA,
  tipo: "moral",
  rfc: "EKU9003173C9",
  curp: "",
  conRepresentante: true,
  rfcRepresentante: "CACX7605101P8",
  curpRepresentante: "XEXX010101HNEXXXA4",
  nombre: "ESCUELA KEMPER URGATE SA DE CV",
};

describe("validarSolicitud", () => {
  it("sin errores para datos correctos", () => {
    expect(validarSolicitud(FISICA)).toEqual({});
    expect(validarSolicitud(MORAL)).toEqual({});
  });

  it("marca cada campo vacío", () => {
    const e = validarSolicitud({ ...FISICA, rfc: "", curp: "", nombre: " ", sucursal: "", contrasena: "", confirmacion: "" });
    expect(Object.keys(e).sort()).toEqual(["contrasena", "curp", "nombre", "rfc", "sucursal"]);
  });

  it("RFC de persona moral con tipo física", () => {
    expect(validarSolicitud({ ...FISICA, rfc: "EKU9003173C9" }).rfc).toMatch(/persona moral/);
  });

  it("RFC de persona física con tipo moral", () => {
    expect(validarSolicitud({ ...MORAL, rfc: "CACX7605101P8" }).rfc).toMatch(/persona física/);
  });

  it("persona moral exige representante legal", () => {
    const e = validarSolicitud({ ...MORAL, conRepresentante: false, rfcRepresentante: "", curpRepresentante: "" });
    expect(e.rfcRepresentante).toBeDefined();
    expect(e.curpRepresentante).toBeDefined();
  });

  it("el representante legal es una persona física", () => {
    expect(validarSolicitud({ ...MORAL, rfcRepresentante: "EKU9003173C9" }).rfcRepresentante).toMatch(/persona física/);
  });

  it("ignora el representante si la persona física no lo marcó", () => {
    expect(validarSolicitud({ ...FISICA, rfcRepresentante: "basura" })).toEqual({});
  });

  it("las contraseñas deben coincidir", () => {
    expect(validarSolicitud({ ...FISICA, confirmacion: "otra cosa 1234" }).confirmacion).toMatch(/no coinciden/);
  });

  it("rechaza una contraseña que contiene el RFC", () => {
    const c = "CACX7605101P8!";
    expect(validarSolicitud({ ...FISICA, contrasena: c, confirmacion: c }).contrasena).toMatch(/fácil de adivinar/);
  });

  it("sucursal de más de 64 caracteres", () => {
    expect(validarSolicitud({ ...FISICA, sucursal: "x".repeat(65) }).sucursal).toMatch(/64/);
  });

  it("pide los tres datos de la e.firma", () => {
    const e = validarSolicitud({ ...FISICA, efirmaCer: null, efirmaKey: new Uint8Array(), efirmaContrasena: "" });
    expect(Object.keys(e).sort()).toEqual(["efirmaCer", "efirmaContrasena", "efirmaKey"]);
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

  it("normaliza RFC y CURP en minúsculas", async () => {
    const r = await generarCSD({ ...MORAL, rfc: "eku9003173c9", rfcRepresentante: " cacx7605101p8" });
    const subject = forma(r.req).hijos![0]!.hijos![1]!;
    expect(subject.hijos![0]!.hijos![0]!.hijos![1]!.valor).toBe("EKU9003173C9 / CACX7605101P8");
  });

  it("no genera nada si hay errores", async () => {
    await expect(generarCSD({ ...FISICA, curp: "" })).rejects.toThrow(/CURP/);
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

  it("acepta la e.firma del representante legal (persona moral)", async () => {
    // La e.firma de prueba es de CACX7605101P8, el representante de MORAL.
    await expect(generarCSD(MORAL)).resolves.toMatchObject({ nombreSdg: expect.stringMatching(/\.sdg$/) });
  });

  it("rechaza una e.firma de otro RFC", async () => {
    const otro = { ...FISICA, rfc: "GOMA800101AB6", curp: "XEXX010101MNEXXXA4" };
    const e = await generarCSD(otro).catch((x: unknown) => x);
    expect(e).toBeInstanceOf(ErrorCampo);
    expect(e).toMatchObject({ campo: "efirmaCer", message: expect.stringMatching(/CACX7605101P8.*GOMA800101AB6/) });
  });

  it("los errores de la e.firma dicen en qué campo van", async () => {
    const e = await generarCSD({ ...FISICA, efirmaContrasena: "mala" }).catch((x: unknown) => x);
    expect(e).toMatchObject({ campo: "efirmaContrasena" });
  });
});
