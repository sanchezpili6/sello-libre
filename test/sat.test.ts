import { describe, expect, it } from "vitest";
import { validarCURP } from "../src/sat/curp";
import { validarRFC } from "../src/sat/rfc";
import { armarSubject, challengePassword } from "../src/sat/subject";

describe("validarRFC", () => {
  it.each([
    ["CACX7605101P8", "fisica"],
    ["EKU9003173C9", "moral"],
    ["GOMA800101AB6", "fisica"],
  ] as const)("acepta %s (%s)", (rfc, tipo) => {
    expect(validarRFC(rfc)).toEqual({ ok: true, tipo, rfc });
  });

  it("normaliza espacios y minúsculas", () => {
    expect(validarRFC("  cacx7605101p8 ")).toMatchObject({ ok: true, rfc: "CACX7605101P8" });
  });

  it("rechaza un dígito verificador equivocado", () => {
    expect(validarRFC("CACX7605101P9")).toMatchObject({ ok: false, error: expect.stringMatching(/verificador/) });
  });

  it("rechaza una fecha imposible", () => {
    expect(validarRFC("CACX7613101P8")).toMatchObject({ ok: false, error: expect.stringMatching(/fecha/) });
  });

  it.each(["XAXX010101000", "XEXX010101000"])("rechaza el RFC genérico %s", (rfc) => {
    expect(validarRFC(rfc)).toMatchObject({ ok: false, error: expect.stringMatching(/genérico/) });
  });

  it.each(["", "CACX760510", "CACX7605101P8X", "1ACX7605101P8"])("rechaza el formato de %j", (rfc) => {
    expect(validarRFC(rfc).ok).toBe(false);
  });
});

describe("validarCURP", () => {
  it.each(["XEXX010101HNEXXXA4", "XEXX010101MNEXXXA4"])("acepta %s", (curp) => {
    expect(validarCURP(curp)).toEqual({ ok: true, curp });
  });

  it("rechaza un dígito verificador equivocado", () => {
    expect(validarCURP("XEXX010101HNEXXXA5")).toMatchObject({ ok: false, error: expect.stringMatching(/verificador/) });
  });

  it("rechaza una entidad que no existe", () => {
    expect(validarCURP("XEXX010101HZZXXXA4")).toMatchObject({ ok: false, error: expect.stringMatching(/entidad/) });
  });

  it.each(["", "XEXX010101HNEXXXA", "XEXX011301HNEXXXA4"])("rechaza %j", (curp) => {
    expect(validarCURP(curp).ok).toBe(false);
  });
});

describe("armarSubject (igual que la pantalla de Certifica)", () => {
  it("persona física sin representante", () => {
    expect(
      armarSubject({ rfc: "CACX7605101P8", curp: "XEXX010101HNEXXXA4", nombre: "MARÍA PRUEBA ÑANDÚ", sucursal: "Matriz Coyoacán" }),
    ).toEqual({
      uniqueIdentifier: "CACX7605101P8",
      serialNumber: "XEXX010101HNEXXXA4",
      atributoNombre: "CN",
      nombre: "MARÍA PRUEBA ÑANDÚ",
      sucursal: "Matriz Coyoacán",
    });
  });

  it("persona física con representante", () => {
    expect(
      armarSubject({
        rfc: "CACX7605101P8",
        curp: "XEXX010101HNEXXXA4",
        rfcRepresentante: "GOMA800101AB6",
        curpRepresentante: "XEXX010101MNEXXXA4",
        nombre: "N",
        sucursal: "S",
      }),
    ).toMatchObject({
      uniqueIdentifier: "CACX7605101P8 / GOMA800101AB6",
      serialNumber: "XEXX010101HNEXXXA4 / XEXX010101MNEXXXA4",
      atributoNombre: "CN",
    });
  });

  it("persona moral: O en vez de CN y serialNumber que empieza con ' / '", () => {
    expect(
      armarSubject({
        rfc: "EKU9003173C9",
        rfcRepresentante: "CACX7605101P8",
        curpRepresentante: "XEXX010101HNEXXXA4",
        nombre: "ESCUELA KEMPER URGATE SA DE CV",
        sucursal: "Sucursal Ñuñoa",
      }),
    ).toMatchObject({
      uniqueIdentifier: "EKU9003173C9 / CACX7605101P8",
      serialNumber: " / XEXX010101HNEXXXA4",
      atributoNombre: "O",
    });
  });

  it("persona moral sin representante es un error", () => {
    expect(() => armarSubject({ rfc: "EKU9003173C9", nombre: "N", sucursal: "S" })).toThrow(/representante/);
  });

  it("persona física sin CURP es un error", () => {
    expect(() => armarSubject({ rfc: "CACX7605101P8", nombre: "N", sucursal: "S" })).toThrow(/CURP/);
  });

  it("sucursal de más de 64 caracteres es un error", () => {
    expect(() =>
      armarSubject({ rfc: "CACX7605101P8", curp: "XEXX010101HNEXXXA4", nombre: "N", sucursal: "x".repeat(65) }),
    ).toThrow(/64/);
  });
});

describe("challengePassword", () => {
  it.each([
    ["CACX7605101P8", "g3dhTGuMM+KZoCQ37nuuG9IUzKk="],
    ["EKU9003173C9 / CACX7605101P8", "HJoZp3DoOWeqaL/PFdvzbZZgMTo="],
  ])("%s → %s (valores de las referencias)", async (uid, esperado) => {
    expect(await challengePassword(uid)).toBe(esperado);
  });
});
