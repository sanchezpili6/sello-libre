import { describe, expect, it } from "vitest";
import { medirFuerza } from "../src/ui/fuerza";
import { nombreArchivo, nombreEnZip } from "../src/ui/nombres";

describe("medirFuerza", () => {
  it.each([
    ["1234567", 0],
    ["12345678", 0],
    ["password", 0],
    ["qwertyui", 0],
    ["aaaaaaaa1", 0],
    ["Factura2024", 0],
    ["perro123", 1],
    ["Perro1234!", 2],
    ["m1Gat0.Loco", 3],
    ["tres tristes tigres 42", 4],
    ["xK9#mQ2$vL7!pR4&", 4],
  ] as const)("%j → nivel %i", (c, nivel) => {
    expect(medirFuerza(c).nivel).toBe(nivel);
  });

  it("nivel 0 si contiene el RFC, sin importar mayúsculas", () => {
    const f = medirFuerza("mi-cacx7605101p8-sello", ["CACX7605101P8"]);
    expect(f.nivel).toBe(0);
    expect(f.consejos[0]).toMatch(/RFC|nombre|CURP/);
  });

  it("baja si contiene el nombre", () => {
    expect(medirFuerza("Maria.Sello.77", ["MARÍA", "PRUEBA"]).nivel).toBeLessThanOrEqual(1);
  });

  it("ignora palabras cortas del contexto", () => {
    expect(medirFuerza("tres tristes tigres 42", ["DE", "LA"]).nivel).toBe(4);
  });

  it("da consejos cuando es débil", () => {
    expect(medirFuerza("perro123").consejos.length).toBeGreaterThan(0);
  });
});

describe("nombreArchivo", () => {
  it.each([
    ["CACX7605101P8", "Matriz Coyoacán", "CSD_CACX7605101P8_Matriz_Coyoacan"],
    [" eku9003173c9 ", "Sucursal Ñuñoa #2", "CSD_EKU9003173C9_Sucursal_Nunoa_2"],
    ["CACX7605101P8", "///", "CSD_CACX7605101P8"],
    ["CACX7605101P8", "x".repeat(64), `CSD_CACX7605101P8_${"x".repeat(40)}`],
  ])("%j + %j → %s", (rfc, suc, esperado) => {
    expect(nombreArchivo(rfc, suc)).toBe(esperado);
  });
});

describe("nombreEnZip (como Certifica)", () => {
  const f = new Date(2026, 11, 16, 18, 30, 12);
  it.each([
    ["Matriz Coyoacán", "CSD_Matriz_Coyoacan_CACX7605101P8_20261216_183012s.req"],
    ["Sucursal Ñuñoa", "CSD_Sucursal_Ñuñoa_CACX7605101P8_20261216_183012s.req"],
    ["Plaza Çelik {} []", "CSD_Plaza_celik_______CACX7605101P8_20261216_183012s.req"],
  ])("%s", (suc, esperado) => {
    expect(nombreEnZip("cacx7605101p8", suc, f)).toBe(esperado);
  });
});
