import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { exportarPkcs8, generarLlaves } from "../src/crypto/llaves";
import { cifrarLlavePrivada, descifrarLlavePrivada, validarContrasena } from "../src/crypto/pkcs8";
import { forma, parsear } from "./forma-asn1";
import { aBinario } from "../src/crypto/bytes";

const fixture = (nombre: string) => new Uint8Array(readFileSync(new URL(`fixtures/${nombre}`, import.meta.url)));
const CONTRASENA = "12345678a";

describe("validarContrasena", () => {
  it("acepta ASCII imprimible de 8 a 256 caracteres", () => {
    expect(validarContrasena("12345678a")).toEqual({ ok: true });
    expect(validarContrasena("a b!~#$%" + "x".repeat(248))).toEqual({ ok: true });
  });
  it.each([
    ["corta", "1234567"],
    ["larga", "x".repeat(257)],
    ["con acento", "contraseña1"],
    ["con tabulador", "abcd\tefgh"],
  ])("rechaza una contraseña %s", (_, c) => {
    expect(validarContrasena(c).ok).toBe(false);
  });
});

describe("descifrar las llaves de Certifica", () => {
  it.each(["fisica.key", "moral.key", "fisica-rl.key"])("%s abre con la contraseña", async (archivo) => {
    const pkcs8 = await descifrarLlavePrivada(fixture(archivo), CONTRASENA);
    // Es una llave RSA que WebCrypto puede importar.
    await expect(
      crypto.subtle.importKey("pkcs8", pkcs8.slice(), { name: "RSASSA-PKCS1-v1_5", hash: "SHA-1" }, false, ["sign"]),
    ).resolves.toBeDefined();
  });

  it("con la contraseña equivocada da un error claro", async () => {
    await expect(descifrarLlavePrivada(fixture("fisica.key"), "otra-contrasena")).rejects.toThrow(/contraseña/);
  });

  it("la llave de Certifica y la de WebCrypto tienen la misma estructura PKCS#8", async () => {
    const deCertifica = await descifrarLlavePrivada(fixture("fisica.key"), CONTRASENA);
    const nuestra = await exportarPkcs8(await generarLlaves());
    expect(forma(nuestra)).toEqual(forma(deCertifica));
  });
});

describe("cifrarLlavePrivada", () => {
  it("produce la misma estructura que Certifica", async () => {
    const pkcs8 = await exportarPkcs8(await generarLlaves());
    const key = await cifrarLlavePrivada(pkcs8, CONTRASENA);
    expect(forma(key)).toEqual(forma(fixture("fisica.key")));
  });

  it("se puede descifrar de vuelta", async () => {
    const pkcs8 = await exportarPkcs8(await generarLlaves());
    const key = await cifrarLlavePrivada(pkcs8, CONTRASENA);
    expect(await descifrarLlavePrivada(key, CONTRASENA)).toEqual(pkcs8);
  });

  it("usa sal e IV aleatorios (Certifica los deja casi fijos)", async () => {
    const pkcs8 = await exportarPkcs8(await generarLlaves());
    const a = parametros(await cifrarLlavePrivada(pkcs8, CONTRASENA));
    const b = parametros(await cifrarLlavePrivada(pkcs8, CONTRASENA));
    expect(a.sal).not.toBe(b.sal);
    expect(a.iv).not.toBe(b.iv);
    expect(a.sal).not.toBe(aBinario(Uint8Array.from([2, 1, 0, 2, 0x82, 1, 1, 0])));
  });

  it("se niega a cifrar con una contraseña inválida", async () => {
    const pkcs8 = await exportarPkcs8(await generarLlaves());
    await expect(cifrarLlavePrivada(pkcs8, "corta")).rejects.toThrow();
  });
});

// Sal e IV de un EncryptedPrivateKeyInfo PBES2 (ver docs/formato-sat.md).
function parametros(der: Uint8Array) {
  const raiz = parsear(der).value as any[];
  const pbes2 = raiz[0].value[1].value;
  const sal = pbes2[0].value[1].value[0].value as string;
  const iv = pbes2[1].value[1].value as string;
  return { sal, iv };
}
