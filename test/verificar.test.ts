import { readFileSync } from "node:fs";
import forge from "node-forge";
import { describe, expect, it } from "vitest";
import { descifrarLlavePrivada } from "../src/crypto/pkcs8";
import { verificarParCerKey } from "../src/crypto/verificar";
import { aBinario, deBinario } from "../src/crypto/bytes";

const fixture = (nombre: string) => new Uint8Array(readFileSync(new URL(`fixtures/${nombre}`, import.meta.url)));
const CONTRASENA = "12345678a";

// Un .cer de prueba con la forma de los del SAT, firmado con la propia llave del fixture.
async function cerDePrueba(archivoKey: string, hasta = new Date(Date.now() + 4 * 365 * 864e5)) {
  const pkcs8 = await descifrarLlavePrivada(fixture(archivoKey), CONTRASENA);
  const privada = forge.pki.privateKeyFromAsn1(forge.asn1.fromDer(aBinario(pkcs8))) as forge.pki.rsa.PrivateKey;
  const cert = forge.pki.createCertificate();
  cert.publicKey = forge.pki.setRsaPublicKey(privada.n, privada.e);
  // El SAT usa como número de serie el "número de certificado" de 20 dígitos en ASCII.
  cert.serialNumber = forge.util.bytesToHex("00001000000500000000");
  cert.validity.notBefore = new Date(Date.now() - 864e5);
  cert.validity.notAfter = hasta;
  const P = forge.asn1.Type.PRINTABLESTRING;
  const attrs = [
    { type: "2.5.4.3", value: "MARÍA PRUEBA ÑANDÚ", valueTagClass: forge.asn1.Type.UTF8 },
    { type: "2.5.4.45", value: "CACX7605101P8", valueTagClass: P },
    { type: "2.5.4.5", value: "XEXX010101HNEXXXA4", valueTagClass: P },
    { type: "2.5.4.11", value: "Matriz Coyoacán", valueTagClass: forge.asn1.Type.UTF8 },
  ];
  cert.setSubject(attrs as never);
  cert.setIssuer([{ shortName: "CN", value: "AC DE PRUEBA" }]);
  cert.sign(privada, forge.md.sha256.create());
  return deBinario(forge.asn1.toDer(forge.pki.certificateToAsn1(cert)).getBytes());
}

describe("verificarParCerKey", () => {
  it("coinciden: el .cer es de la llave del .key", async () => {
    const r = await verificarParCerKey(await cerDePrueba("fisica.key"), fixture("fisica.key"), CONTRASENA);
    expect(r.coinciden).toBe(true);
    expect(r.certificado).toMatchObject({
      rfc: "CACX7605101P8",
      curp: "XEXX010101HNEXXXA4",
      nombre: "MARÍA PRUEBA ÑANDÚ",
      sucursal: "Matriz Coyoacán",
      numeroCertificado: "00001000000500000000",
      vigente: true,
      esCSD: true,
    });
  });

  it("no coinciden: el .cer es de otra llave", async () => {
    const r = await verificarParCerKey(await cerDePrueba("moral.key"), fixture("fisica.key"), CONTRASENA);
    expect(r.coinciden).toBe(false);
  });

  it("acepta el .cer en PEM", async () => {
    const der = await cerDePrueba("fisica.key");
    const pem = `-----BEGIN CERTIFICATE-----\n${btoa(aBinario(der))}\n-----END CERTIFICATE-----\n`;
    const r = await verificarParCerKey(new TextEncoder().encode(pem), fixture("fisica.key"), CONTRASENA);
    expect(r.coinciden).toBe(true);
  });

  it("marca un certificado vencido", async () => {
    const r = await verificarParCerKey(await cerDePrueba("fisica.key", new Date(Date.now() - 1000)), fixture("fisica.key"), CONTRASENA);
    expect(r.certificado.vigente).toBe(false);
  });

  it("contraseña incorrecta", async () => {
    await expect(verificarParCerKey(await cerDePrueba("fisica.key"), fixture("fisica.key"), "otra")).rejects.toThrow(/contraseña/);
  });

  it("archivos cambiados de lugar (.key donde va el .cer)", async () => {
    await expect(verificarParCerKey(fixture("fisica.key"), fixture("fisica.key"), CONTRASENA)).rejects.toThrow(/\.cer/);
  });

  it("un .req no es un .cer", async () => {
    await expect(verificarParCerKey(fixture("fisica.req"), fixture("fisica.key"), CONTRASENA)).rejects.toThrow(/\.req/);
  });
});
