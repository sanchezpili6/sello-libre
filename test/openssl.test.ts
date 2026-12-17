// Comprueba con OpenSSL (otra implementación, independiente de la nuestra) que lo que
// generamos se abre y se verifica. Se salta si no hay openssl en el PATH.

import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";
import { crearRequerimiento } from "../src/crypto/csr";
import { exportarPkcs8, generarLlaves } from "../src/crypto/llaves";
import { cifrarLlavePrivada } from "../src/crypto/pkcs8";
import { generarCSD } from "../src/generar";
import { armarSubject } from "../src/sat/subject";

const fixture = (nombre: string) => fileURLToPath(new URL(`fixtures/${nombre}`, import.meta.url));

function hayOpenssl(): boolean {
  try {
    execFileSync("openssl", ["version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

const dir = mkdtempSync(join(tmpdir(), "sello-libre-"));
afterAll(() => rmSync(dir, { recursive: true, force: true }));

const openssl = (...args: string[]) => execFileSync("openssl", args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });

describe.skipIf(!hayOpenssl())("openssl", () => {
  it("abre el .key con la contraseña y corresponde al .req", async () => {
    const llaves = await generarLlaves();
    const key = join(dir, "x.key");
    const req = join(dir, "x.req");
    writeFileSync(key, await cifrarLlavePrivada(await exportarPkcs8(llaves), "12345678a"));
    writeFileSync(
      req,
      await crearRequerimiento(
        armarSubject({ rfc: "CACX7605101P8", curp: "XEXX010101HNEXXXA4", nombre: "MARÍA PRUEBA ÑANDÚ", sucursal: "Matriz Coyoacán" }),
        llaves,
      ),
    );

    const pem = openssl("pkcs8", "-inform", "DER", "-in", key, "-passin", "pass:12345678a");
    expect(pem).toContain("BEGIN PRIVATE KEY");
    expect(() => openssl("pkcs8", "-inform", "DER", "-in", key, "-passin", "pass:otra")).toThrow();

    const verificado = openssl("req", "-inform", "DER", "-in", req, "-noout", "-verify", "-subject", "-nameopt", "RFC2253,-esc_msb");
    expect(verificado).toMatch(/OU=Matriz Coyoacán,CN=MARÍA PRUEBA ÑANDÚ,serialNumber=XEXX010101HNEXXXA4,x500UniqueIdentifier=CACX7605101P8/);

    const modulo = (args: string[]) => openssl(...args).trim();
    const pemFile = join(dir, "x.pem");
    writeFileSync(pemFile, pem);
    expect(modulo(["rsa", "-in", pemFile, "-noout", "-modulus"])).toBe(
      modulo(["req", "-inform", "DER", "-in", req, "-noout", "-modulus"]),
    );
  });

  it("verifica la firma del .sdg con el .cer de la e.firma y saca el mismo .req", async () => {
    const r = await generarCSD({
      sucursal: "Matriz Coyoacán",
      contrasena: "tres tristes tigres 42",
      confirmacion: "tres tristes tigres 42",
      efirmaCer: new Uint8Array(readFileSync(fixture("efirma.cer"))),
      efirmaKey: new Uint8Array(readFileSync(fixture("efirma.key"))),
      efirmaContrasena: "12345678a",
    });
    const sdg = join(dir, "x.sdg");
    const zip = join(dir, "x.zip");
    writeFileSync(sdg, r.sdg);

    // La e.firma de prueba es autofirmada: sirve como su propia CA, así la verificación es completa.
    // En PEM: OpenSSL 3.0 (Ubuntu) no acepta un -CAfile en DER.
    const ca = join(dir, "efirma.pem");
    openssl("x509", "-inform", "DER", "-in", fixture("efirma.cer"), "-out", ca);
    openssl("cms", "-verify", "-inform", "DER", "-in", sdg, "-CAfile", ca, "-purpose", "any", "-binary", "-out", zip);
    const zipBytes = new Uint8Array(readFileSync(zip));
    expect(zipBytes.subarray(0, 4)).toEqual(Uint8Array.of(0x50, 0x4b, 0x03, 0x04));

    // Un solo byte cambiado en el ZIP → la firma ya no cuadra y OpenSSL lo rechaza.
    const alterado = r.sdg.slice();
    const inicioZip = alterado.findIndex((_, k) => alterado[k] === 0x50 && alterado[k + 1] === 0x4b && alterado[k + 2] === 0x03);
    alterado[inicioZip + 40]! ^= 1;
    writeFileSync(join(dir, "alterado.sdg"), alterado);
    expect(() =>
      openssl("cms", "-verify", "-inform", "DER", "-in", join(dir, "alterado.sdg"), "-CAfile", ca, "-purpose", "any", "-binary", "-out", join(dir, "otro.zip")),
    ).toThrow(/digest failure|verification failure/i);

    const req = execFileSync("unzip", ["-p", zip], { maxBuffer: 1 << 20 });
    expect(new Uint8Array(req)).toEqual(r.req);

    // Lo que revisa CertiSAT («datos diferentes del certificado que lo ensobreta»): RFC,
    // CURP y nombre del .req idénticos a los del certificado de la e.firma.
    const reqFile = join(dir, "dentro.req");
    writeFileSync(reqFile, req);
    const atributos = (texto: string) =>
      Object.fromEntries(
        texto
          .replace(/^subject=/, "")
          .trim()
          .split(/,(?=[A-Za-z0-9.]+=)/)
          .map((par) => par.split("=") as [string, string])
          .filter(([k]) => ["x500UniqueIdentifier", "serialNumber", "CN"].includes(k)),
      );
    const opciones = ["-noout", "-subject", "-nameopt", "RFC2253,-esc_msb"];
    expect(atributos(openssl("req", "-inform", "DER", "-in", reqFile, ...opciones))).toEqual(
      atributos(openssl("x509", "-inform", "DER", "-in", fixture("efirma.cer"), ...opciones)),
    );
  });
});
