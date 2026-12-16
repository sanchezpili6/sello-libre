// Comprueba con OpenSSL (otra implementación, independiente de la nuestra) que lo que
// generamos se abre y se verifica. Se salta si no hay openssl en el PATH.

import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { crearRequerimiento } from "../src/crypto/csr";
import { exportarPkcs8, generarLlaves } from "../src/crypto/llaves";
import { cifrarLlavePrivada } from "../src/crypto/pkcs8";
import { armarSubject } from "../src/sat/subject";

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
});
