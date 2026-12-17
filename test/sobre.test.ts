import { readFileSync } from "node:fs";
import forge from "node-forge";
import { describe, expect, it } from "vitest";
import { aBinario, buffer, deBinario } from "../src/crypto/bytes";
import { abrirEfirma, ErrorEfirma } from "../src/crypto/efirma";
import { ensobretar } from "../src/crypto/sobre";
import { crc32, crearZip } from "../src/crypto/zip";
import { esqueleto, forma, parsear } from "./forma-asn1";
import { leerZip, zipDe } from "./sdg";

const fixture = (nombre: string) => new Uint8Array(readFileSync(new URL(`fixtures/${nombre}`, import.meta.url)));
const REQ = fixture("fisica.req");
const SDG_CERTIFICA = fixture("fisica.sdg");
const NOMBRE = "CSD_Matriz_Coyoacan_CACX7605101P8_20261216_183012s.req";

describe("ZIP como el de Certifica", () => {
  it("CRC-32 estándar", () => {
    expect(crc32(new TextEncoder().encode("123456789"))).toBe(0xcbf43926);
  });

  it("misma estructura que el ZIP dentro del .sdg de Certifica y se puede descomprimir", async () => {
    const deCertifica = await leerZip(zipDe(SDG_CERTIFICA));
    const nuestro = await leerZip(await crearZip([{ nombre: NOMBRE, datos: REQ, fecha: new Date() }]));

    const sinDatos = (z: Awaited<ReturnType<typeof leerZip>>) => ({
      central: z.central,
      entradas: z.entradas.map(({ version, banderas, metodo, nombre }) => ({ version, banderas, metodo, nombre })),
    });
    expect(sinDatos(nuestro)).toEqual(sinDatos(deCertifica));
    expect(nuestro.entradas[0]!.datos).toEqual(REQ);
    expect(nuestro.entradas[0]!.crc).toBe(crc32(REQ));
    expect(deCertifica.entradas[0]!.datos).toEqual(REQ);
  });
});

describe("e.firma", () => {
  const cer = fixture("efirma.cer");
  const key = fixture("efirma.key");

  it("abre la e.firma de prueba y lee sus datos", async () => {
    const e = await abrirEfirma(cer, key, "12345678a");
    expect(e.datos.rfc).toBe("CACX7605101P8");
    expect(e.datos.esCSD).toBe(false);
    expect(e.llave.extractable).toBe(false);
  });

  const fallo = async (p: Promise<unknown>) => {
    try {
      await p;
    } catch (e) {
      expect(e).toBeInstanceOf(ErrorEfirma);
      return { campo: (e as ErrorEfirma).campo, mensaje: (e as ErrorEfirma).message };
    }
    throw new Error("debió fallar");
  };

  it("contraseña incorrecta", async () => {
    expect(await fallo(abrirEfirma(cer, key, "otra-cosa"))).toMatchObject({ campo: "efirmaContrasena" });
  });

  it("llave que no corresponde al certificado (p. ej. el .key del CSD)", async () => {
    expect(await fallo(abrirEfirma(cer, fixture("fisica.key"), "12345678a"))).toMatchObject({
      campo: "efirmaKey",
      mensaje: expect.stringMatching(/no corresponde/),
    });
  });

  it("e.firma vencida", async () => {
    expect(await fallo(abrirEfirma(cer, key, "12345678a", new Date(2099, 0, 1)))).toMatchObject({
      campo: "efirmaCer",
      mensaje: expect.stringMatching(/venció/),
    });
  });

  it("un .req o un CSD en lugar del .cer de la e.firma", async () => {
    expect(await fallo(abrirEfirma(REQ, key, "12345678a"))).toMatchObject({ campo: "efirmaCer", mensaje: expect.stringMatching(/\.req/) });

    // Certificado con OU (sucursal): así son los CSD.
    const llaves = forge.pki.rsa.generateKeyPair(1024);
    const csd = forge.pki.createCertificate();
    csd.publicKey = llaves.publicKey;
    csd.serialNumber = "01";
    csd.validity.notBefore = new Date(Date.now() - 86400000);
    csd.validity.notAfter = new Date(Date.now() + 86400000);
    const atributos = [
      { shortName: "CN", value: "PRUEBA" },
      { shortName: "OU", value: "Matriz" },
    ];
    csd.setSubject(atributos);
    csd.setIssuer(atributos);
    csd.sign(llaves.privateKey);
    const der = deBinario(forge.asn1.toDer(forge.pki.certificateToAsn1(csd)).getBytes());
    expect(await fallo(abrirEfirma(der, key, "12345678a"))).toMatchObject({ campo: "efirmaCer", mensaje: expect.stringMatching(/CSD/) });
  });
});

describe(".sdg", () => {
  it("misma codificación BER y misma forma ASN.1 que el de Certifica", async () => {
    const e = await abrirEfirma(fixture("efirma.cer"), fixture("efirma.key"), "12345678a");
    const zip = await crearZip([{ nombre: NOMBRE, datos: REQ, fecha: new Date() }]);
    const sdg = await ensobretar(zip, e.certificado, e.llave);

    expect(esqueleto(sdg)).toEqual(esqueleto(SDG_CERTIFICA));
    expect(forma(sdg)).toEqual(forma(SDG_CERTIFICA));
    expect(zipDe(sdg)).toEqual(zip);
  });

  it("la firma se verifica con la llave pública de la e.firma", async () => {
    const e = await abrirEfirma(fixture("efirma.cer"), fixture("efirma.key"), "12345678a");
    const zip = await crearZip([{ nombre: NOMBRE, datos: REQ, fecha: new Date() }]);
    const sdg = await ensobretar(zip, e.certificado, e.llave);

    const cert = forge.pki.certificateFromAsn1(forge.asn1.fromDer(aBinario(fixture("efirma.cer"))));
    const raiz = parsear(sdg);
    const signedData = (raiz.value as forge.asn1.Asn1[])[1]!.value as forge.asn1.Asn1[];
    const campos = signedData[0]!.value as forge.asn1.Asn1[];
    const signerInfo = (campos.at(-1)!.value as forge.asn1.Asn1[])[0]!.value as forge.asn1.Asn1[];
    const atributos = signerInfo[3]!;
    const firma = signerInfo[5]!.value as string;

    // Lo firmado es el SET de atributos (etiqueta 0x31, no el [0] implícito).
    const set = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SET, true, atributos.value as forge.asn1.Asn1[]);
    const md = forge.md.sha1.create();
    md.update(forge.asn1.toDer(set).getBytes());
    expect((cert.publicKey as forge.pki.rsa.PublicKey).verify(md.digest().getBytes(), firma)).toBe(true);

    // messageDigest = SHA-1 del ZIP
    const resumen = new Uint8Array(await crypto.subtle.digest("SHA-1", buffer(zip)));
    expect(aBinario(sdg)).toContain(aBinario(resumen));
  });
});
