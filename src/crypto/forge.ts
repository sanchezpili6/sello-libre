// Solo las partes de node-forge que usamos (ASN.1, 3DES, AES y utilidades), en vez de la
// librería completa: el bundle pasa de ~317 kB a una fracción. Cada módulo se registra
// en el mismo objeto `forge` compartido.

import forge from "node-forge/lib/forge";
import "node-forge/lib/util";
import "node-forge/lib/asn1";
import "node-forge/lib/des";
import "node-forge/lib/aes";

type Forge = typeof import("node-forge");

export default forge as unknown as Pick<Forge, "asn1" | "util" | "cipher">;
