# Formato de los archivos que genera Certifica (CSD)

Qué produce Certifica, para que Sello Libre genere archivos equivalentes. Se obtuvo:

1. **Leyendo el bytecode** con `javap` (JDK 19), sin decompilar a fuente ni copiar código.
2. **Generando salidas reales** con las propias clases de Certifica, llamadas por reflexión
   desde `tools/referencia/GenerarReferencia.java`, y analizándolas con OpenSSL 4.1.1.
   Las salidas están en `test/fixtures/` (ver su README).

- Archivo analizado: `reference/Certifica.jar` (ignorado por git; no se redistribuye)
- SHA-256: `4ef53c3798778f51db0b9c75c5e73a890857f3dbb79a7e496dbf76b1bfcb45a6`
- Versión interna: `V 4.10` (`solcediv2.properties`), clase principal `mx.sat.gob.SolcediV2`
- Librería cripto: BouncyCastle antiguo, empaquetado en el jar. El código del SAT está
  ofuscado, pero conserva los nombres de archivo fuente:

| Clase | Fuente | Qué hace |
|---|---|---|
| `mx.a.a.a.c` | `CGeneracionLlave` | par RSA |
| `mx.a.a.a.a` | `CDatosContrib` | datos del contribuyente (a=UID, b=serial, c=UID, d=nombre, e=sucursal) |
| `mx.a.a.a.f` / `h` | `CRequerimiento` / variante `"SELLO"` | `.req` |
| `mx.a.a.a.d` | `CLlavePrivada` | `.key` cifrado |
| `mx.sat.gob.b.f` | (pantalla) | arma RFC/CURP con el representante y llama a todo lo anterior |

Lo que queda por confirmar solo se puede ver con el SAT real: ver "Pendiente" al final.

## Par de llaves

- RSA 2048, proveedor BC.
- El `SecureRandom` se siembra con un arreglo de 2048 bytes que se llena moviendo el ratón.
  Ese largo (2048) es a la vez el **tamaño de llave y las iteraciones** de PBKDF2.
  Nosotros usamos WebCrypto, que no necesita el ratón.

## `.key`

DER de un PKCS#8 `EncryptedPrivateKeyInfo`, 1298 bytes. Salida real (`fisica.key`):

```
SEQUENCE
  SEQUENCE
    OBJECT  PBES2
    SEQUENCE
      SEQUENCE
        OBJECT  PBKDF2
        SEQUENCE
          OCTET STRING  0201000282010100     ← sal (8 bytes)
          INTEGER       0x0800 (2048)        ← iteraciones; sin keyLength ni PRF (→ HMAC-SHA1)
      SEQUENCE
        OBJECT  des-ede3-cbc
        OCTET STRING  308204BF02010030       ← IV (8 bytes)
  OCTET STRING (1224 bytes)                  ← PrivateKeyInfo cifrado, 3DES-CBC, relleno PKCS#5
```

- Llave de cifrado: PBKDF2-HMAC-SHA1(contraseña, sal, 2048) → 24 bytes para 3DES.
- `openssl pkcs8 -inform DER -in fisica.key` la abre con la contraseña. ✔
- La contraseña se pasa a bytes con `String.getBytes()` **sin charset**: Cp1252 en Windows,
  UTF-8 en Mac/Linux. Con acentos o `ñ`, el mismo `.key` abre en una computadora y no en
  otra. → **Sello Libre solo acepta contraseñas ASCII imprimible** (8 a 256 caracteres, como
  Certifica) y explica por qué.
- ⚠️ **Sal e IV no son aleatorios** (confirmado en las tres referencias):
  - *sal* = bytes 30–37 del PKCS#8 sin cifrar = `02 01 00 02 82 01 01 00` en **toda** llave
    RSA-2048 (versión + inicio del módulo). Es constante.
  - *IV* = bytes 0–7 del PKCS#8 sin cifrar (`30 82 04 bX 02 01 00 30`); solo cambia un byte.
  La sal no protege contra tablas precalculadas: la contraseña es toda la defensa.
  **Sello Libre usa sal e IV aleatorios.** La estructura es idéntica y los lectores toman
  sal e IV del archivo (OpenSSL lo hace), así que debe ser compatible. Se confirma con un
  PAC en la validación final.
- Hay una rama AES-256 en el código, sin usar: el modo está fijo en 1 (3DES).

WebCrypto no tiene 3DES → `node-forge` para 3DES y ASN.1; PBKDF2 sí está en WebCrypto.

## `.req`

PKCS#10 en DER, firmado con **`sha1WithRSAEncryption`**. `openssl req -verify` pasa. ✔

Salida real (`moral.req`), sin la llave pública ni la firma:

```
SEQUENCE
  SEQUENCE
    INTEGER 0
    SEQUENCE                                      ← subject, un atributo por RDN
      SET { x500UniqueIdentifier   PRINTABLESTRING  "EKU9003173C9 / CACX7605101P8" }
      SET { serialNumber           PRINTABLESTRING  " / XEXX010101HNEXXXA4" }
      SET { organizationName       UTF8STRING       "ESCUELA KEMPER URGATE SA DE CV" }
      SET { organizationalUnitName UTF8STRING       "Sucursal Ñuñoa" }
    SEQUENCE { rsaEncryption NULL, BIT STRING (RSA 2048) }
    [0]                                           ← atributos
      SEQUENCE { challengePassword  SET { PRINTABLESTRING "HJoZp3DoOWeqaL/PFdvzbZZgMTo=" } }
  SEQUENCE { sha1WithRSAEncryption NULL }
  BIT STRING                                      ← firma
```

### Subject

| # | Atributo | OID | Tipo | Valor |
|---|---|---|---|---|
| 1 | x500UniqueIdentifier | 2.5.4.45 | PrintableString | ver tabla de abajo |
| 2 | serialNumber | 2.5.4.5 | PrintableString | ver tabla de abajo |
| 3 | commonName **u** organizationName | 2.5.4.3 / 2.5.4.10 | UTF8String | nombre, denominación o razón social |
| 4 | organizationalUnitName | 2.5.4.11 | UTF8String | sucursal o unidad (máx. 64) |

- **CN** si el RFC del contribuyente tiene 13 caracteres (persona física), **O** si tiene 12
  (persona moral). Certifica decide con el primer tramo antes de `/`.
- **No hay `emailAddress`**: el correo solo va en el requerimiento de e.firma.
- El separador es exactamente `" / "` (espacio, diagonal, espacio; verificado en los bytes
  del `.class`).

| Caso | x500UniqueIdentifier | serialNumber | Fixture |
|---|---|---|---|
| Física sin representante | `RFC` | `CURP` | `fisica` |
| Física con representante | `RFC / RFC_RL` | `CURP / CURP_RL` | `fisica-rl` |
| Moral (con representante) | `RFC / RFC_RL` | ` / CURP_RL` (empieza con espacio) | `moral` |

PrintableString no admite `Ñ` ni `&`, que pueden aparecer en un RFC (p. ej. `ÑAÑ…`, `&`).
Pendiente ver qué hace el SAT con esos RFC; en v1, avisar si el RFC trae esos caracteres.

### Nombre con acentos: bug de Certifica en Mac/Linux

Certifica pasa el nombre por `new String(nombre.getBytes("ISO-8859-1"))`. Con Java en Cp1252
(Windows) queda igual: `MARÍA PRUEBA ÑANDÚ`. Con Java en UTF-8 (Mac/Linux, y cualquier
Java ≥ 18) queda `MAR�A PRUEBA �AND�` (comprobado con `-Dfile.encoding=UTF-8`). Las
referencias se generaron con `-Dfile.encoding=Cp1252`, como en Windows. **Sello Libre
codifica el UTF8String directamente**, que equivale al comportamiento en Windows.
(La sucursal no pasa por esa conversión y siempre sale bien.)

### challengePassword

```
U = valor del x500UniqueIdentifier
challengePassword = base64(SHA1(U + base64(SHA1(U + U))))
```

Verificado contra las referencias (`CACX7605101P8` → `g3dhTGuMM+KZoCQ37nuuG9IUzKk=`,
`EKU9003173C9 / CACX7605101P8` → `HJoZp3DoOWeqaL/PFdvzbZZgMTo=`). **No lleva la contraseña
de la llave**; es un valor fijo derivado del RFC. Se replica tal cual.

Sin extensiones (`extensionRequest`).

## `.sdg` (solicitud ensobretada): lo que se sube a CertiSAT

**CertiSAT no recibe el `.req`.** Pide el `.sdg`, y Certifica nunca guarda el `.req` del CSD
suelto: escribe solo `CSD_….key` y `CSD_….sdg`. (El `.req` suelto es el de la e.firma, no el del
CSD.) Para armar el `.sdg`, Certifica pide la e.firma del contribuyente: `.cer`, `.key` y su
contraseña (pantalla `mx.sat.gob.a.c`, acción `siguiente_firmar`).

Clases: `mx.a.a.a.i` (CSolicitudSellos) arma el ZIP y llama a `mx.a.a.a.b` (CEnsobretado) →
`mx.a.a.a.a.d` modo 19 → `mx.a.a.a.a.a.c`, que usa `CMSSignedDataStreamGenerator` de
BouncyCastle con `addSigner(llave, cert, DIGEST_SHA1)` y `open(out, true)` (contenido adentro).
Referencia: `test/fixtures/fisica.sdg`, generado con `tools/referencia/GenerarSobre.java`.

### Contenido: un ZIP

`java.util.zip.ZipOutputStream` con una entrada por requerimiento (Certifica permite varios):

- Entrada **deflate** (método 8), versión 20, banderas `0x0808`: bit 3 (tamaños y CRC en un
  descriptor de datos `PK\x07\x08` después de los datos; en el encabezado local van en cero) y
  bit 11 (nombre en UTF-8). Hora y fecha DOS en hora local. Sin campos extra ni comentario.
- Nombre de la entrada (`mx.sat.gob.b.f`):
  `CSD_<sucursal>_<RFC>_<yyyyMMdd>_<HHmmss>s.req`. La sucursal pasa por `mx.sat.gob.f.m.e`
  (quita acentos: `[ÀÁÂÃÄÅ]→A`, etc.) y los espacios se cambian por `_`. Ojo con la `s` antes
  de `.req`: es literal.
- El contenido de la entrada es el `.req` DER, idéntico al que se describe arriba.

### Sobre: CMS SignedData en BER de longitud indefinida

```
ContentInfo (BER, longitud indefinida)
  contentType     signedData (1.2.840.113549.1.7.2)
  [0] SignedData (indefinida)
    version       1
    digestAlgorithms  SET { sha1, NULL }
    encapContentInfo (indefinida)
      eContentType  data (1.2.840.113549.1.7.1)
      [0] (indefinida)
        OCTET STRING construido (indefinido)
          OCTET STRING  <el ZIP completo, un solo fragmento>
    [0] certificates (indefinida)  el certificado de la e.firma, tal cual
    signerInfos   SET {
      SignerInfo
        version   1
        sid       IssuerAndSerialNumber del certificado de la e.firma
        digestAlgorithm   sha1, NULL
        [0] signedAttrs   contentType = data, signingTime (UTCTime), messageDigest = SHA-1(ZIP)
        signatureAlgorithm  rsaEncryption, NULL
        signature   RSA PKCS#1 v1.5 con SHA-1 sobre los signedAttrs (como SET, DER)
    }
```

Sin CRLs. Los atributos firmados van en orden DER del SET (contentType, signingTime,
messageDigest). `openssl cms -verify -noverify -inform DER` lo verifica y extrae el ZIP.

### De dónde salen los datos del `.req`: de la e.firma

En el trámite de CSD, Certifica **no deja escribir** nombre, RFC ni CURP: primero pide el `.cer`
de la e.firma y copia sus datos (`mx.sat.gob.b.c` → `mx.sat.gob.f.e`, ver
`tools/referencia/DatosEfirma.java`). CertiSAT lo exige: si no coinciden, rechaza el `.sdg` con
«Requerimiento de Sellos generado con datos diferentes del certificado que lo ensobreta»
(nos pasó el 2026-12-16, en la primera prueba real, por haber pedido los datos a mano).

| Dato del `.req`        | Sale del certificado de la e.firma                                   |
| ---------------------- | -------------------------------------------------------------------- |
| Nombre (CN u O)        | CN (2.5.4.3), tal cual; en persona moral va en O pero sale del CN    |
| RFC                    | `x500UniqueIdentifier` (2.5.4.45) antes de la primera `/`, sin espacios a los lados |
| RFC del representante  | `x500UniqueIdentifier` después de la `/` (si no hay `/`, no hay representante) |
| CURP                   | `serialNumber` (2.5.4.5) antes de la `/`, sin espacios                |
| CURP del representante | `serialNumber` después de la `/`                                      |

Con la e.firma de una persona moral (`EKU9003173C9 / CACX7605101P8`, `serialNumber` =
` / XEXX010101HNEXXXA4`) Certifica da RFC `EKU9003173C9`, CURP vacía y representante
`CACX7605101P8` / `XEXX010101HNEXXXA4`; con eso arma el subject de siempre (sección `.req`).

### Lo que valida Certifica de la e.firma

Solo que la contraseña abra la llave (`ERR_M07`: «La contraseña de la clave privada que ingresó
no corresponde…») y que la llave corresponda al certificado (`ERR_M06`). No revisa el RFC, la
vigencia ni que sea e.firma y no un CSD. Sello Libre revisa además las tres cosas, para avisar
antes de que el SAT lo rechace.

## Otras cosas que hace Certifica y nosotros no

- Genera varios CSD en una corrida (lista de sucursales, cada una con su contraseña).
  v1: uno a la vez.
- Trae un cliente HTTP y URLs cifradas (envío de archivos de renovación de e.firma, liga a
  CertiSAT). Sello Libre no se conecta a nada.

## Pendiente (solo se puede con el SAT real)

1. ~~Que CertiSAT Web acepte un `.sdg` de Sello Libre~~: aceptado el 2026-12-16 (persona
   física, SHA-1, datos tomados de la e.firma); el SAT emitió el `.cer`.
2. Que un PAC acepte el `.key` con sal e IV aleatorios.
3. Si CertiSAT acepta un `.req` firmado con SHA-256 (opcional; por ahora SHA-1 como Certifica).
4. Cómo se comportan los RFC con `Ñ` o `&` (PrintableString no los admite).
