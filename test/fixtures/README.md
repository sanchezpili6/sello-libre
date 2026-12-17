# Referencias de Certifica

Salidas reales de Certifica V 4.10, generadas con `tools/referencia/GenerarReferencia.java`
(llama a las clases de Certifica sin su interfaz) y `-Dfile.encoding=Cp1252`, para que se
comporten como en Windows. Son **datos ficticios**: RFC de pruebas públicos del SAT (y uno inventado con dígito verificador válido, GOMA800101AB6), CURP
genéricas y la contraseña `12345678a`. Ningún CSD real sale de estos archivos.

| Archivo | RFC | CURP | Representante legal (RFC / CURP) | Nombre | Sucursal |
|---|---|---|---|---|---|
| `fisica.*` | CACX7605101P8 | XEXX010101HNEXXXA4 | — | MARÍA PRUEBA ÑANDÚ | Matriz Coyoacán |
| `fisica-rl.*` | CACX7605101P8 | XEXX010101HNEXXXA4 | GOMA800101AB6 / XEXX010101MNEXXXA4 | MARÍA PRUEBA ÑANDÚ | Matriz |
| `moral.*` | EKU9003173C9 | — | CACX7605101P8 / XEXX010101HNEXXXA4 | ESCUELA KEMPER URGATE SA DE CV | Sucursal Ñuñoa |

Para regenerarlas (cambian llaves y firmas, la estructura no), desde la raíz del repo:

```bash
javac -d /tmp/ref tools/referencia/GenerarReferencia.java
```

```bash
java -Dfile.encoding=Cp1252 -cp "/tmp/ref:reference/Certifica.jar" GenerarReferencia test/fixtures/fisica CACX7605101P8 XEXX010101HNEXXXA4 'MARÍA PRUEBA ÑANDÚ' 'Matriz Coyoacán' 12345678a
```

### `.sdg` y e.firma de prueba

`efirma.cer` y `efirma.key` son una **e.firma inventada** (autofirmada con OpenSSL, RFC
CACX7605101P8, contraseña `12345678a`): solo sirve para firmar el sobre de prueba.
**Vence el 16 de diciembre de 2030**: desde entonces las pruebas fallarán con «Tu e.firma
venció» y habrá que generar otra (mismo comando de OpenSSL) y volver a generar `fisica.sdg`.
`fisica.sdg` lo generó Certifica con esa e.firma y `fisica.req`:

```bash
openssl req -x509 -newkey rsa:2048 -nodes -keyout /tmp/ef.pem -days 1460 -sha256 -subj "/CN=MARIA PRUEBA NANDU/name=MARIA PRUEBA NANDU/O=MARIA PRUEBA NANDU/C=MX/emailAddress=prueba@example.com/x500UniqueIdentifier=CACX7605101P8/serialNumber=XEXX010101HNEXXXA4" -outform DER -out test/fixtures/efirma.cer
```

```bash
openssl pkcs8 -topk8 -in /tmp/ef.pem -v2 des3 -v2prf hmacWithSHA1 -iter 2048 -outform DER -out test/fixtures/efirma.key -passout pass:12345678a
```

`efirma-moral.cer` / `.key` son la e.firma inventada de una persona moral (misma contraseña),
con los datos como los pone el SAT: `x500UniqueIdentifier=EKU9003173C9 / CACX7605101P8` y
`serialNumber= / XEXX010101HNEXXXA4`:

```bash
openssl req -x509 -newkey rsa:2048 -nodes -keyout /tmp/efm.pem -days 1460 -sha256 -subj "/CN=ESCUELA KEMPER URGATE SA DE CV/name=ESCUELA KEMPER URGATE SA DE CV/O=ESCUELA KEMPER URGATE SA DE CV/C=MX/emailAddress=prueba@example.com/x500UniqueIdentifier=EKU9003173C9 \/ CACX7605101P8/serialNumber= \/ XEXX010101HNEXXXA4" -outform DER -out test/fixtures/efirma-moral.cer
```

```bash
openssl pkcs8 -topk8 -in /tmp/efm.pem -v2 des3 -v2prf hmacWithSHA1 -iter 2048 -outform DER -out test/fixtures/efirma-moral.key -passout pass:12345678a
```

Qué datos saca Certifica de cada e.firma (lo que comparan las pruebas de `generar.test.ts`):

```bash
javac -d /tmp/ref tools/referencia/DatosEfirma.java
```

```bash
java -cp "/tmp/ref:reference/Certifica.jar" DatosEfirma test/fixtures/efirma.cer test/fixtures/efirma-moral.cer
```

```bash
javac -d /tmp/ref tools/referencia/GenerarSobre.java
```

```bash
java -cp "/tmp/ref:reference/Certifica.jar" GenerarSobre test/fixtures/fisica.sdg test/fixtures/efirma.cer test/fixtures/efirma.key 12345678a CSD_Matriz_Coyoacan_CACX7605101P8_20261216_183012s.req test/fixtures/fisica.req
```

Las pruebas comparan la estructura ASN.1 contra estos archivos, sin comparar llaves, firmas,
sal ni IV. Formato documentado en `docs/formato-sat.md`.
