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

Las pruebas comparan la estructura ASN.1 contra estos archivos, sin comparar llaves, firmas,
sal ni IV. Formato documentado en `docs/formato-sat.md`.
