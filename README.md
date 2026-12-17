# Sello Libre

Genera en tu navegador lo necesario para tramitar un **Certificado de Sello Digital (CSD)**
del SAT: la llave privada (`.key`) y la solicitud firmada con tu e.firma (`.sdg`) que se
sube a CertiSAT Web. Sirve en Mac, Linux y Windows, sin instalar Java ni Certifica.

- **Nada sale de tu computadora.** No hay servidor: la llave se crea y se cifra, y la
  solicitud se firma con tu e.firma, todo en el navegador. La página tiene prohibido
  conectarse a internet (CSP `connect-src 'none'`).
- **Funciona sin internet.** Se puede instalar como app o descargar como un solo `.html`.
- **Código abierto.** Cada versión publica el hash de los archivos para que cualquiera
  compruebe que lo que se sirve es lo que está aquí.

Herramienta independiente, sin relación con el SAT.

> En construcción. Todavía no la uses para un trámite real.

## Desarrollo

Requiere Node 22 (ver `.nvmrc`) y npm 11.

```bash
npm install
```

```bash
npm test
```

```bash
npm run build
```

`npm run build` deja en `dist/` el sitio (con su service worker) y `dist/sello-libre.html`,
la versión de un solo archivo. `npm run test:archivo` la abre en Chrome con `file://` y
genera un CSD de prueba.

- `src/crypto/`: llaves, `.key` (PKCS#8 cifrado), `.req` (PKCS#10) y `.sdg` (el `.req`
  en un ZIP, dentro de un CMS SignedData firmado con la e.firma).
- `src/sat/`: validación de RFC/CURP y armado de los datos del SAT.
- `docs/formato-sat.md`: el formato exacto que produce Certifica y cómo se obtuvo.
- `test/fixtures/`: salidas reales de Certifica con datos ficticios.

## Licencia

MIT.
