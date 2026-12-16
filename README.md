# Sello Libre

Genera en tu navegador lo necesario para tramitar un **Certificado de Sello Digital (CSD)**
del SAT: la llave privada (`.key`) y el requerimiento (`.req`). Sirve en Mac, Linux y
Windows, sin instalar Java ni Certifica.

- **Nada sale de tu computadora.** No hay servidor: la llave se crea y se cifra en el
  navegador, y la página tiene prohibido conectarse a internet (CSP `connect-src 'none'`).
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

- `src/crypto/`: llaves, `.key` (PKCS#8 cifrado) y `.req` (PKCS#10).
- `src/sat/`: validación de RFC/CURP y armado de los datos del SAT.
- `docs/formato-sat.md`: el formato exacto que produce Certifica y cómo se obtuvo.
- `test/fixtures/`: salidas reales de Certifica con datos ficticios.

## Licencia

MIT.
