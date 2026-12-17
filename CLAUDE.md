# Sello Libre: generador de CSD sin Windows (proyecto sin fines de lucro)

## Qué es
Una página web estática que reemplaza a Certifica, el programa .jar del SAT, para generar
lo necesario para tramitar un Certificado de Sello Digital (CSD): la llave privada (.key)
y la solicitud firmada con la e.firma (.sdg), que es lo que pide CertiSAT Web. Es para la gente que no tiene Windows o se desespera con el SAT.
No se monetiza. Objetivo: que funcione, que sea confiable y que se entienda.

Vive en **`sello.sanchezpili.com`** (nombre provisional, confirmar), servida como archivos
estáticos por el nginx del droplet, igual que la página personal.

## Principios (no negociables)
- **Nada sale del navegador.** Sin backend, sin analytics, sin fuentes ni scripts de
  terceros, sin llamadas de red al generar. La llave privada nunca viaja a ningún servidor.
  Lo garantiza la CSP (`connect-src 'none'`), no solo la buena intención.
- **Funciona sin internet.** Instalable como PWA (service worker escrito a mano, sin
  plugin) y, además, descargable como **un solo `.html`** que se abre con doble clic.
  Sin CDNs: todo empaquetado.
- **Código abierto y auditable.** Repo público, dependencias mínimas, build reproducible
  (lockfile, Node fijado, `SOURCE_DATE_EPOCH`). Cada release publica el SHA-256 del bundle
  y del `.html` descargable; GitHub Actions compila y cualquiera puede recompilar y comparar.
- **No se hace pasar por el SAT.** Sin logos ni colores institucionales. Aviso visible:
  herramienta independiente, sin relación con el SAT.

## Alcance v1
El formato exacto está en **`docs/formato-sat.md`** (sacado del bytecode de Certifica 4.10).

1. Formulario: e.firma (`.cer`, `.key`, contraseña), nombre de la sucursal/unidad (máx. 64)
   y contraseña de la llave (8–256 caracteres, **solo ASCII**, con confirmación y medidor).
   **Nombre, RFC, CURP y representante no se escriben: salen del `.cer` de la e.firma**, como
   en Certifica; CertiSAT rechaza el `.sdg` si no coinciden («datos diferentes del certificado
   que lo ensobreta»). Se muestran en cuanto se elige el `.cer`. Persona física o moral se
   deduce del RFC (12 = moral). Ver `docs/formato-sat.md`.
2. Generar par RSA 2048 con WebCrypto (`RSASSA-PKCS1-v1_5`, extractable).
3. Exportar `.key`: PKCS#8 `EncryptedPrivateKeyInfo` DER, PBES2 + PBKDF2-HMAC-SHA1
   (2048 iteraciones, sal de 8 bytes) + **DES-EDE3-CBC**. WebCrypto no tiene 3DES: PBKDF2
   con WebCrypto, 3DES y ASN.1 con `node-forge`. **Sal e IV aleatorios** (Certifica los usa
   casi constantes; ver el documento): misma estructura, más seguro.
4. Exportar `.req`: PKCS#10 firmado con **SHA1withRSA** como Certifica (probar SHA-256 en un
   trámite real después, no antes). Subject: x500UniqueIdentifier, serialNumber, CN u O, OU.
   `challengePassword` = valor derivado del RFC (no lleva la contraseña).
   **El `.req` no se descarga**: CertiSAT no lo acepta suelto (el `.req` suelto solo se usa
   para tramitar la e.firma, no el CSD).
4b. Ensobretar: el `.req` va en un ZIP (como `java.util.zip`) dentro de un CMS SignedData
   BER firmado con SHA-1 y la **e.firma** de quien tramita (su `.cer`, `.key` y contraseña,
   se piden en el formulario y se borran al terminar). Antes de firmar se revisa: contraseña,
   que la llave corresponda al `.cer`, que no sea un CSD, vigencia y que su RFC sea el del
   contribuyente o el del representante. Ver `docs/formato-sat.md`, sección `.sdg`.
5. Descargar `.key` y `.sdg` con nombres claros (`CSD_<RFC>_<sucursal>.key` / `.sdg`), con
   `Blob` + `<a download>`. Después de descargar, borrar del estado la llave y la contraseña.
6. Guía paso a paso: subir el `.sdg` a CertiSAT Web con la e.firma, descargar el `.cer`,
   qué hacer con cada archivo y a quién (no) dárselo.
7. Herramienta extra: verificar que un `.cer` corresponde a un `.key` (todo local).

## Fuera de alcance (v2)
Convertir a .pem/.pfx para PACs, avisos de vencimiento, tramitar la e.firma (FIEL), inglés.

## Lo más delicado: compatibilidad exacta con el SAT
No inventar el formato: copiarlo de una salida real de Certifica. **Hecho:**
- `docs/formato-sat.md`: formato exacto del `.key`, del `.req` y del `.sdg`, con las rarezas
  de Certifica.
- `test/fixtures/`: referencias reales (física, física con representante, moral) con datos
  ficticios, generadas con `tools/referencia/GenerarReferencia.java`. Ese arnés llama a las
  clases de `reference/Certifica.jar` sin interfaz; el jar no se sube al repo.
- Las pruebas comparan la estructura ASN.1 de lo generado contra esas referencias, sin
  comparar llaves, firmas, sal ni IV.

## Arquitectura
```
src/
  crypto/   llaves.ts (RSA, WebCrypto) · pkcs8.ts (.key) · csr.ts (.req) · bytes.ts
            · verificar.ts (.cer ↔ .key, lectura de certificados) · efirma.ts (abrir y
            validar la e.firma) · zip.ts (ZIP como Java) · sobre.ts (CMS → .sdg)
  sat/      rfc.ts · curp.ts · subject.ts (armado del subject y challengePassword)
  ui/       fuerza.ts (medidor de contraseña) · nombres.ts (nombres de archivo)
  generar.ts  validación del formulario y orquestación (sin DOM)
  main.ts   conecta index.html con lo anterior · estilos.css
  crypto/forge.ts  carga solo asn1/des/aes/util de node-forge (bundle de 91 kB)
public/     manifest.webmanifest, íconos (generados con tools/iconos.mjs) · robots.txt,
            sitemap.txt y vista-previa.png (tools/vista-previa.html), fuera de la caché offline
test/       fixtures/ (incl. e.firma ficticia y fisica.sdg) · forma-asn1.ts · sdg.ts
            · *.test.ts (Vitest; openssl.test.ts usa openssl si existe)
tools/      referencia/ (GenerarReferencia y GenerarSobre con Certifica.jar) · iconos.mjs
            · probar-archivo.mjs
vite.config.ts  CSP en <meta>, service worker generado (dist/sw.js) y modo "unarchivo"
                (dist/sello-libre.html: JS y CSS en línea, CSP por hash SHA-256)
deploy/     sello.sanchezpili.com.conf · sello-libre-headers.conf (snippet) · DEPLOY.md
.github/workflows/sitio.yml  pruebas, build, despliegue (si vars.DESPLEGAR == 'si') y releases
```
Vite + TypeScript sin framework (la UI es un formulario y una guía; un framework no se paga).
`crypto/` no toca el DOM, para probarlo en Node con Vitest.

Entorno: Node 22+ (`.nvmrc`; en esta Mac, `~/.nvm/versions/node/v23.7.0`, porque el Node
por defecto de Homebrew es 18) y **npm 11** (`npx -y npm@11 install`): npm 10.9 truena con
`Cannot read properties of null (reading 'edgesOut')` al resolver Vitest 5. Dependencias
fijadas con versión exacta (`.npmrc`).

## Despliegue (droplet, mismo patrón que la página personal)
Contexto: nginx del host sirve `sanchezpili.com` desde `/var/www/sanchezpili` y
`kof.sanchezpili.com` por proxy a Docker. Certificado `sanchezpili.com` de certbot. Usuario
`deploy` con llave de rsync. Ver `../sanchezpili6/site/deploy/DEPLOY.md`.

1. **DNS** (Namecheap): registro `A` `sello` → IP del droplet (o el comodín `*` si ya existe).
2. **Droplet:** `/var/www/sello-libre`, propiedad de `deploy`. Config nginx estática en
   `deploy/sello.sanchezpili.com.conf` (puerto 80; certbot agrega 443). Ampliar el cert:
   `certbot --nginx --cert-name sanchezpili.com --expand -d … -d sello.sanchezpili.com`.
3. **Headers en nginx** (y CSP también en `<meta>` para que el `.html` descargado la lleve):
   - `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self';
     img-src 'self' data:; manifest-src 'self'; worker-src 'self'; connect-src 'none';
     form-action 'none'; base-uri 'none'; frame-ancestors 'none'`
   - `/sw.js` con su propia CSP (`connect-src 'self'`): el service worker necesita `fetch`
     para su precache y se rige por los headers de su propio archivo, no los de la página.
   - `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `Referrer-Policy:
     no-referrer`, `Permissions-Policy` restrictiva, `Cross-Origin-Opener-Policy: same-origin`.
   - `Cache-Control: no-cache` para `index.html`, `sw.js` y `sello-libre.html`; `immutable`
     para `/assets/*`. `sello-libre.html` con `Content-Disposition: attachment`.
   - `access_log off` (no hay nada que medir y así no guardamos IPs).
   - Comprobar la calificación en securityheaders.com y Mozilla Observatory.
4. **CI** (`.github/workflows/sitio.yml`): en push/PR → npm 11, pruebas (OpenSSL incluido),
   build con `SOURCE_DATE_EPOCH`, `test:archivo` en Chrome, `SHA256SUMS`. En push a `main` y
   con la variable `DESPLEGAR=si` → rsync en dos pasos (assets primero, luego el resto con
   `--delete-after --delay-updates`) y comprobación de que lo servido tiene el mismo SHA-256
   que el build. En tags `v*` → GitHub Release con `sello-libre.html` y `SHA256SUMS`. Llave
   propia de este repo, atada a `rrsync /var/www/sello-libre` en `authorized_keys`.
5. **Espejo:** GitHub Pages del mismo repo como respaldo si el droplet cae (opcional).

## Plan por fases
0. ~~`git init`, licencia, README~~ ✔ (2026-12-16; MIT). Falta crear el repo público en GitHub.
1. ~~**Referencia SAT**~~ ✔ (2026-12-16): formato documentado y fixtures generadas. Lo que
   falta solo se confirma con el SAT real (fase 6).
2. **Núcleo cripto con pruebas** ✔ (2026-12-16); la verificación `.cer`↔`.key` quedó
   probada con un CSD real emitido por el SAT. 51 pruebas: misma forma ASN.1 que Certifica en los tres
   casos, descifra las llaves de Certifica, OpenSSL abre y verifica lo nuestro.
3. **UI** ✔ (2026-12-16): formulario (física/moral/representante), validación en vivo,
   medidor, descargas, guía de CertiSAT, verificación .cer↔.key, dudas comunes, modo oscuro.
   Probado en el navegador con el build de producción: CSP activa, cero peticiones de red,
   lo generado pasa openssl y tiene la misma estructura que Certifica. Pendientes: revisar
   los pasos de la guía de CertiSAT contra el portal real (fase 6).
4. **Offline** ✔ (2026-12-16): bundle 317→91 kB (forge por módulos, verificar.ts sin
   forge.pki); PWA con service worker propio (precache, caché versionada por contenido,
   `ignoreVary`); `dist/sello-libre.html` de un solo archivo con CSP por hash. Probado:
   con el servidor apagado la PWA carga y genera; en Chrome real con `file://` genera sin
   red ni errores (`npm run test:archivo`). Formularios con `method="dialog"`: sin JS no se
   envía nada (antes el navegador intentaba mandar la contraseña en la URL; la CSP lo
   bloqueaba). Aviso claro si no hay WebCrypto. Falta probar `file://` en Safari y Firefox.
5. **Despliegue** ✔ (2026-12-16): en línea en https://sello.sanchezpili.com, desplegado por
   CI (environment `produccion`, solo `main`); release `v0.1.0` publicado y su
   `sello-libre.html` tiene el mismo SHA-256 que el servido. Antes, probado en local:
   la config pasa `nginx -t` en nginx 1.27 y manda todos los headers; Chrome real registra
   el service worker con esos headers y sin avisos en consola; el rsync del workflow contra
   un contenedor con `rrsync` sube y borra bien, y la llave no puede salir del directorio
   ni abrir shell. Dos builds seguidos dan bytes idénticos. actionlint sin errores.
   `test/deploy.test.ts` amarra la CSP de nginx a la de `vite.config.ts`.
6. **Validación real** (checklist de abajo) y luego difundir. En la primera prueba real
   (2026-12-16) salió que CertiSAT pide un `.sdg`, no el `.req`: se agregó la firma con la
   e.firma (`.sdg` con la misma forma que el de Certifica; OpenSSL lo verifica). En la
   segunda, CertiSAT lo rechazó por «datos diferentes del certificado que lo ensobreta»: los
   datos se pedían a mano; ahora salen de la e.firma, como en Certifica. En la tercera,
   CertiSAT aceptó el `.sdg` y emitió el certificado. Falta timbrar con un PAC.

## Validación antes de difundir
- [x] El `.key` abre con `openssl pkcs8 -inform DER -in x.key` usando la contraseña (test/openssl.test.ts).
- [x] El `.req` pasa `openssl req -verify` (test/openssl.test.ts).
- [x] El `.sdg` pasa `openssl cms -verify` contra el `.cer` de la e.firma y trae el mismo `.req`.
- [x] La estructura ASN.1 coincide con la referencia de Certifica (pruebas en verde).
- [x] Prueba real: tramitar un CSD propio con la herramienta en CertiSAT Web (2026-12-16:
      CertiSAT aceptó el `.sdg`, dio acuse y emitió el `.cer`; la verificación `.cer`↔`.key`
      de la página dice que corresponden y lee bien número, RFC, nombre, sucursal y vigencia).
- [ ] Timbrar una factura de prueba con un PAC usando ese CSD.
- [ ] DevTools → Network: cero peticiones al generar; la consola no muestra violaciones de CSP.
- [x] Funciona sin servidor (PWA en caché) y desde `file://` en Chrome.
- [ ] `sello-libre.html` desde `file://` en Safari y Firefox.
- [ ] Safari, Chrome y Firefox en Mac; Chrome/Edge en Windows; Safari en iPhone (al menos
      que no se rompa; descargar archivos en iOS es delicado).
- [x] Hash publicado del release = hash de lo que sirve `sello.sanchezpili.com` (v0.1.0).

## UX y tono
Todo en español, claro y sin jerga. Explicar qué es cada archivo, que la contraseña no se
puede recuperar y que el `.key` no se comparte con nadie (ni con el contador por correo sin
la contraseña aparte). Errores típicos: confundir CSD con e.firma, perder la contraseña,
subir el archivo equivocado (el `.key` en vez del `.sdg`), usar el `.cer` de un CSD en vez
del de la e.firma.

## Contexto de la autora
María del Pilar Sánchez: stack principal Python, React (TS/JS) y Vue. Mac con Apple Silicon.
Otros proyectos en el mismo droplet: página personal (`../sanchezpili6`), KOF (`../KOF`).
