# Despliegue de Sello Libre en `sello.sanchezpili.com`

Sitio estático servido por el nginx del droplet (el mismo de `sanchezpili.com` y
`kof.sanchezpili.com`). GitHub Actions compila, prueba y sube `dist/` con rsync; las
configs de nginx de esta carpeta se aplican a mano.

Droplet: `104.236.198.124`. Los pasos con `root@` se corren desde tu Mac.

## 1. DNS (Namecheap)

Advanced DNS → agrega un registro **A**: host `sello`, valor `104.236.198.124`, TTL automático.
(Si ya existe un comodín `*` apuntando al droplet, no hace falta).

Comprueba que ya resuelve antes de pedir el certificado:

```bash
dig +short sello.sanchezpili.com
```

## 2. Directorio y usuario

El usuario `deploy` ya existe (lo usa la página personal). Solo falta el directorio:

```bash
ssh root@104.236.198.124 'install -d -o deploy -g deploy -m 755 /var/www/sello-libre && which rrsync || apt-get install -y rsync'
```

En Ubuntu, `rrsync` viene con el paquete `rsync` (`/usr/bin/rrsync`, rsync ≥ 3.2.4).

## 3. nginx

```bash
scp deploy/sello.sanchezpili.com.conf deploy/sello-libre-headers.conf root@104.236.198.124:/tmp/
```

```bash
ssh root@104.236.198.124 '
  install -d /etc/nginx/snippets &&
  mv /tmp/sello-libre-headers.conf /etc/nginx/snippets/ &&
  mv /tmp/sello.sanchezpili.com.conf /etc/nginx/sites-available/sello.sanchezpili.com &&
  ln -sf /etc/nginx/sites-available/sello.sanchezpili.com /etc/nginx/sites-enabled/ &&
  nginx -t && systemctl reload nginx'
```

En el servidor queda sin `.conf`, igual que `sanchezpili.com` y `kof.sanchezpili.com`.

## 4. Certificado

Agrega el subdominio al certificado que ya existe. `--expand` necesita **todos** los
dominios que ya tiene más el nuevo; según la guía de la página personal son estos tres,
pero confírmalo primero:

```bash
ssh root@104.236.198.124 'certbot certificates'
```

```bash
ssh root@104.236.198.124 'certbot --nginx --cert-name sanchezpili.com --expand -d sanchezpili.com -d www.sanchezpili.com -d kof.sanchezpili.com -d sello.sanchezpili.com'
```

Y que la renovación siga funcionando:

```bash
ssh root@104.236.198.124 'certbot renew --dry-run'
```

Certbot agrega el bloque 443 y la redirección desde 80. Revisa que no haya duplicado el
`server` y que los `include` de headers sigan dentro de las `location`:

```bash
ssh root@104.236.198.124 'nginx -T 2>/dev/null | sed -n "/server_name sello/,/^}/p"'
```

## 5. Llave de despliegue (propia de este repo, restringida)

Una llave nueva, solo para este repo. En el servidor queda atada a `rrsync`: solo puede
copiar archivos dentro de `/var/www/sello-libre`, sin shell ni otros directorios.

```bash
ssh-keygen -t ed25519 -f ~/.ssh/sello_libre_deploy -C "github-actions-sello-libre" -N ""
```

```bash
printf 'command="rrsync /var/www/sello-libre",restrict %s\n' "$(cat ~/.ssh/sello_libre_deploy.pub)" | ssh root@104.236.198.124 'cat >> /home/deploy/.ssh/authorized_keys'
```

Prueba. La primera debe listar el directorio (vacío: una sola línea con `.`). La segunda
debe **fallar** con `rrsync error: SSH_ORIGINAL_COMMAND does not run rsync`: eso confirma
que la llave no abre shell.

```bash
rsync -e "ssh -i ~/.ssh/sello_libre_deploy -o IdentitiesOnly=yes" deploy@104.236.198.124:
```

```bash
ssh -i ~/.ssh/sello_libre_deploy -o IdentitiesOnly=yes deploy@104.236.198.124 id
```

> En la Mac, `/usr/bin/rsync` es `openrsync`. Si la primera prueba da un error de protocolo,
> instala el de Homebrew (`brew install rsync`), corre `rehash` y comprueba que
> `which rsync` diga `/opt/homebrew/bin/rsync`.

## 6. Secrets y variable en GitHub

Repo → Settings → Secrets and variables → Actions:

| Tipo | Nombre | Valor |
|---|---|---|
| Secret | `DEPLOY_HOST` | `104.236.198.124` |
| Secret | `DEPLOY_KEY` | `pbcopy < ~/.ssh/sello_libre_deploy` (la **privada**, completa) |
| Secret | `DEPLOY_KNOWN_HOSTS` | salida de `ssh-keyscan -t ed25519 104.236.198.124` |
| Variable | `DESPLEGAR` | `si` (cuando los pasos 1–5 funcionen) |

Mientras `DESPLEGAR` no valga `si`, el workflow solo prueba y compila.

Opcional: en Settings → Environments → `produccion`, limita el despliegue a la rama `main`.

## 7. Primer despliegue

GitHub → Actions → **Sitio** → Run workflow (rama `main`). El paso «Comprobar lo publicado»
descarga `index.html`, `sello-libre.html` y `sw.js` del sitio y compara su SHA-256 con lo
que se acaba de compilar.

Después, desde fuera:

- https://securityheaders.com/?q=sello.sanchezpili.com (meta: A+)
- https://developer.mozilla.org/en-US/observatory (meta: A+)
- DevTools → Application: manifest sin errores y service worker activo.

## 8. Releases

```bash
git tag v0.1.0
```

```bash
git push origin v0.1.0
```

El workflow crea el GitHub Release con `sello-libre.html` y `SHA256SUMS`. Los mismos hashes
deben coincidir con lo que sirve el sitio (`/SHA256SUMS` también se publica).

## Qué hace cada header

| Header | Para qué |
|---|---|
| `Content-Security-Policy` | Ni scripts ni estilos ajenos, y `connect-src 'none'`: la página no puede mandar nada a ningún servidor. Igual que el `<meta>` del build, más `frame-ancestors 'none'`. |
| CSP de `/sw.js` | El service worker se rige por los headers de su propio archivo; necesita `connect-src 'self'` para guardar el sitio en caché. |
| `Strict-Transport-Security` | Siempre HTTPS. Sin `includeSubDomains` para no afectar a otros subdominios. |
| `Cross-Origin-Opener-Policy` / `-Resource-Policy` | Aísla la página de otras ventanas y sitios. |
| `Referrer-Policy: no-referrer` | Los enlaces a GitHub no revelan desde dónde vienen. |
| `Cache-Control` | HTML y `sw.js` siempre se revalidan; `/assets/*` (con hash) es inmutable. |
| `Content-Disposition` en `sello-libre.html` | Se descarga en vez de abrirse. |
| `access_log off` | No se guardan IPs de quien usa la herramienta. |
