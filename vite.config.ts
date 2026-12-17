import { createHash } from "node:crypto";
import { readdirSync, readFileSync, renameSync, rmSync } from "node:fs";
import { resolve } from "node:path";
import { defineConfig, type Plugin } from "vitest/config";

/**
 * Política de seguridad del sitio: la página no puede conectarse a nada
 * (connect-src 'none') ni cargar scripts o estilos de otro origen. Va en un <meta> para
 * que también la lleve la copia guardada; nginx manda la misma como header (más
 * frame-ancestors, que en <meta> no se puede). Solo en el build: el servidor de
 * desarrollo de Vite necesita su websocket.
 */
const DIRECTIVAS_COMUNES = ["default-src 'none'", "connect-src 'none'", "form-action 'none'", "base-uri 'none'"];

export const CSP = [
  ...DIRECTIVAS_COMUNES,
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "manifest-src 'self'",
  "worker-src 'self'",
].join("; ");

const META_CHARSET = '<meta charset="utf-8" />';
const metaCsp = (csp: string) => `${META_CHARSET}\n    <meta http-equiv="Content-Security-Policy" content="${csp}" />`;

function csp(): Plugin {
  return {
    name: "sello-libre:csp",
    apply: (_, env) => env.command === "build" && env.mode !== "unarchivo",
    transformIndexHtml: (html) => html.replace(META_CHARSET, metaCsp(CSP)),
  };
}

/** Archivos de public/ que leen buscadores y redes, no la página: no van en la caché offline. */
const SOLO_PARA_BUSCADORES = new Set(["robots.txt", "sitemap.txt", "vista-previa.png"]);

/**
 * Service worker escrito a mano: precarga todos los archivos del build y después los
 * sirve desde la caché, así la página funciona sin internet. El nombre de la caché
 * cambia con el contenido, y al activarse una versión nueva se borran las viejas.
 */
function serviceWorker(): Plugin {
  return {
    name: "sello-libre:sw",
    apply: (_, env) => env.command === "build" && env.mode !== "unarchivo",
    generateBundle: {
      order: "post", // después de que Vite emite index.html, para incluirlo en la versión
      handler(_, bundle) {
        const publicos = readdirSync(resolve(import.meta.dirname, "public"))
          .filter((f) => !SOLO_PARA_BUSCADORES.has(f))
          .sort();
        const archivos = [
          "./",
          ...Object.keys(bundle).filter((f) => !f.endsWith(".map")),
          ...publicos,
        ].map((f) => (f.startsWith("./") ? f : `./${f}`));

        const hash = createHash("sha256");
        for (const [nombre, salida] of Object.entries(bundle).sort(([a], [b]) => a.localeCompare(b))) {
          if (nombre.endsWith(".map")) continue;
          hash.update(nombre);
          hash.update(salida.type === "chunk" ? salida.code : salida.source);
        }
        for (const f of publicos) {
          hash.update(f);
          hash.update(readFileSync(resolve(import.meta.dirname, "public", f)));
        }
        const version = hash.digest("hex").slice(0, 12);

        this.emitFile({
          type: "asset",
          fileName: "sw.js",
          source: `// Generado en el build (vite.config.ts). Sin peticiones a terceros: solo este sitio.
const CACHE = "sello-libre-${version}";
const ARCHIVOS = ${JSON.stringify(archivos, null, 2)};

self.addEventListener("install", (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(ARCHIVOS)).then(() => self.skipWaiting()));
});

self.addEventListener("activate", (e) => {
  e.waitUntil(
    caches
      .keys()
      .then((ks) => Promise.all(ks.filter((k) => k.startsWith("sello-libre-") && k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim()),
  );
});

self.addEventListener("fetch", (e) => {
  const url = new URL(e.request.url);
  if (e.request.method !== "GET" || url.origin !== self.location.origin) return;
  e.respondWith(
    (async () => {
      // ignoreVary: el <script crossorigin> manda Origin y la respuesta guardada puede traer Vary.
      const guardado = await caches.match(e.request, { ignoreSearch: true, ignoreVary: true });
      if (guardado) return guardado;
      if (e.request.mode === "navigate") {
        const inicio = await caches.match("./", { ignoreVary: true });
        if (inicio) return inicio;
      }
      return fetch(e.request);
    })(),
  );
});
`,
        });
      },
    },
  };
}

/**
 * Modo "unarchivo": todo en un solo HTML (JS y CSS en línea) para guardarlo y abrirlo con
 * doble clic, sin servidor ni internet. Como no hay 'self' en file://, la CSP autoriza el
 * script y el estilo por su hash SHA-256. Se escribe como dist/sello-libre.html.
 */
const DIR_UNARCHIVO = "dist-unarchivo";

function unArchivo(): Plugin {
  const sha = (texto: string) => `'sha256-${createHash("sha256").update(texto).digest("base64")}'`;
  return {
    name: "sello-libre:unarchivo",
    apply: (_, env) => env.command === "build" && env.mode === "unarchivo",
    transformIndexHtml: {
      order: "post",
      handler(html, ctx) {
        const bundle = ctx.bundle!;
        let js = "";
        let css = "";
        for (const [nombre, salida] of Object.entries(bundle)) {
          if (salida.type === "chunk" && salida.isEntry) js = salida.code;
          else if (salida.type === "asset" && nombre.endsWith(".css")) css = String(salida.source);
          else continue;
          delete bundle[nombre];
        }
        js = js.replaceAll("</script", "<\\/script").replaceAll("<!--", "<\\!--");
        css = css.replaceAll("</style", "<\\/style");

        const politica = [...DIRECTIVAS_COMUNES, `script-src ${sha(js)}`, `style-src ${sha(css)}`, "img-src data:"].join("; ");
        const favicon = `data:image/svg+xml,${encodeURIComponent(
          '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="14" fill="#0b5d6b"/><circle cx="32" cy="32" r="16.6" fill="none" stroke="#fff" stroke-width="4.5"/><circle cx="32" cy="32" r="6.4" fill="#fff"/></svg>',
        )}`;

        return html
          // La copia descargable no debe competir en buscadores con la página.
          .replace(META_CHARSET, `${metaCsp(politica)}\n    <meta name="robots" content="noindex" />`)
          .replace(/<link rel="manifest"[^>]*>\s*/, "")
          .replace(/<link rel="apple-touch-icon"[^>]*>\s*/, "")
          .replace(/<link rel="icon"[^>]*>/, `<link rel="icon" href="${favicon}" />`)
          .replace(/<script type="module"[^>]*><\/script>/, () => `<script type="module">${js}</script>`)
          .replace(/<link rel="stylesheet"[^>]*>/, () => `<style>${css}</style>`);
      },
    },
    closeBundle() {
      renameSync(resolve(import.meta.dirname, DIR_UNARCHIVO, "index.html"), resolve(import.meta.dirname, "dist", "sello-libre.html"));
      rmSync(resolve(import.meta.dirname, DIR_UNARCHIVO), { recursive: true, force: true });
    },
  };
}

export default defineConfig(({ mode }) => {
  const unarchivo = mode === "unarchivo";
  return {
    base: "./",
    plugins: [csp(), serviceWorker(), unArchivo()],
    publicDir: unarchivo ? false : "public",
    build: {
      target: "es2022",
      outDir: unarchivo ? DIR_UNARCHIVO : "dist",
      sourcemap: !unarchivo,
      assetsInlineLimit: unarchivo ? Number.MAX_SAFE_INTEGER : 4096,
      cssCodeSplit: !unarchivo,
      modulePreload: { polyfill: false }, // el polyfill es un script en línea que la CSP bloquearía
    },
    test: {
      include: ["test/**/*.test.ts"],
      environment: "node",
    },
  };
});
