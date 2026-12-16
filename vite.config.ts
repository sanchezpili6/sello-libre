import { defineConfig, type Plugin } from "vitest/config";

/**
 * Política de seguridad: la página no puede conectarse a nada (connect-src 'none'),
 * ni cargar scripts o estilos de otro origen. Va en un <meta> para que también la
 * lleve la copia descargada; nginx manda la misma como header (más frame-ancestors,
 * que en <meta> no se puede). Solo en el build: el servidor de desarrollo de Vite
 * necesita su websocket.
 */
export const CSP = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "manifest-src 'self'",
  "worker-src 'self'",
  "connect-src 'none'",
  "form-action 'none'",
  "base-uri 'none'",
].join("; ");

function csp(): Plugin {
  return {
    name: "sello-libre-csp",
    apply: "build",
    transformIndexHtml(html) {
      return html.replace(
        "<meta charset=\"utf-8\" />",
        `<meta charset="utf-8" />\n    <meta http-equiv="Content-Security-Policy" content="${CSP}" />`,
      );
    },
  };
}

export default defineConfig({
  base: "./",
  plugins: [csp()],
  build: {
    target: "es2022",
    sourcemap: true,
    modulePreload: { polyfill: false }, // el polyfill es un script en línea que la CSP bloquearía
  },
  test: {
    include: ["test/**/*.test.ts"],
    environment: "node",
  },
});
