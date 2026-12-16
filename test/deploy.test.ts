// La CSP que manda nginx debe ser la misma que va en el <meta> del build.

import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { CSP } from "../vite.config";

const leer = (f: string) => readFileSync(new URL(`../deploy/${f}`, import.meta.url), "utf8");

describe("configuración de nginx", () => {
  const headers = leer("sello-libre-headers.conf");

  it("manda la misma CSP que el <meta>, más frame-ancestors", () => {
    const csp = headers.match(/add_header Content-Security-Policy "([^"]+)" always;/)?.[1];
    expect(csp).toBe(`${CSP}; frame-ancestors 'none'`);
  });

  it("cada location del sitio incluye los headers (salvo sw.js, que lleva su propia CSP)", () => {
    const sitio = leer("sello.sanchezpili.com.conf");
    const locations = [...sitio.matchAll(/location ([^{]+)\{([^}]*)\}/g)];
    expect(locations.length).toBeGreaterThanOrEqual(4);
    for (const [, ruta, cuerpo] of locations) {
      if (ruta!.trim() === "= /sw.js") {
        expect(cuerpo).toContain(`Content-Security-Policy "default-src 'none'; connect-src 'self'"`);
      } else {
        expect(cuerpo, ruta).toContain("include snippets/sello-libre-headers.conf;");
      }
    }
  });

  it("no guarda bitácora de visitas", () => {
    expect(leer("sello.sanchezpili.com.conf")).toMatch(/^\s*access_log off;/m);
  });
});
