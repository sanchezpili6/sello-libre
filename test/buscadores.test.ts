// Lo que leen buscadores y redes apunta a una sola URL, y la copia descargable no se indexa.

import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

const leer = (f: string) => readFileSync(new URL(`../${f}`, import.meta.url), "utf8");
const URL_SITIO = "https://sello.sanchezpili.com/";

describe("buscadores", () => {
  const html = leer("index.html");

  it("canonical, og:url y sitemap dicen la misma URL", () => {
    expect(html).toContain(`<link rel="canonical" href="${URL_SITIO}" />`);
    expect(html).toContain(`<meta property="og:url" content="${URL_SITIO}" />`);
    expect(leer("public/sitemap.txt").trim()).toBe(URL_SITIO);
    expect(leer("public/robots.txt")).toContain(`Sitemap: ${URL_SITIO}sitemap.txt`);
  });

  it("la imagen de vista previa existe y mide 1200×630", () => {
    const png = readFileSync(new URL("../public/vista-previa.png", import.meta.url));
    expect([png.readUInt32BE(16), png.readUInt32BE(20)]).toEqual([1200, 630]);
    expect(html).toContain(`content="${URL_SITIO}vista-previa.png"`);
  });
});
