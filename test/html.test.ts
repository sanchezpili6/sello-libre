// Garantías sobre index.html que no dependen del JavaScript.

import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

const html = readFileSync(new URL("../index.html", import.meta.url), "utf8");

describe("index.html", () => {
  it('todos los formularios usan method="dialog" (nunca envían datos, ni aunque falle el JS)', () => {
    const forms = html.match(/<form\b[^>]*>/g) ?? [];
    expect(forms.length).toBeGreaterThan(0);
    for (const f of forms) {
      expect(f).toContain('method="dialog"');
      expect(f).not.toMatch(/\baction=/);
    }
  });

  it("no carga nada de otro sitio", () => {
    // rel="canonical" solo le dice al buscador cuál es la URL de la página; no se descarga.
    const externos = [...html.matchAll(/<(script|link|img|iframe)\b[^>]*(src|href)="(https?:)?\/\//g)]
      .map((m) => m[0])
      .filter((e) => !e.startsWith('<link rel="canonical"'));
    expect(externos).toEqual([]);
  });
});
