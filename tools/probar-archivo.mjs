// Prueba de punta a punta de la copia descargable: abre dist/sello-libre.html como file://
// en Chrome sin ventana, genera un CSD de persona moral (firmado con la e.firma de prueba
// del representante) y comprueba que no hubo
// peticiones de red ni mensajes en la consola (p. ej. violaciones de CSP).
//
// Uso:  npm run build && node tools/probar-archivo.mjs
// Chrome: variable CHROME, o la ruta por omisión de macOS / Linux.

import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const chrome =
  process.env.CHROME ??
  ["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "/usr/bin/google-chrome", "/usr/bin/chromium"].find(existsSync);
if (!chrome) throw new Error("No encontré Chrome; indica la ruta en la variable CHROME.");

const archivo = pathToFileURL(resolve(import.meta.dirname, "../dist/sello-libre.html")).href;
const perfil = mkdtempSync(join(tmpdir(), "sello-libre-chrome-"));
const PUERTO = 9339;
// En los runners de CI (Ubuntu 24.04) el sandbox de Chrome no arranca; la máquina es desechable.
const extra = process.env.CI ? ["--no-sandbox"] : [];
const proc = spawn(chrome, ["--headless=new", "--disable-gpu", "--no-first-run", ...extra, `--user-data-dir=${perfil}`, `--remote-debugging-port=${PUERTO}`, "about:blank"], { stdio: ["ignore", "ignore", "pipe"] });
let salidaChrome = "";
proc.stderr.on("data", (d) => (salidaChrome += d).length > 20000 && (salidaChrome = salidaChrome.slice(-10000)));
const esperar = (ms) => new Promise((r) => setTimeout(r, ms));

try {
  // En los runners de CI Chrome a veces tarda varios segundos en abrir el puerto.
  let destinos;
  for (let i = 0; i < 300 && !destinos && proc.exitCode === null; i++) {
    await esperar(100);
    try {
      destinos = await (await fetch(`http://127.0.0.1:${PUERTO}/json`)).json();
    } catch {}
  }
  const pagina = destinos?.find((d) => d.type === "page");
  if (!pagina) throw new Error(`Chrome no abrió el puerto de depuración (código ${proc.exitCode}).\n${salidaChrome.slice(-3000)}`);
  const ws = new WebSocket(pagina.webSocketDebuggerUrl);
  await new Promise((r) => ws.addEventListener("open", r));

  let id = 0;
  const pendientes = new Map();
  const consola = [];
  const red = [];
  ws.addEventListener("message", (m) => {
    const d = JSON.parse(m.data);
    if (d.id) pendientes.get(d.id)?.(d);
    if (d.method === "Runtime.consoleAPICalled" || d.method === "Log.entryAdded") consola.push(d.params);
    if (d.method === "Network.requestWillBeSent" && !/^(file|data|blob):/.test(d.params.request.url)) red.push(d.params.request.url);
  });
  const cdp = (method, params = {}) =>
    new Promise((ok, falla) => {
      const n = ++id;
      pendientes.set(n, (d) => (d.error ? falla(new Error(`${method}: ${d.error.message}`)) : ok(d.result)));
      ws.send(JSON.stringify({ id: n, method, params }));
    });

  await cdp("Runtime.enable");
  await cdp("Log.enable");
  await cdp("Network.enable");
  await cdp("Page.enable");
  await cdp("Page.navigate", { url: archivo });
  await esperar(1500);

  // La e.firma de prueba (test/fixtures): el navegador la lee como si la eligiera una persona.
  await cdp("DOM.enable");
  const { root } = await cdp("DOM.getDocument");
  for (const [sel, nombre] of [["#efirma-cer", "efirma.cer"], ["#efirma-key", "efirma.key"]]) {
    const { nodeId } = await cdp("DOM.querySelector", { nodeId: root.nodeId, selector: sel });
    await cdp("DOM.setFileInputFiles", { nodeId, files: [fileURLToPath(new URL(`../test/fixtures/${nombre}`, import.meta.url))] });
  }
  await esperar(300);

  const { result } = await cdp("Runtime.evaluate", {
    awaitPromise: true,
    returnByValue: true,
    expression: `(async () => {
      const f = document.querySelector('#formulario');
      const set = (n, v) => { f.elements.namedItem(n).value = v; };
      const moral = document.querySelector('input[value=moral]');
      moral.checked = true; moral.dispatchEvent(new Event('change', { bubbles: true }));
      set('rfc', 'EKU9003173C9');
      set('rfcRepresentante', 'CACX7605101P8'); set('curpRepresentante', 'XEXX010101HNEXXXA4');
      set('nombre', 'ESCUELA KEMPER URGATE SA DE CV'); set('sucursal', 'Archivo local');
      set('contrasena', 'tres tristes tigres 42'); set('confirmacion', 'tres tristes tigres 42');
      set('efirmaContrasena', '12345678a');
      f.elements.namedItem('entendido').checked = true;
      document.querySelector('#boton-generar').click();
      for (let i = 0; i < 100 && document.querySelector('#resultado').hidden; i++) await new Promise(r => setTimeout(r, 100));
      return { protocolo: location.protocol, generado: !document.querySelector('#resultado').hidden,
               sdg: document.querySelector('#nombre-sdg').textContent, estado: document.querySelector('#estado').textContent };
    })()`,
  });
  ws.close();

  const r = result.value;
  console.log(r);
  const fallas = [];
  if (r.protocolo !== "file:") fallas.push(`se abrió como ${r.protocolo}`);
  if (!r.generado) fallas.push(`no generó: ${r.estado}`);
  if (red.length) fallas.push(`hubo peticiones de red: ${red.join(", ")}`);
  if (consola.length) fallas.push(`mensajes en consola: ${JSON.stringify(consola).slice(0, 500)}`);
  if (fallas.length) {
    console.error("FALLA:\n- " + fallas.join("\n- "));
    process.exitCode = 1;
  } else {
    console.log("OK: genera desde file://, sin red y sin mensajes en consola.");
  }
} finally {
  proc.kill();
  await esperar(300);
  rmSync(perfil, { recursive: true, force: true });
}
