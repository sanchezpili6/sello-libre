// Conecta la página con la lógica. Nada de lo que se escribe aquí se guarda ni se envía.

import { contextoContrasena, ErrorCampo, generarCSD, validarSolicitud, type ArchivosCSD, type Campo, type Solicitud } from "./generar";
import { ErrorEfirma, leerEfirmaCer, type Titular } from "./crypto/efirma";
import { verificarParCerKey } from "./crypto/verificar";
import { MAX_SUCURSAL } from "./sat/subject";
import { medirFuerza } from "./ui/fuerza";

const $ = <T extends HTMLElement = HTMLElement>(sel: string) => {
  const el = document.querySelector<T>(sel);
  if (!el) throw new Error(`Falta el elemento ${sel}`);
  return el;
};

const form = $<HTMLFormElement>("#formulario");
const campo = (nombre: string) => form.elements.namedItem(nombre) as HTMLInputElement;
const CAMPOS: Campo[] = ["efirmaCer", "efirmaKey", "efirmaContrasena", "sucursal", "contrasena", "confirmacion"];

// Los archivos de la e.firma se leen al elegirlos (leer() tiene que ser síncrona).
const efirma: { efirmaCer: Uint8Array | null; efirmaKey: Uint8Array | null } = { efirmaCer: null, efirmaKey: null };
/** Datos del sello leídos del .cer de la e.firma (null si no hay .cer o no sirve). */
let titular: Titular | null = null;
let errorCer: string | undefined;

function olvidarEfirma() {
  efirma.efirmaCer?.fill(0);
  efirma.efirmaKey?.fill(0);
  efirma.efirmaCer = efirma.efirmaKey = null;
  campo("efirmaCer").value = "";
  campo("efirmaKey").value = "";
  campo("efirmaContrasena").value = "";
  mostrarTitular(null);
  errorCer = undefined;
}

function leer(): Solicitud {
  return {
    sucursal: campo("sucursal").value,
    contrasena: campo("contrasena").value,
    confirmacion: campo("confirmacion").value,
    efirmaCer: efirma.efirmaCer,
    efirmaKey: efirma.efirmaKey,
    efirmaContrasena: campo("efirmaContrasena").value,
  };
}

// --- Datos del sello, tomados de la e.firma ----------------------------------

function mostrarTitular(t: Titular | null) {
  titular = t;
  $("#titular").hidden = !t;
  if (!t) return $("#titular-datos").replaceChildren();
  const filas: [string, string | undefined][] = [
    [t.tipo === "moral" ? "Denominación o razón social" : "Nombre", t.nombre],
    ["RFC", t.rfc],
    ["CURP", t.curp || undefined],
    ["RFC del representante legal", t.rfcRepresentante],
    ["CURP del representante legal", t.curpRepresentante],
  ];
  const nodos: HTMLElement[] = [];
  for (const [k, v] of filas) {
    if (!v) continue;
    const dt = document.createElement("dt");
    dt.textContent = k;
    const dd = document.createElement("dd");
    dd.textContent = v;
    nodos.push(dt, dd);
  }
  $("#titular-datos").replaceChildren(...nodos);
}

function leerCer() {
  errorCer = undefined;
  if (!efirma.efirmaCer) return mostrarTitular(null);
  try {
    mostrarTitular(leerEfirmaCer(efirma.efirmaCer).titular);
  } catch (e) {
    mostrarTitular(null);
    errorCer = e instanceof ErrorEfirma ? e.message : (e as Error).message;
  }
}

// --- Errores ---------------------------------------------------------------

const tocados = new Set<string>();

function mostrarError(nombre: string, mensaje: string | undefined) {
  const p = document.getElementById(`${nombre}-error`);
  const input = nombre === "entendido" ? campo("entendido") : campo(nombre);
  if (!p || !input) return;
  p.textContent = mensaje ?? "";
  p.hidden = !mensaje;
  if (mensaje) input.setAttribute("aria-invalid", "true");
  else input.removeAttribute("aria-invalid");
}

function validarVisibles(todos: boolean) {
  const errores = validarSolicitud(leer(), titular ?? undefined);
  if (errorCer) errores.efirmaCer = errorCer;
  for (const c of CAMPOS) mostrarError(c, todos || tocados.has(c) ? errores[c] : undefined);
  return errores;
}

// --- Medidor de contraseña y contador --------------------------------------

function actualizarFuerza() {
  const s = leer();
  const caja = $("#fuerza");
  if (!s.contrasena) {
    delete caja.dataset.nivel;
    $(".fuerza-etiqueta").textContent = "";
    $(".fuerza-consejos").replaceChildren();
    return;
  }
  const f = medirFuerza(s.contrasena, contextoContrasena(titular ?? undefined));
  caja.dataset.nivel = String(f.nivel);
  $(".fuerza-etiqueta").textContent = `Seguridad: ${f.etiqueta}`;
  $(".fuerza-consejos").replaceChildren(
    ...f.consejos.map((c) => {
      const li = document.createElement("li");
      li.textContent = c;
      return li;
    }),
  );
}

function actualizarContador() {
  $("#sucursal-contador").textContent = `${campo("sucursal").value.length}/${MAX_SUCURSAL}`;
}

// --- Mostrar/ocultar contraseña --------------------------------------------

for (const b of document.querySelectorAll<HTMLButtonElement>("[data-mostrar]")) {
  b.addEventListener("click", () => {
    const input = document.getElementById(b.dataset.mostrar!) as HTMLInputElement;
    const ver = input.type === "password";
    input.type = ver ? "text" : "password";
    b.textContent = ver ? "Ocultar" : "Mostrar";
    b.setAttribute("aria-pressed", String(ver));
    if (b.dataset.mostrar === "contrasena") campo("confirmacion").type = input.type;
  });
}

// --- Eventos del formulario ------------------------------------------------

form.addEventListener("change", async (ev) => {
  const t = ev.target as HTMLInputElement;
  if (t.name === "efirmaCer" || t.name === "efirmaKey") {
    const nombre = t.name;
    efirma[nombre]?.fill(0);
    const archivo = t.files?.[0];
    efirma[nombre] = archivo ? new Uint8Array(await archivo.arrayBuffer()) : null;
    if (nombre === "efirmaCer") {
      leerCer();
      actualizarFuerza();
    }
    tocados.add(nombre);
    validarVisibles(false);
  }
  if (t.name === "entendido" && t.checked) mostrarError("entendido", undefined);
});

form.addEventListener("input", (ev) => {
  const t = ev.target as HTMLInputElement;
  if (t.name === "sucursal") actualizarContador();
  if (t.name === "contrasena") actualizarFuerza();
  // Mientras corrige un campo con error, revalidar en vivo.
  if (tocados.has(t.name) || (t.name === "confirmacion" && tocados.has("contrasena"))) validarVisibles(false);
});

form.addEventListener("focusout", (ev) => {
  const t = ev.target as HTMLInputElement;
  if (CAMPOS.includes(t.name as Campo) && t.value) {
    tocados.add(t.name);
    validarVisibles(false);
  }
});

// --- Generar ---------------------------------------------------------------

let archivos: ArchivosCSD | null = null;
type Tipo = "key" | "sdg";
const descargados = new Set<Tipo>();
const estado = $("#estado");
const boton = $<HTMLButtonElement>("#boton-generar");

form.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const errores = validarVisibles(true);
  const entendido = campo("entendido").checked;
  mostrarError("entendido", entendido ? undefined : "Marca esta casilla para continuar.");
  const primero = CAMPOS.find((c) => errores[c]) ?? (entendido ? undefined : "entendido");
  if (primero) {
    estado.textContent = "Revisa los campos marcados.";
    estado.classList.add("error");
    campo(primero).focus();
    return;
  }

  boton.disabled = true;
  estado.classList.remove("error");
  estado.textContent = "Generando tu llave y firmando la solicitud… puede tardar unos segundos.";
  try {
    archivos = await generarCSD(leer());
    descargados.clear();
    campo("contrasena").value = "";
    campo("confirmacion").value = "";
    olvidarEfirma();
    actualizarFuerza();
    estado.textContent = "";
    mostrarResultado(archivos);
  } catch (e) {
    estado.classList.add("error");
    if (e instanceof ErrorCampo) {
      mostrarError(e.campo, e.message);
      tocados.add(e.campo);
      estado.textContent = "Revisa los campos marcados.";
      campo(e.campo).focus();
    } else {
      estado.textContent = `No se pudo generar: ${(e as Error).message}`;
    }
  } finally {
    boton.disabled = false;
  }
});

function mostrarResultado(a: ArchivosCSD) {
  form.hidden = true;
  $("#nombre-sdg").textContent = a.nombreSdg;
  $("#nombre-key").textContent = a.nombreKey;
  for (const id of ["#descargar-sdg", "#descargar-key"]) delete $(id).parentElement!.dataset.descargado;
  $("#estado-descargas").textContent = "";
  const r = $("#resultado");
  r.hidden = false;
  r.focus();
}

function descargar(tipo: Tipo) {
  if (!archivos) return;
  const bytes = tipo === "key" ? archivos.key : archivos.sdg;
  const nombre = tipo === "key" ? archivos.nombreKey : archivos.nombreSdg;
  const url = URL.createObjectURL(new Blob([bytes.slice()], { type: "application/octet-stream" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = nombre;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);

  descargados.add(tipo);
  $(`#descargar-${tipo}`).parentElement!.dataset.descargado = "";
  $("#estado-descargas").textContent =
    descargados.size === 2
      ? "Listo: descargaste los dos archivos. Revisa tu carpeta de descargas."
      : `Descargaste el .${tipo}. Falta el .${tipo === "key" ? "sdg" : "key"}.`;
}

$("#descargar-sdg").addEventListener("click", () => descargar("sdg"));
$("#descargar-key").addEventListener("click", () => descargar("key"));

function olvidarArchivos() {
  archivos?.key.fill(0);
  archivos?.sdg.fill(0);
  archivos?.req.fill(0);
  archivos = null;
}

$("#otro").addEventListener("click", () => {
  if (archivos && descargados.size < 2 && !confirm("No has descargado los dos archivos. Si sigues, se perderán. ¿Continuar?")) return;
  olvidarArchivos();
  $("#resultado").hidden = true;
  form.hidden = false;
  campo("sucursal").value = "";
  campo("entendido").checked = false;
  tocados.delete("sucursal");
  for (const c of ["efirmaCer", "efirmaKey", "efirmaContrasena"]) tocados.delete(c);
  actualizarContador();
  campo("sucursal").focus();
});

window.addEventListener("beforeunload", (ev) => {
  if (archivos && descargados.size < 2) ev.preventDefault();
});

// --- Verificar .cer ↔ .key -------------------------------------------------

const vResultado = $("#v-resultado");

$<HTMLFormElement>("#form-verificar").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const cer = $<HTMLInputElement>("#v-cer").files?.[0];
  const key = $<HTMLInputElement>("#v-key").files?.[0];
  const contrasena = $<HTMLInputElement>("#v-contrasena").value;
  vResultado.hidden = false;
  delete vResultado.dataset.estado;
  if (!cer || !key || !contrasena) {
    vResultado.textContent = "Elige el .cer, el .key y escribe la contraseña de la llave.";
    return;
  }
  vResultado.textContent = "Verificando…";
  try {
    const r = await verificarParCerKey(
      new Uint8Array(await cer.arrayBuffer()),
      new Uint8Array(await key.arrayBuffer()),
      contrasena,
    );
    vResultado.dataset.estado = r.coinciden ? "ok" : "mal";
    const titulo = document.createElement("strong");
    titulo.textContent = r.coinciden
      ? "✓ Corresponden: este certificado es de esta llave."
      : "✗ No corresponden: este certificado es de otra llave.";
    const c = r.certificado;
    const fecha = (d: Date) => d.toLocaleDateString("es-MX", { day: "numeric", month: "long", year: "numeric" });
    const filas: [string, string | undefined][] = [
      ["Número de certificado", c.numeroCertificado],
      ["RFC", c.rfc],
      ["Nombre", c.nombre],
      ["Sucursal", c.sucursal],
      ["Vigencia", `${fecha(c.desde)} a ${fecha(c.hasta)}${c.vigente ? "" : " (no vigente)"}`],
    ];
    const dl = document.createElement("dl");
    for (const [k, v] of filas) {
      if (!v) continue;
      const dt = document.createElement("dt");
      dt.textContent = k;
      const dd = document.createElement("dd");
      dd.textContent = v;
      dl.append(dt, dd);
    }
    const extra: HTMLElement[] = [];
    if (!c.esCSD) {
      const p = document.createElement("p");
      p.textContent = "Este certificado no tiene sucursal: parece de e.firma, no un sello digital (CSD).";
      extra.push(p);
    }
    vResultado.replaceChildren(titulo, dl, ...extra);
  } catch (e) {
    vResultado.dataset.estado = "mal";
    vResultado.textContent = (e as Error).message;
  }
});

// --- Uso sin internet ------------------------------------------------------

if (import.meta.env.MODE === "unarchivo") {
  for (const el of document.querySelectorAll<HTMLElement>("[data-solo-web]")) el.hidden = true;
  for (const el of document.querySelectorAll<HTMLElement>("[data-solo-archivo]")) el.hidden = false;
} else if (import.meta.env.PROD && "serviceWorker" in navigator && window.isSecureContext && location.protocol !== "file:") {
  // Guarda la página para usarla sin conexión. Si falla, la página sigue funcionando.
  navigator.serviceWorker.register("./sw.js").catch(() => {});
}

// --- Navegador sin criptografía ----------------------------------------------
// WebCrypto solo existe en contextos seguros (https, localhost o archivo local en los
// navegadores actuales). Si no está, se explica en vez de fallar a medias.

if (!window.isSecureContext || !globalThis.crypto?.subtle) {
  boton.disabled = true;
  for (const b of document.querySelectorAll<HTMLButtonElement>("#form-verificar button[type=submit]")) b.disabled = true;
  estado.classList.add("error");
  estado.textContent =
    "Tu navegador no permite crear llaves en esta página. Ábrela desde su dirección con https:// " +
    "o descárgala y ábrela con Chrome, Firefox, Edge o Safari actualizados.";
}

// --- Inicio ------------------------------------------------------------------

actualizarContador();
