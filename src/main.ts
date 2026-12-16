// Conecta la página con la lógica. Nada de lo que se escribe aquí se guarda ni se envía.

import { contextoContrasena, generarCSD, usaRepresentante, validarSolicitud, type ArchivosCSD, type Campo, type Solicitud } from "./generar";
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
const CAMPOS: Campo[] = ["rfc", "curp", "rfcRepresentante", "curpRepresentante", "nombre", "sucursal", "contrasena", "confirmacion"];

function leer(): Solicitud {
  return {
    tipo: (form.elements.namedItem("tipo") as RadioNodeList).value === "moral" ? "moral" : "fisica",
    rfc: campo("rfc").value,
    curp: campo("curp").value,
    conRepresentante: campo("conRepresentante").checked,
    rfcRepresentante: campo("rfcRepresentante").value,
    curpRepresentante: campo("curpRepresentante").value,
    nombre: campo("nombre").value,
    sucursal: campo("sucursal").value,
    contrasena: campo("contrasena").value,
    confirmacion: campo("confirmacion").value,
  };
}

// --- Campos que dependen del tipo de persona -------------------------------

function actualizarVisibilidad() {
  const s = leer();
  for (const el of form.querySelectorAll<HTMLElement>("[data-solo]")) el.hidden = el.dataset.solo !== s.tipo;
  $("#representante").hidden = !usaRepresentante(s);
  $("#nombre-etiqueta").textContent = s.tipo === "moral" ? "Denominación o razón social" : "Nombre completo";
  $("#datos-titulo").textContent = s.tipo === "moral" ? "Datos de la persona moral" : "Tus datos";
  campo("rfc").maxLength = s.tipo === "moral" ? 12 : 13;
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
  const errores = validarSolicitud(leer());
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
  const f = medirFuerza(s.contrasena, contextoContrasena(s));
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

form.addEventListener("change", (ev) => {
  const t = ev.target as HTMLInputElement;
  if (t.name === "tipo" || t.name === "conRepresentante") {
    actualizarVisibilidad();
    validarVisibles(false);
  }
  if (t.name === "entendido" && t.checked) mostrarError("entendido", undefined);
});

form.addEventListener("input", (ev) => {
  const t = ev.target as HTMLInputElement;
  if (t.name === "sucursal") actualizarContador();
  if (["contrasena", "rfc", "curp", "nombre", "rfcRepresentante", "curpRepresentante"].includes(t.name)) actualizarFuerza();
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
const descargados = new Set<"key" | "req">();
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
  estado.textContent = "Generando tu llave… puede tardar unos segundos.";
  try {
    archivos = await generarCSD(leer());
    descargados.clear();
    campo("contrasena").value = "";
    campo("confirmacion").value = "";
    actualizarFuerza();
    estado.textContent = "";
    mostrarResultado(archivos);
  } catch (e) {
    estado.textContent = `No se pudo generar: ${(e as Error).message}`;
    estado.classList.add("error");
  } finally {
    boton.disabled = false;
  }
});

function mostrarResultado(a: ArchivosCSD) {
  form.hidden = true;
  $("#nombre-req").textContent = a.nombreReq;
  $("#nombre-key").textContent = a.nombreKey;
  for (const id of ["#descargar-req", "#descargar-key"]) delete $(id).parentElement!.dataset.descargado;
  $("#estado-descargas").textContent = "";
  const r = $("#resultado");
  r.hidden = false;
  r.focus();
}

function descargar(tipo: "key" | "req") {
  if (!archivos) return;
  const bytes = tipo === "key" ? archivos.key : archivos.req;
  const nombre = tipo === "key" ? archivos.nombreKey : archivos.nombreReq;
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
      : `Descargaste el .${tipo}. Falta el .${tipo === "key" ? "req" : "key"}.`;
}

$("#descargar-req").addEventListener("click", () => descargar("req"));
$("#descargar-key").addEventListener("click", () => descargar("key"));

function olvidarArchivos() {
  archivos?.key.fill(0);
  archivos?.req.fill(0);
  archivos = null;
}

$("#otro").addEventListener("click", () => {
  if (archivos && descargados.size < 2 && !confirm("No has descargado los dos archivos. Si sigues, se perderán. ¿Continuar?")) return;
  olvidarArchivos();
  $("#resultado").hidden = true;
  form.hidden = false;
  // Se conservan RFC, CURP y nombre para generar el sello de otra sucursal.
  campo("sucursal").value = "";
  campo("entendido").checked = false;
  tocados.delete("sucursal");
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

actualizarVisibilidad();
actualizarContador();
