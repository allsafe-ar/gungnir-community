"use strict";
/**
 * Catálogo de herramientas del asistente (Forseti) en Gungnir Community: lo que la persona puede VER en la pantalla
 * de gestión de pentests, salvo la administración. Adaptado del catálogo de la edición Pro
 * (gungnir/backend/asistente-gungnir-catalogo.js), quedándose solo con las rutas que existen en el monolito Community
 * (no hay organizaciones, actividad/miembros/carta del engagement, recon, writeups ni plantillas de informe).
 *
 * 🔴 **Seguridad, dos capas:** (1) el asistente actúa con la sesión de quien lo usa (asistente/ejecutor.js), así que
 * nunca puede más que esa persona; la API vuelve a aplicar rol, acceso al engagement y licencia en cada pedido;
 * (2) aunque esa persona sea administradora, el asistente NO administra: usuarios, roles, configuración, marca,
 * licencias, credenciales, conectores y registro de auditoría quedan fuera (hace el trabajo de un perfil operativo).
 * Además quedan fuera la bóveda de credenciales del engagement y los enlaces del portal del cliente.
 *
 * 🔑 Cada herramienta es una ruta de la API de Gungnir Community (formato en asistente/catalogo.js).
 *
 * ⚠️ Lo que ve el modelo se corta en 24000 caracteres: por eso pocas herramientas gruesas, con `extraer` que recorta
 * listas largas y saca blobs, base64, HTML, tokens, contraseñas y secretos.
 *
 * `modulo` es solo una etiqueta para agrupar y nombrar en pantalla (Community no tiene permisos por módulo). El
 * recorte por rol lo hace el adaptador (asistente-gungnir-community.js): cada herramienta con `roles` se ofrece solo
 * a esos roles.
 */

const obj = (properties, required) => ({ type: "object", properties, ...(required ? { required } : {}) });
const ID = (desc) => ({ type: "string", maxLength: 64, description: desc });
const LIMITE = (por, max) => ({ type: "integer", minimum: 1, maximum: max, description: `Cuántos traer como máximo (por defecto ${por}, hasta ${max}).` });
const ENG = ID("Id del engagement (de engagements_listar).");
const CLIENTE = { type: "string", maxLength: 64, description: "Id del cliente de la cartera (de clientes_listar). Obligatorio: estos datos se ven por cliente." };
const SEVERIDAD = { type: "string", enum: ["critical", "high", "medium", "low", "info"], description: "Severidad." };
const FASE = { type: "string", enum: ["planning", "recon", "scanning", "exploitation", "post_exploitation", "reporting"],
  description: "Fase: planning (planificación), recon (reconocimiento), scanning (escaneo), exploitation (explotación), post_exploitation (post explotación) o reporting (informe)." };

// ── Utilidades de extracción ────────────────────────────────────────────────────────────────────────────────────
/** Campos que nunca van al modelo: secretos, credenciales, binarios, cuerpos HTML y nombres de archivo en disco. */
const PESADOS = new Set([
  "password", "password_hash", "totp_secret", "token", "token_hash", "api_key", "apiKey", "apikey", "key_hash",
  "secret", "secret_enc", "client_secret", "authorization", "cookie", "buffer", "html", "dataB64", "data_b64", "base64",
  "pdf_data", "import_huella", "clave_dedup",
]);
const MAX_TEXTO = 3000;
/** Limpia una respuesta: saca PESADOS, vacíos y base64 suelto, y corta cada texto en `max` caracteres. */
function limpiar(v, prof = 0, max = MAX_TEXTO) {
  if (Array.isArray(v)) return v.map((x) => limpiar(x, prof + 1, max));
  if (v && typeof v === "object") {
    const o = {};
    for (const [k, x] of Object.entries(v)) {
      if (PESADOS.has(k) || x === null || x === "" || x === undefined) continue;
      if (typeof x === "string" && x.length > 2000 && /^[A-Za-z0-9+/=\r\n]+$|^data:/.test(x.slice(0, 200))) continue;   // base64 suelto (sin espacios: un texto en prosa no cae acá)
      o[k] = prof > 8 ? "[...]" : limpiar(x, prof + 1, max);
    }
    return o;
  }
  if (typeof v === "string" && v.length > max) return `${v.slice(0, max)} [recortado: ${v.length} caracteres]`;
  return v;
}
/** Texto acotado (descripciones, notas, comandos). */
const corto = (s, n = 400) => (typeof s === "string" && s.length > n ? `${s.slice(0, n)} [...]` : s);
/** Los primeros `n` de una lista, con el total para que el modelo sepa si faltan. */
function primeros(lista, n) {
  const l = Array.isArray(lista) ? lista : [];
  return { total: l.length, ...(l.length > n ? { mostrados: n, aviso: "Hay más: pedí un filtro o un límite mayor." } : {}), items: limpiar(l.slice(0, n)) };
}
/** Respuesta de forma libre (resultados de reconocimiento, metadatos de fase, writeups): cada lista se recorta. */
const acotar = (max = 30) => (d, e) => {
  const n = e?.limite || max;
  const rec = (v, prof = 0) => {
    if (Array.isArray(v)) return v.length > n ? { total: v.length, mostrados: n, items: v.slice(0, n).map((x) => rec(x, prof + 1)) } : v.map((x) => rec(x, prof + 1));
    if (v && typeof v === "object" && prof < 3) return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, rec(x, prof + 1)]));
    return v;
  };
  return limpiar(rec(d));
};
const filtrarTexto = (l, q, campos) => {
  if (!q) return l;
  const t = String(q).toLowerCase();
  return l.filter((x) => campos.some((c) => String(x?.[c] ?? "").toLowerCase().includes(t)));
};
const conteo = (l, campo) => {
  const o = {};
  for (const x of l) { const k = x?.[campo] ?? "sin_dato"; o[k] = (o[k] || 0) + 1; }
  return o;
};
/** Lista con filtro de texto y límite que maneja el extractor (`buscar` y `limite` son soloModelo). */
const listaFiltrada = (campos, porDefecto, mapa = (x) => x) => (d, e) => {
  const l = filtrarTexto(Array.isArray(d) ? d : [], e?.buscar, campos);
  return primeros(l.map(mapa), e?.limite || porDefecto);
};

const L = (o) => ({ riesgo: "lectura", metodo: "GET", ...o });

// ── Engagements ─────────────────────────────────────────────────────────────────────────────────────────────────
function engagementDe(d) {
  // scope_items repite scope_in y scope_out con más detalle: está en alcance_listar.
  const { scope_items, phases = [], auth_letter_file, ...e } = d || {};
  return limpiar({ ...e, notes: corto(e.notes, 2000), rules_of_engagement: corto(e.rules_of_engagement, 2000),
    carta_cargada: !!auth_letter_file, fases: phases.map((p) => ({ ...p, notes: corto(p.notes, 600), metadata: undefined })) });
}

// ── Hallazgos ───────────────────────────────────────────────────────────────────────────────────────────────────
const hallazgoCorto = (f) => ({
  id: f.id, titulo: f.title, severidad: f.severity, estado: f.status, fase: f.phase_type, activo: f.affected_asset,
  cvss31: f.cvss_score_31, vector31: f.cvss_vector_31, cvss40: f.cvss_score_40, cwe: f.cwe_id, cwe_nombre: f.cwe_name,
  owasp: f.owasp_category, mitre: f.mitre_technique_id, retest: f.retest_status, vence_remediacion: f.remediation_due_date,
  creado: f.created_at, descripcion: corto(f.description, 450), recomendacion: corto(f.recommendation, 250),
});
function hallazgosDe(d, e) {
  let l = Array.isArray(d) ? d : [];
  if (e.severidad) l = l.filter((f) => f.severity === e.severidad);
  if (e.estado) l = l.filter((f) => f.status === e.estado);
  l = filtrarTexto(l, e.buscar, ["title", "affected_asset", "cwe_id", "cwe_name", "owasp_category", "description"]);
  const r = primeros(l.map(hallazgoCorto), e.limite || 20);
  return { total: r.total, porSeveridad: conteo(l, "severity"), porEstado: conteo(l, "status"), ...(r.aviso ? { aviso: r.aviso } : {}), hallazgos: r.items };
}
const evidenciaDe = (v) => ({ id: v.id, hallazgo: v.finding_id, fase: v.phase_type, nombre: v.original_name, tipo: v.file_type,
  tamano: v.file_size, leyenda: corto(v.caption, 300), subida_por: v.uploaded_by, fecha: v.uploaded_at });
function hallazgoDe(d) {
  const { evidences = [], ...f } = d || {};
  // El detalle deja más texto por campo (6000) que la lista: descripción, pasos, recomendación y retest.
  return limpiar({ ...f, evidencias: evidences.map(evidenciaDe) }, 0, 6000);
}

// ── Biblioteca ──────────────────────────────────────────────────────────────────────────────────────────────────
const notaCorta = (n) => ({ id: n.id, titulo: n.title, etiquetas: n.tags, fijada: !!n.is_pinned, engagement: n.engagement_id,
  propia: n.is_owner, duenio: n.owner_name, actualizada: n.updated_at, contenido: corto(n.content, 300) });

// ── Vulnerabilidades continuas e inventario ─────────────────────────────────────────────────────────────────────
function paginaDe(clave, porDefecto) {
  // ⚠️ Sin `limite`, la API devuelve páginas de 100 (cerca de 50000 caracteres): se muestran las primeras.
  return (d, e) => {
    const todas = (d && d.filas) || [];
    const filas = e.limite ? todas : todas.slice(0, porDefecto);
    const total = d?.total ?? todas.length;
    return { total, pagina: d?.pagina, limite: e.limite || filas.length,
      ...(total > filas.length ? { aviso: "Hay más: pedí un filtro, o paginá indicando limite y pagina." } : {}),
      [clave]: limpiar(filas.map(({ cliente_id, ...f }) => f)) };
  };
}
function vulnerabilidadDe(d) {
  const { historial = [], cves_detalle = [], kev_detalle, ...v } = d || {};
  return limpiar({ ...v, historial: primeros(historial, 30), cves: primeros(cves_detalle, 30) }, 0, 4000);
}
function activoDe(d) {
  const { fuentes = [], vencimientos = [], asignaciones = [], hijos = [], ...a } = d || {};
  return limpiar({ ...a, notas: corto(a.notas, 1500), fuentes, vencimientos, asignaciones,
    componentes: { total: hijos.length, items: hijos.slice(0, 30) } });
}

const HERRAMIENTAS = [
  L({ nombre: "tablero_resumen", modulo: "tablero", ruta: "/api/dashboard",
    descripcion: "Panorama de la organización: engagements (total y en curso), clientes, hallazgos (total, críticos y altos abiertos), hallazgos abiertos por severidad y por estado, engagements por estado, los engagements recientes y los últimos comandos de la bitácora. Buen punto de partida.",
    parametros: obj({}), extraer: (d) => limpiar(d, 0, 500) }),
  L({ nombre: "engagements_listar", modulo: "engagements", ruta: "/api/engagements",
    descripcion: "Engagements (proyectos de pentest) que la persona puede ver, del más reciente al más viejo: id, título, nombre clave, cliente, tipo, modo, metodología, estado, fase actual, fechas, líder, cantidad de hallazgos y críticos abiertos. Filtra por estado o texto.",
    parametros: obj({
      estado: { type: "string", enum: ["planned", "in_progress", "reporting", "qa", "delivered", "archived"], description: "Estado: planned (planificado), in_progress (en curso), reporting (informe), qa (revisión), delivered (entregado) o archived (archivado)." },
      buscar: { type: "string", maxLength: 100, description: "Texto a buscar en título, nombre clave o cliente." },
      limite: LIMITE(40, 200),
    }), soloModelo: ["estado", "buscar", "limite"],
    extraer: (d, e) => {
      let l = Array.isArray(d) ? d : [];
      if (e.estado) l = l.filter((x) => x.status === e.estado);
      l = filtrarTexto(l, e.buscar, ["title", "codename", "client_name"]);
      const r = primeros(l, e.limite || 40);
      return { total: r.total, porEstado: conteo(l, "status"), ...(r.aviso ? { aviso: r.aviso } : {}), engagements: r.items };
    } }),
  L({ nombre: "engagement_detalle", modulo: "engagements", ruta: "/api/engagements/:id",
    descripcion: "Un engagement completo: cliente, tipo, metodología, estado, fechas, líder, reglas de enfoque, contactos de emergencia, notas, alcance (dentro y fuera) y cada fase con su estado, responsable y conteos de bitácora, hallazgos y técnicas.",
    parametros: obj({ id: ENG }, ["id"]), extraer: engagementDe }),
  L({ nombre: "engagement_notas_fases", modulo: "engagements", ruta: "/api/engagements/:id/phases",
    descripcion: "Notas y comandos de trabajo de cada fase técnica de un engagement (reconocimiento, escaneo, explotación y post explotación), tal como los cargó el equipo.",
    parametros: obj({ id: ENG }, ["id"]), extraer: (d) => limpiar(d) }),
  L({ nombre: "engagement_bitacora", modulo: "engagements", ruta: "/api/engagements/:id/phases/:phase/logs",
    descripcion: "Bitácora de operaciones de una fase de un engagement, de lo más nuevo a lo más viejo: fecha, objetivo, herramienta, comando, resultado, notas y si quedó fuera de alcance.",
    parametros: obj({ id: ENG, phase: FASE, buscar: { type: "string", maxLength: 100, description: "Texto a buscar en objetivo, herramienta, comando o notas." }, limite: LIMITE(40, 150) }, ["id", "phase"]),
    soloModelo: ["buscar", "limite"],
    extraer: listaFiltrada(["target", "tool", "command", "notes"], 40, (l) => ({ ...l, command: corto(l.command, 800), notes: corto(l.notes, 800) })) }),
  L({ nombre: "engagement_horas", modulo: "engagements", ruta: "/api/engagements/:id/time",
    descripcion: "Horas cargadas en un engagement: total en minutos, por fase y por persona, y los registros con fecha, persona, fase, minutos y nota.",
    parametros: obj({ id: ENG, limite: LIMITE(40, 200) }, ["id"]), soloModelo: ["limite"],
    extraer: (d, e) => ({ resumen: limpiar(d?.resumen), registros: primeros(d?.entries, e.limite || 40) }) }),
  L({ nombre: "fases_personalizadas_listar", modulo: "engagements", ruta: "/api/engagements/:id/custom-phases",
    descripcion: "Fases personalizadas de un engagement (los que no siguen las fases de pentest clásicas): id, nombre, descripción, plan de trabajo, estado, orden, autor y cantidad de documentos y novedades.",
    parametros: obj({ id: ENG }, ["id"]), extraer: (d) => limpiar((Array.isArray(d) ? d : []).map((p) => ({ ...p, work_plan: corto(p.work_plan, 1500), description: corto(p.description, 800) }))) }),
  L({ nombre: "fase_personalizada_documentos", modulo: "engagements", ruta: "/api/engagements/:id/custom-phases/:phaseId/documents",
    descripcion: "Documentos de una fase personalizada: nombre, tipo, tamaño, leyenda, quién lo subió y cuándo. Solo los datos, no el contenido del archivo.",
    parametros: obj({ id: ENG, phaseId: ID("Id de la fase personalizada (de fases_personalizadas_listar).") }, ["id", "phaseId"]),
    extraer: (d) => limpiar((Array.isArray(d) ? d : []).map(({ filename, ...x }) => x)) }),
  L({ nombre: "fase_personalizada_novedades", modulo: "engagements", ruta: "/api/engagements/:id/custom-phases/:phaseId/updates",
    descripcion: "Novedades (actualizaciones de avance) de una fase personalizada, de la más nueva a la más vieja: texto, autor, fecha e imágenes adjuntas (solo nombre y tamaño).",
    parametros: obj({ id: ENG, phaseId: ID("Id de la fase personalizada."), limite: LIMITE(20, 100) }, ["id", "phaseId"]), soloModelo: ["limite"],
    extraer: (d, e) => primeros((Array.isArray(d) ? d : []).map(({ images = [], ...u }) => ({ ...u, content: corto(u.content, 1500),
      imagenes: images.map((i) => ({ nombre: i.original_name, tamano: i.file_size })) })), e.limite || 20) }),
  L({ nombre: "alcance_listar", modulo: "alcance", ruta: "/api/engagements/:id/scope",
    descripcion: "Alcance de un engagement: cada elemento (IP, rango, dominio, URL, aplicación) con si está dentro o fuera, notas, sistema operativo, puertos, resumen de vulnerabilidades y si fue comprometido.",
    parametros: obj({ id: ENG }, ["id"]), extraer: (d) => primeros(d, 150) }),
  L({ nombre: "mapa_ataque", modulo: "alcance", ruta: "/api/engagements/:id/attack-map",
    descripcion: "Mapa de ataque de un engagement: objetivos (IP, FQDN, URL, tipo de sistema, si está comprometido, notas y puertos abiertos con su servicio) y los saltos entre ellos (movimiento lateral).",
    parametros: obj({ id: ENG }, ["id"]),
    extraer: (d) => ({ objetivos: primeros(((d && d.nodes) || []).map(({ x, y, ...n }) => ({ ...n, notes: corto(n.notes, 400) })), 80), saltos: (d && d.edges) || [] }) }),
  L({ nombre: "objetivo_puertos", modulo: "alcance", ruta: "/api/engagements/:id/targets/:tid/ports",
    descripcion: "Puertos de un objetivo del mapa de ataque (abiertos, cerrados o filtrados): número, protocolo, estado, servicio, producto, versión e información extra.",
    parametros: obj({ id: ENG, tid: ID("Id del objetivo (de mapa_ataque).") }, ["id", "tid"]), extraer: (d) => primeros(d, 150) }),
  L({ nombre: "hallazgos_listar", modulo: "hallazgos", ruta: "/api/engagements/:id/findings",
    descripcion: "Hallazgos de un engagement, de mayor a menor severidad: id, título, severidad, estado, fase, activo afectado, CVSS, CWE, OWASP, MITRE, retest, vencimiento de la remediación y descripción y recomendación cortas, con el conteo por severidad y estado. El texto completo está en hallazgo_detalle.",
    parametros: obj({
      id: ENG,
      phase: FASE,
      severidad: SEVERIDAD,
      estado: { type: "string", enum: ["open", "in_remediation", "fixed", "accepted"], description: "Estado: open (abierto), in_remediation (en remediación), fixed (corregido) o accepted (riesgo aceptado)." },
      buscar: { type: "string", maxLength: 100, description: "Texto a buscar en título, activo, CWE, OWASP o descripción." },
      limite: LIMITE(20, 60),
    }, ["id"]), soloModelo: ["severidad", "estado", "buscar", "limite"], extraer: hallazgosDe }),
  L({ nombre: "hallazgo_detalle", modulo: "hallazgos", ruta: "/api/engagements/:id/findings/:fid",
    descripcion: "Un hallazgo completo: descripción, pasos para reproducir, impacto, recomendación, resumen ejecutivo, CVSS 3.1 y 4.0, CWE, OWASP, MITRE, referencias, estado, retest, aceptación de riesgo y evidencias (solo nombre, tipo y leyenda).",
    parametros: obj({ id: ENG, fid: ID("Id del hallazgo (de hallazgos_listar).") }, ["id", "fid"]), extraer: hallazgoDe }),
  L({ nombre: "remediacion_resumen", modulo: "hallazgos", ruta: "/api/engagements/:id/remediation-summary",
    descripcion: "Estado de la remediación de un engagement: hallazgos por resultado de retest y por estado, cuántos vencieron su plazo sin corregirse y los que cambiaron de severidad tras el retest.",
    parametros: obj({ id: ENG }, ["id"]), extraer: (d) => limpiar(d) }),
  L({ nombre: "evidencias_listar", modulo: "evidencias", ruta: "/api/engagements/:id/evidences",
    descripcion: "Evidencias de un engagement (capturas, archivos, salidas): nombre, tipo, tamaño, leyenda, hallazgo y fase a los que pertenecen, quién la subió y cuándo. Solo los datos, no el contenido del archivo.",
    parametros: obj({ id: ENG, finding_id: ID("Solo las de este hallazgo."), phase: FASE, limite: LIMITE(50, 200) }, ["id"]), soloModelo: ["limite"],
    extraer: (d, e) => primeros((Array.isArray(d) ? d : []).map(evidenciaDe), e.limite || 50) }),
  L({ nombre: "metodologia_checklist", modulo: "metodologia", ruta: "/api/engagements/:id/methodology",
    descripcion: "Checklist de metodología de un engagement (OWASP WSTG o PTES): cada control con su categoría, estado (pendiente, probado o no aplica) y nota, y la cobertura (probado sobre lo aplicable).",
    parametros: obj({
      id: ENG,
      framework: { type: "string", enum: ["owasp_wstg", "ptes"], description: "Metodología (por defecto owasp_wstg)." },
      estado: { type: "string", enum: ["pending", "tested", "not_applicable"], description: "Solo los controles en ese estado." },
    }, ["id"]), soloModelo: ["estado"],
    extraer: (d, e) => ({ framework: d?.framework, resumen: d?.resumen,
      controles: limpiar(((d && d.items) || []).filter((i) => !e.estado || i.status === e.estado)
        .map((i) => ({ clave: i.key, categoria: i.category, nombre: i.name, estado: i.status, nota: corto(i.note, 300) }))) }) }),
  L({ nombre: "tecnicas_mitre", modulo: "metodologia", ruta: "/api/engagements/:id/techniques",
    descripcion: "Técnicas MITRE ATT&CK ejercidas en un engagement: id de la técnica, nombre, táctica, fase, herramienta, notas, quién la registró y cuándo.",
    parametros: obj({ id: ENG }, ["id"]), extraer: (d) => primeros(d, 120) }),
  L({ nombre: "clientes_listar", modulo: "clientes", ruta: "/api/clientes",
    descripcion: "Clientes de la cartera: id, nombre, industria, contacto, y cuántos engagements tiene en total y en curso. El id es el que piden las herramientas de vulnerabilidades e inventario.",
    parametros: obj({ buscar: { type: "string", maxLength: 100, description: "Texto a buscar en nombre, industria o contacto." }, limite: LIMITE(60, 300) }),
    soloModelo: ["buscar", "limite"], extraer: listaFiltrada(["name", "industria", "industry", "contact_name"], 60) }),
  L({ nombre: "cliente_detalle", modulo: "clientes", ruta: "/api/clientes/:id",
    descripcion: "Ficha de un cliente: industria, tamaño, país, contactos técnico y ejecutivo, si firmó el NDA, notas y sus engagements con estado, fase y fechas.",
    parametros: obj({ id: ID("Id del cliente (de clientes_listar).") }, ["id"]),
    extraer: ({ nda_file, ...c } = {}) => limpiar({ ...c, notes: corto(c.notes, 1500) }) }),
  L({ nombre: "plantillas_hallazgo_listar", modulo: "plantillas", ruta: "/api/templates/findings",
    descripcion: "Plantillas de hallazgos (las de fábrica y las propias): id, título, categoría, severidad, CWE, OWASP y CVSS. Filtra por texto, categoría o severidad; el texto completo está en plantilla_hallazgo_detalle.",
    parametros: obj({
      q: { type: "string", maxLength: 100, description: "Texto a buscar en título, categoría o CWE." },
      category: { type: "string", maxLength: 100, description: "Categoría exacta." },
      severity: SEVERIDAD,
      custom_only: { type: "string", enum: ["true"], description: "\"true\" para traer solo las propias." },
      limite: LIMITE(50, 200),
    }), soloModelo: ["limite"], extraer: (d, e) => primeros(d, e.limite || 50) }),
  L({ nombre: "plantilla_hallazgo_detalle", modulo: "plantillas", ruta: "/api/templates/findings/:id",
    descripcion: "Una plantilla de hallazgo completa: descripción, pasos para reproducir, recomendación, CWE, OWASP, CVSS y referencias.",
    parametros: obj({ id: ID("Id de la plantilla (de plantillas_hallazgo_listar).") }, ["id"]), extraer: (d) => limpiar(d, 0, 5000) }),
  L({ nombre: "vulnerabilidades_listar", modulo: "vulnerabilidades", ruta: "/api/vulnerabilidades",
    descripcion: "Vulnerabilidades continuas de un cliente (importadas de escáneres o cargadas a mano), por prioridad, severidad y antigüedad: id, título, severidad, CVSS, CVE, EPSS, KEV, activo, puerto, fuente, estado, fechas, plazo y responsable. Filtra y pagina.",
    parametros: obj({
      cliente: CLIENTE,
      estado: { type: "string", enum: ["abiertas", "cerradas", "abierto", "en_remediacion", "remediado", "reabierto", "riesgo_aceptado", "falso_positivo"], description: "\"abiertas\" o \"cerradas\" para el grupo, o un estado puntual." },
      severidad: SEVERIDAD,
      fuente: { type: "string", enum: ["openvas", "nessus", "nmap", "zap", "burp", "sarif", "trivy", "nuclei", "wazuh", "manual"], description: "Fuente de la vulnerabilidad." },
      prioridad: { type: "string", enum: ["urgente", "alta", "media", "baja"], description: "Prioridad calculada." },
      kev: { type: "string", enum: ["1"], description: "\"1\" para traer solo las que están en el catálogo KEV de CISA (explotadas activamente)." },
      plazo: { type: "string", enum: ["vencida", "por_vencer", "en_plazo"], description: "Solo abiertas según su plazo de remediación." },
      activo: ID("Solo las de este activo (id de inventario_listar)."),
      q: { type: "string", maxLength: 200, description: "Texto a buscar en título, CVE, nombre, IP o hostname del activo." },
      limite: LIMITE(30, 100),
      pagina: { type: "integer", minimum: 1, description: "Página (empieza en 1). Para paginar, indicá siempre también limite." },
    }, ["cliente"]), extraer: paginaDe("vulnerabilidades", 30) }),
  L({ nombre: "vulnerabilidad_detalle", modulo: "vulnerabilidades", ruta: "/api/vulnerabilidades/:id",
    descripcion: "Ficha de una vulnerabilidad: descripción, solución, evidencia, activo, CVE con EPSS y KEV, prioridad, plazo, historial de cambios de estado y el engagement o hallazgo de pentest vinculado.",
    parametros: obj({ id: ID("Id de la vulnerabilidad (de vulnerabilidades_listar).") }, ["id"]), extraer: vulnerabilidadDe }),
  L({ nombre: "vulnerabilidades_por_activo", modulo: "vulnerabilidades", ruta: "/api/vulnerabilidades/activo/:activoId",
    descripcion: "Vulnerabilidades de un activo puntual, primero las abiertas y por prioridad: título, severidad, estado, CVE, EPSS, KEV, plazo y fuente.",
    parametros: obj({ activoId: ID("Id del activo (de inventario_listar)."), limite: LIMITE(30, 150) }, ["activoId"]), soloModelo: ["limite"],
    extraer: (d, e) => primeros((Array.isArray(d) ? d : []).map(({ cliente_id, ...f }) => f), e.limite || 30) }),
  L({ nombre: "vulnerabilidades_resumen", modulo: "vulnerabilidades", ruta: "/api/vulnerabilidades/resumen",
    descripcion: "Resumen de vulnerabilidades de un cliente: abiertas por severidad, cantidad por estado, reabiertas, remediadas en los últimos 30 días, fuentes y la última importación.",
    parametros: obj({ cliente: CLIENTE }, ["cliente"]), extraer: (d) => limpiar(d) }),
  L({ nombre: "vulnerabilidades_metricas", modulo: "vulnerabilidades", ruta: "/api/vulnerabilidades/metricas",
    descripcion: "Métricas de vulnerabilidades de un cliente: abiertas por prioridad y plazo (vencidas, por vencer), KEV, tiempo medio de remediación de 90 días, tendencia de 12 semanas y política de plazos vigente.",
    parametros: obj({ cliente: CLIENTE }, ["cliente"]), extraer: (d) => limpiar(d) }),
  L({ nombre: "vulnerabilidades_plazos", modulo: "vulnerabilidades", ruta: "/api/vulnerabilidades/plazos",
    descripcion: "Política de plazos de remediación de un cliente: días por severidad (la de fábrica, la global y la propia del cliente), la que rige y los topes para KEV.",
    parametros: obj({ cliente: CLIENTE }, ["cliente"]), extraer: ({ puede_editar_global, ...d } = {}) => limpiar(d) }),
  L({ nombre: "vulnerabilidades_importaciones", modulo: "vulnerabilidades", ruta: "/api/vulnerabilidades/importaciones",
    descripcion: "Importaciones de escáneres de un cliente, de la más nueva a la más vieja: fuente, origen, archivo, cuántos ítems, nuevas, cerradas, reabiertas, sin cambios, activos nuevos, quién y cuándo.",
    parametros: obj({ cliente: CLIENTE, limite: LIMITE(30, 200) }, ["cliente"]), soloModelo: ["limite"], extraer: (d, e) => primeros(d, e.limite || 30) }),
  L({ nombre: "vulnerabilidades_importacion_detalle", modulo: "vulnerabilidades", ruta: "/api/vulnerabilidades/importaciones/:iid",
    descripcion: "Detalle de una importación de escáner: alcance declarado y cada cambio que produjo (vulnerabilidad, activo, severidad, evento y estado antes y después).",
    parametros: obj({ iid: ID("Id de la importación (de vulnerabilidades_importaciones)."), limite: LIMITE(60, 300) }, ["iid"]), soloModelo: ["limite"],
    extraer: ({ cambios = [], alcance = [], cliente_id, ...i } = {}, e) => limpiar({ ...i, alcance: primeros(alcance, 50), cambios: primeros(cambios, e?.limite || 60) }) }),
  L({ nombre: "vulnerabilidades_catalogo", modulo: "vulnerabilidades", ruta: "/api/vulnerabilidades/catalogo",
    descripcion: "Valores válidos de las vulnerabilidades: estados, severidades, fuentes, formatos importables, prioridades y estados de plazo. Sirve para armar los filtros de vulnerabilidades_listar.",
    parametros: obj({}) }),
  L({ nombre: "vulnerabilidades_enriquecimiento", modulo: "vulnerabilidades", ruta: "/api/vulnerabilidades/enriquecimiento",
    descripcion: "Estado de los catálogos con que se priorizan las vulnerabilidades: KEV de CISA y EPSS (cuándo se actualizaron, cuántas entradas y si hay una actualización en curso).",
    parametros: obj({}), extraer: ({ puede_actualizar, ...d } = {}) => limpiar(d) }),
  L({ nombre: "inventario_listar", modulo: "inventario", ruta: "/api/inventario",
    descripcion: "Inventario de activos de un cliente (hardware, software, servicios, información, instalaciones): id, categoría, tipo, nombre, estado, IP, hostname, criticidad, clasificación, propietario, asignado, ubicación, origen y próximo vencimiento. Filtra y pagina; los valores válidos de los filtros están en inventario_taxonomia.",
    parametros: obj({
      cliente: CLIENTE,
      q: { type: "string", maxLength: 100, description: "Texto a buscar en nombre, alias, IP, hostname, serie, propietario, modelo y otros." },
      categoria: { type: "string", maxLength: 100, description: "Categoría (hardware, software, servicio, informacion, intangible, instalacion); varias separadas por coma." },
      tipo: { type: "string", maxLength: 200, description: "Tipo (por ejemplo servidor, notebook, saas); varios separados por coma." },
      estado: { type: "string", maxLength: 200, description: "Estado (por ejemplo produccion, almacen, reparacion); varios separados por coma." },
      criticidad: { type: "string", maxLength: 100, description: "Criticidad; varias separadas por coma." },
      clasificacion: { type: "string", maxLength: 100, description: "Clasificación de la información; varias separadas por coma." },
      origen: { type: "string", maxLength: 100, description: "De dónde vino el activo (manual, csv, importación de un escáner...)." },
      grupo: { type: "string", maxLength: 100, description: "Grupo." },
      venc: { type: "string", enum: ["vencido", "proximo", "sin_fecha"], description: "Por vencimiento: vencido, próximo (90 días) o sin fecha cargada." },
      incluirBajas: { type: "string", enum: ["1"], description: "\"1\" para incluir los dados de baja." },
      orden: { type: "string", enum: ["nombre", "criticidad", "tipo", "estado", "actualizado", "vencimiento"], description: "Orden." },
      limite: LIMITE(30, 100),
      pagina: { type: "integer", minimum: 1, description: "Página (empieza en 1). Para paginar, indicá siempre también limite." },
    }, ["cliente"]), extraer: paginaDe("activos", 30) }),
  L({ nombre: "inventario_detalle", modulo: "inventario", ruta: "/api/inventario/:id",
    descripcion: "Ficha completa de un activo: identificación, red, ubicación, responsables, criticidad, valoración CID, datos de compra, fuentes de las que vino (y en qué se contradicen), vencimientos, asignaciones a personas y componentes.",
    parametros: obj({ id: ID("Id del activo (de inventario_listar).") }, ["id"]), extraer: activoDe }),
  L({ nombre: "inventario_historial", modulo: "inventario", ruta: "/api/inventario/:id/historial",
    descripcion: "Historial de cambios de un activo: qué cambió, quién y cuándo.",
    parametros: obj({ id: ID("Id del activo.") }, ["id"]), extraer: (d) => primeros(d, 50) }),
  L({ nombre: "inventario_resumen", modulo: "inventario", ruta: "/api/inventario/resumen",
    descripcion: "Resumen del inventario de un cliente: activos por categoría, estado, criticidad y origen; semáforo de vencimientos (vencidos, críticos, próximos, al día), los próximos a vencer, proyección de renovaciones a 12 meses y posibles duplicados.",
    parametros: obj({ cliente: CLIENTE }, ["cliente"]), extraer: (d) => limpiar(d) }),
  L({ nombre: "inventario_vencimientos", modulo: "inventario", ruta: "/api/inventario/vencimientos",
    descripcion: "Vencimientos del inventario de un cliente (garantías, soporte, licencias, contratos, certificados, dominios): activo, tipo, fecha, días que faltan, semáforo, costo de renovación, responsable y último aviso.",
    parametros: obj({
      cliente: CLIENTE,
      estado: { type: "string", enum: ["vigente", "renovado", "no_renovar"], description: "Estado del vencimiento (por defecto vigente)." },
      semaforo: { type: "string", enum: ["vencido", "critico", "proximo", "al_dia"], description: "Solo los de ese semáforo." },
      limite: LIMITE(50, 200),
    }, ["cliente"]), soloModelo: ["limite"], extraer: (d, e) => primeros(d, e.limite || 50) }),
  L({ nombre: "inventario_asignaciones", modulo: "inventario", ruta: "/api/inventario/asignaciones",
    descripcion: "Entregas de activos de un cliente a personas: activo, serie, persona, fecha de entrega y de devolución.",
    parametros: obj({
      cliente: CLIENTE,
      persona: { type: "string", maxLength: 200, description: "Persona (exacta)." },
      pendientes: { type: "string", enum: ["1"], description: "\"1\" para traer solo las no devueltas." },
      limite: LIMITE(50, 200),
    }, ["cliente"]), soloModelo: ["limite"], extraer: (d, e) => primeros(d, e.limite || 50) }),
  L({ nombre: "inventario_taxonomia", modulo: "inventario", ruta: "/api/inventario/taxonomia",
    descripcion: "Valores válidos del inventario: categorías y tipos, estados, criticidades, clasificaciones, tipos de vencimiento, disposiciones de baja y fuentes. Sirve para armar los filtros de inventario_listar.",
    parametros: obj({}) }),
  L({ nombre: "notas_listar", modulo: "biblioteca", ruta: "/api/notes",
    descripcion: "Notas de la persona (propias y las que le compartieron), primero las fijadas: id, título, etiquetas, engagement vinculado, dueño, fecha y el comienzo del contenido. El texto completo está en nota_detalle.",
    parametros: obj({
      search: { type: "string", maxLength: 100, description: "Texto a buscar en título o contenido." },
      engagement_id: ID("Solo las vinculadas a este engagement."),
      pinned: { type: "string", enum: ["1"], description: "\"1\" para traer solo las fijadas." },
      tag: { type: "string", maxLength: 60, description: "Etiqueta exacta." },
      limite: LIMITE(40, 150),
    }), soloModelo: ["limite"], extraer: (d, e) => primeros((Array.isArray(d) ? d : []).map(notaCorta), e.limite || 40) }),
  L({ nombre: "nota_detalle", modulo: "biblioteca", ruta: "/api/notes/:id",
    descripcion: "Una nota completa (propia o compartida): título, contenido, etiquetas y engagement vinculado.",
    parametros: obj({ id: ID("Id de la nota (de notas_listar).") }, ["id"]), extraer: (d) => limpiar(d, 0, 12000) }),
  L({ nombre: "papers_listar", modulo: "biblioteca", ruta: "/api/papers",
    descripcion: "Papers de investigación de la persona: id, título, plantilla, categoría, etiquetas, autores, fecha, CVE, CVSS y estado.",
    parametros: obj({}), extraer: (d) => primeros(d, 100) }),
  L({ nombre: "paper_detalle", modulo: "biblioteca", ruta: "/api/papers/:id",
    descripcion: "Un paper de investigación completo por secciones (resumen, introducción, modelo de amenaza, metodología, descripción, causa raíz, impacto, mitigaciones, conclusiones, referencias); cada sección recortada si es muy larga.",
    parametros: obj({ id: ID("Id del paper (de papers_listar).") }, ["id"]), extraer: (d) => limpiar(d, 0, 1200) }),
  L({ nombre: "arsenal_herramientas", modulo: "arsenal", ruta: "/api/arsenal/tools",
    descripcion: "Herramientas del arsenal: clave, nombre, categoría, descripción y si viene en Kali.",
    parametros: obj({ buscar: { type: "string", maxLength: 100, description: "Texto a buscar en la clave, el nombre o la categoría." }, limite: LIMITE(80, 300) }),
    soloModelo: ["buscar", "limite"], extraer: listaFiltrada(["key_name", "label", "arsenal_cat"], 80, (t) => ({ ...t, description: corto(t.description, 200) })) }),
  L({ nombre: "arsenal_comandos", modulo: "arsenal", ruta: "/api/arsenal/commands",
    descripcion: "Comandos del arsenal: herramienta, fase, categoría, título, comando, descripción, etiquetas y técnica MITRE. Filtra por herramienta, fase o texto.",
    parametros: obj({
      herramienta: { type: "string", maxLength: 100, description: "Clave de la herramienta (de arsenal_herramientas), por ejemplo nmap." },
      fase: { type: "string", enum: ["recon", "scanning", "exploitation", "post_exploitation", "general"], description: "Fase." },
      buscar: { type: "string", maxLength: 100, description: "Texto a buscar en el título, el comando o la descripción." },
      limite: LIMITE(40, 150),
    }), soloModelo: ["herramienta", "fase", "buscar", "limite"],
    extraer: (d, e) => {
      let l = Array.isArray(d) ? d : [];
      if (e.herramienta) l = l.filter((c) => c.tool_key === e.herramienta);
      if (e.fase) l = l.filter((c) => c.phase === e.fase);
      l = filtrarTexto(l, e.buscar, ["title", "command", "description", "category"]);
      return primeros(l.map((c) => ({ ...c, command: corto(c.command, 600), description: corto(c.description, 300), notes: corto(c.notes, 300) })), e.limite || 40);
    } }),
  L({ nombre: "scripts_listar", modulo: "arsenal", ruta: "/api/scripts",
    descripcion: "Scripts del arsenal (detección, enumeración, escalada, persistencia...): nombre, categoría, plataforma, lenguaje, tipo, severidad, técnicas MITRE, descripción y el comienzo del código.",
    parametros: obj({ buscar: { type: "string", maxLength: 100, description: "Texto a buscar en el nombre, la categoría o la descripción." }, limite: LIMITE(30, 150) }),
    soloModelo: ["buscar", "limite"],
    extraer: listaFiltrada(["name", "category", "description", "script_type"], 30, (s) => ({ ...s, content: corto(s.content, 500), description: corto(s.description, 300), notes: corto(s.notes, 300) })) }),
  L({ nombre: "exploitdb_buscar", modulo: "inteligencia", ruta: "/api/exploitdb/search",
    descripcion: "Busca exploits y papers en Exploit-DB por texto (producto, versión, CVE). Consulta un servicio externo (exploit-db.com): puede tardar o fallar si no responde. Devuelve id, título, autor y fecha.",
    parametros: obj({ q: { type: "string", minLength: 2, maxLength: 120, description: "Texto a buscar (de 2 a 120 caracteres)." }, limite: LIMITE(30, 100) }, ["q"]),
    soloModelo: ["limite"], extraer: (d, e) => { const r = primeros(d?.papers, e.limite || 30); return { total: d?.total ?? r.total, ...(r.aviso ? { aviso: r.aviso } : {}), resultados: r.items }; } }),
  L({ nombre: "exploitdb_guardados", modulo: "inteligencia", ruta: "/api/exploitdb/saved",
    descripcion: "Entradas de Exploit-DB que guardó la persona: id de Exploit-DB, título, autor, fecha y notas.",
    parametros: obj({}), extraer: (d) => primeros(d, 100) }),
];


module.exports = { HERRAMIENTAS, limpiar, obj, primeros, acotar, corto };
