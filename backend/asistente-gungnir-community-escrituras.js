"use strict";
/**
 * Escrituras del asistente en Gungnir Community. Nunca se ejecutan solas: el asistente las PROPONE y la persona las
 * aprueba o rechaza en la tarjeta del panel. Usan las mismas rutas que la pantalla, con la sesión de quien lo usa.
 * Adaptadas de la edición Pro (gungnir/backend/asistente-gungnir-escrituras.js), solo las rutas del monolito Community.
 *
 * 🔑 Trabajo de gestión del pentest: hallazgos (con CVSS calculado acá, no por el modelo), retests, alcance, objetivos,
 * metodología, técnicas MITRE, bitácora de fases, horas, estado de vulnerabilidades continuas y notas. `roles` es lo
 * que exige la ruta; el adaptador se lo ofrece solo a esos roles y la API vuelve a controlar.
 *
 * 🔴 Fuera: la bóveda de credenciales, el portal del cliente, subir archivos (evidencias, carta, importaciones), pasar
 * el estado del engagement, borrar engagements o clientes, y toda la administración.
 */

const obj = (properties, required) => ({ type: "object", properties, ...(required ? { required } : {}) });
const ENG = { type: "string", maxLength: 64, description: "Id del engagement (de engagements_listar)." };
const FASE = { type: "string", enum: ["planning", "recon", "scanning", "exploitation", "post_exploitation", "reporting"] };
const SEVERIDAD = { type: "string", enum: ["critical", "high", "medium", "low", "info"] };
const OPERAN = ["admin", "auditor", "pentester"];
const ADMIN_AUDITOR = ["admin", "auditor"];
const corto = (s, n = 80) => { const t = String(s ?? "").replace(/\s+/g, " ").trim(); return t.length > n ? `${t.slice(0, n - 1)}…` : t; };
const idc = (id) => String(id ?? "").slice(0, 8);
const definidos = (e, campos) => campos.filter((k) => e[k] !== undefined);

// ── CVSS 3.1 ───────────────────────────────────────────────────────────────────────────────────────────────────
// El puntaje lo calcula el asistente desde el vector con la especificación (FIRST, CVSS v3.1): una cuenta mal hecha
// por el modelo terminaría en el informe. Ojo: la calculadora de la pantalla tenía mal el factor 8,22 hasta la 1.11.3.
const W = { AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }, AC: { L: 0.77, H: 0.44 }, UI: { N: 0.85, R: 0.62 }, CIA: { N: 0, L: 0.22, H: 0.56 } };
const roundup = (x) => { const i = Math.round(x * 100000); return i % 10000 === 0 ? i / 100000 : (Math.floor(i / 10000) + 1) / 10; };
const VECTOR = /^CVSS:3\.1\/AV:[NALP]\/AC:[LH]\/PR:[NLH]\/UI:[NR]\/S:[UC]\/C:[NLH]\/I:[NLH]\/A:[NLH]$/;
function cvss31(vector) {
  if (!VECTOR.test(String(vector || ""))) return null;
  const v = Object.fromEntries(vector.slice(9).split("/").map((p) => p.split(":")));
  const PR = (v.S === "U" ? { N: 0.85, L: 0.62, H: 0.27 } : { N: 0.85, L: 0.68, H: 0.5 })[v.PR];
  const isc = 1 - (1 - W.CIA[v.C]) * (1 - W.CIA[v.I]) * (1 - W.CIA[v.A]);
  const imp = v.S === "U" ? 6.42 * isc : 7.52 * (isc - 0.029) - 3.25 * Math.pow(isc - 0.02, 15);
  if (imp <= 0) return 0;
  const ex = 8.22 * W.AV[v.AV] * W.AC[v.AC] * PR * W.UI[v.UI];
  return roundup(Math.min(v.S === "U" ? imp + ex : 1.08 * (imp + ex), 10));
}
const severidadDe = (p) => (p === 0 ? "info" : p < 4 ? "low" : p < 7 ? "medium" : p < 9 ? "high" : "critical");
/** Cuerpo de un hallazgo: el puntaje sale del vector; la severidad, del puntaje si no la pasaron. */
function conCvss(resto) {
  const b = { ...resto };
  delete b.cvss_score_31;
  if (b.cvss_vector_31 !== undefined) {
    const p = cvss31(b.cvss_vector_31);
    if (p !== null) { b.cvss_score_31 = p; if (!b.severity) b.severity = severidadDe(p); }
  }
  return b;
}

const CAMPOS_HALLAZGO = {
  title: { type: "string", minLength: 3, maxLength: 300 },
  description: { type: "string", maxLength: 20000, description: "Descripción técnica (markdown)." },
  steps_to_reproduce: { type: "string", maxLength: 20000, description: "Pasos para reproducir (markdown)." },
  affected_asset: { type: "string", maxLength: 500, description: "Activo afectado (URL, host, aplicación)." },
  cvss_vector_31: { type: "string", pattern: VECTOR.source, description: "Vector CVSS 3.1 completo (CVSS:3.1/AV:../AC:../PR:../UI:../S:../C:../I:../A:..). El puntaje se calcula solo." },
  severity: { ...SEVERIDAD, description: "Severidad; si se omite y hay vector, sale del puntaje." },
  business_risk: { type: "string", enum: ["high", "medium", "low"] },
  exploitability: { type: "string", enum: ["proven", "functional", "poc", "theoretical"] },
  cwe_id: { type: "string", maxLength: 20, description: "Por ejemplo CWE-79." },
  cwe_name: { type: "string", maxLength: 200 },
  owasp_category: { type: "string", maxLength: 100, description: "Por ejemplo A03:2021-Injection." },
  mitre_technique_id: { type: "string", maxLength: 20 },
  mitre_technique_name: { type: "string", maxLength: 200 },
  mitre_tactic: { type: "string", maxLength: 100 },
  recommendation: { type: "string", maxLength: 10000, description: "Recomendación de remediación (markdown)." },
  executive_summary: { type: "string", maxLength: 3000, description: "Resumen para la dirección, sin jerga." },
  references_list: { type: "array", maxItems: 20, items: { type: "string", maxLength: 500 } },
  phase_type: FASE,
};

const E = (h) => ({ riesgo: h.metodo === "DELETE" ? "destructiva" : "escritura", roles: OPERAN, ...h });
const enEng = (e) => ({ tipo: "engagement", id: String(e.id) });

const ESCRITURAS = [
  E({ nombre: "hallazgo_crear", modulo: "hallazgos", metodo: "POST", ruta: "/api/engagements/:id/findings",
    descripcion: "Registra un hallazgo en un engagement, con descripción, pasos, activo afectado, vector CVSS 3.1 (el puntaje se calcula solo), CWE, OWASP, MITRE y recomendación. Antes, mirar si ya existe (hallazgos_listar) o si hay plantilla (plantillas_hallazgo_listar). Requiere la aprobación de la persona.",
    parametros: obj({ id: ENG, ...CAMPOS_HALLAZGO }, ["id", "title"]),
    cuerpo: conCvss,
    aviso: "Según la configuración de la organización, un hallazgo grave avisa por correo o webhook al equipo.",
    resumir: (e) => { const p = cvss31(e.cvss_vector_31); return `Registrar el hallazgo "${corto(e.title)}" en el engagement ${idc(e.id)}${p !== null ? ` (CVSS ${p.toFixed(1)}, ${e.severity || severidadDe(p)})` : e.severity ? ` (${e.severity})` : ""}`; },
    destino: (e, r) => (r?.id ? { tipo: "hallazgo", id: String(r.id), detalle: corto(e.title, 60), pestana: String(e.id) } : enEng(e)) }),
  E({ nombre: "hallazgo_modificar", modulo: "hallazgos", metodo: "PUT", ruta: "/api/engagements/:id/findings/:fid",
    descripcion: "Modifica un hallazgo: solo los campos que se pasen. Si cambia el vector CVSS, el puntaje se recalcula. Para el resultado de un retest usar hallazgo_retest. Requiere la aprobación de la persona.",
    parametros: obj({ id: ENG, fid: { type: "string", maxLength: 64, description: "Id del hallazgo." }, ...CAMPOS_HALLAZGO,
      status: { type: "string", enum: ["open", "in_remediation", "fixed", "accepted"] },
      remediation_due_date: { type: "string", pattern: "^\\d{4}-\\d{2}-\\d{2}$", description: "Fecha límite de remediación AAAA-MM-DD." } }, ["id", "fid"]),
    cuerpo: conCvss,
    resumir: (e) => { const c = definidos(e, [...Object.keys(CAMPOS_HALLAZGO), "status", "remediation_due_date"]); const p = cvss31(e.cvss_vector_31);
      return `Modificar el hallazgo ${idc(e.fid)}: ${c.map((k) => (k === "cvss_vector_31" && p !== null ? `CVSS ${p.toFixed(1)}` : k)).join(", ") || "sin cambios"}`; },
    destino: (e) => ({ tipo: "hallazgo", id: String(e.fid), pestana: String(e.id) }) }),
  E({ nombre: "hallazgo_retest", modulo: "hallazgos", metodo: "POST", ruta: "/api/engagements/:id/findings/:fid/retest",
    descripcion: "Registra el resultado de un retest: passed (corregido), failed (sigue abierto) o partial (en remediación), con la severidad tras el retest y notas. Requiere la aprobación de la persona.",
    parametros: obj({ id: ENG, fid: { type: "string", maxLength: 64 }, result: { type: "string", enum: ["passed", "failed", "partial"] },
      retest_severity: SEVERIDAD, notes: { type: "string", maxLength: 5000 } }, ["id", "fid", "result"]),
    resumir: (e) => `Retest del hallazgo ${idc(e.fid)}: ${{ passed: "corregido", failed: "sigue abierto", partial: "parcial" }[e.result]}${e.retest_severity ? `, severidad ${e.retest_severity}` : ""}`,
    destino: (e) => ({ tipo: "hallazgo", id: String(e.fid), pestana: String(e.id) }) }),
  E({ nombre: "hallazgo_aceptar_riesgo", modulo: "hallazgos", metodo: "POST", ruta: "/api/engagements/:id/findings/:fid/accept-risk",
    descripcion: "Marca un hallazgo como riesgo aceptado, con el motivo (por ejemplo, la decisión del cliente). Requiere la aprobación de la persona.",
    parametros: obj({ id: ENG, fid: { type: "string", maxLength: 64 }, reason: { type: "string", minLength: 5, maxLength: 2000 } }, ["id", "fid", "reason"]),
    resumir: (e) => `Aceptar el riesgo del hallazgo ${idc(e.fid)}: "${corto(e.reason)}"`,
    destino: (e) => ({ tipo: "hallazgo", id: String(e.fid), pestana: String(e.id) }) }),
  E({ nombre: "hallazgo_eliminar", modulo: "hallazgos", metodo: "DELETE", ruta: "/api/engagements/:id/findings/:fid", roles: ADMIN_AUDITOR,
    descripcion: "Elimina un hallazgo de un engagement. No se puede deshacer. Requiere la aprobación de la persona.",
    parametros: obj({ id: ENG, fid: { type: "string", maxLength: 64 } }, ["id", "fid"]),
    resumir: (e) => `Eliminar el hallazgo ${idc(e.fid)} del engagement ${idc(e.id)}`, destino: enEng }),
  E({ nombre: "alcance_agregar", modulo: "alcance", metodo: "POST", ruta: "/api/engagements/:id/scope",
    descripcion: "Agrega un elemento al alcance del engagement (IP, rango CIDR, dominio, URL, aplicación u otro), dentro o fuera del alcance. Requiere la aprobación de la persona.",
    parametros: obj({ id: ENG, type: { type: "string", enum: ["ip", "cidr", "domain", "url", "application", "other"] }, value: { type: "string", minLength: 1, maxLength: 500 },
      in_scope: { type: "boolean", description: "false para dejar constancia de algo EXCLUIDO del alcance." }, notes: { type: "string", maxLength: 2000 } }, ["id", "type", "value"]),
    resumir: (e) => `${e.in_scope === false ? "Excluir del" : "Agregar al"} alcance del engagement ${idc(e.id)}: ${e.type} ${corto(e.value, 60)}`, destino: enEng }),
  E({ nombre: "alcance_eliminar", modulo: "alcance", metodo: "DELETE", ruta: "/api/engagements/:id/scope/:sid",
    descripcion: "Quita un elemento del alcance del engagement. Requiere la aprobación de la persona.",
    parametros: obj({ id: ENG, sid: { type: "string", maxLength: 64 } }, ["id", "sid"]),
    resumir: (e) => `Quitar el elemento ${idc(e.sid)} del alcance del engagement ${idc(e.id)}`, destino: enEng }),
  E({ nombre: "objetivo_agregar", modulo: "alcance", metodo: "POST", ruta: "/api/engagements/:id/targets",
    descripcion: "Agrega un objetivo al mapa de ataque (IP, FQDN o URL, sistema operativo, notas; si se llegó pivoteando, desde qué objetivo). Requiere la aprobación de la persona.",
    parametros: obj({ id: ENG, ip_address: { type: "string", maxLength: 45 }, fqdn: { type: "string", maxLength: 255 }, url_address: { type: "string", maxLength: 500 },
      os_type: { type: "string", maxLength: 30, description: "windows, windowsserver, linux, ubuntu, debian, macos, etc." }, notes: { type: "string", maxLength: 2000 },
      owned: { type: "boolean", description: "true si ya está comprometido." }, jumped_from_id: { type: "string", maxLength: 64 } }, ["id"]),
    resumir: (e) => `Agregar el objetivo ${e.ip_address || e.fqdn || e.url_address || "(sin dirección)"} al mapa de ataque del engagement ${idc(e.id)}${e.owned ? " (comprometido)" : ""}`, destino: enEng }),
  E({ nombre: "objetivo_comprometido", modulo: "alcance", metodo: "PATCH", ruta: "/api/engagements/:id/targets/:tid/owned",
    descripcion: "Marca un objetivo del mapa de ataque como comprometido (owned) o lo desmarca. Requiere la aprobación de la persona.",
    parametros: obj({ id: ENG, tid: { type: "string", maxLength: 64 }, owned: { type: "boolean" } }, ["id", "tid", "owned"]),
    resumir: (e) => `Marcar el objetivo ${idc(e.tid)} como ${e.owned ? "comprometido" : "no comprometido"}`, destino: enEng }),
  E({ nombre: "metodologia_marcar", modulo: "metodologia", metodo: "PUT", ruta: "/api/engagements/:id/methodology/:itemKey",
    descripcion: "Marca un ítem del checklist de metodología (por defecto OWASP WSTG) como probado, no aplicable o pendiente, con una nota. Los ítems salen de metodologia_checklist. Requiere la aprobación de la persona.",
    parametros: obj({ id: ENG, itemKey: { type: "string", maxLength: 60, description: "Clave del ítem, por ejemplo WSTG-INPV-05." },
      framework: { type: "string", maxLength: 30, description: "owasp_wstg por defecto." }, status: { type: "string", enum: ["pending", "tested", "not_applicable"] },
      note: { type: "string", maxLength: 2000 } }, ["id", "itemKey", "status"]),
    resumir: (e) => `Marcar ${e.itemKey} como ${{ tested: "probado", not_applicable: "no aplicable", pending: "pendiente" }[e.status]} en el engagement ${idc(e.id)}`, destino: enEng }),
  E({ nombre: "tecnica_agregar", modulo: "metodologia", metodo: "POST", ruta: "/api/engagements/:id/techniques",
    descripcion: "Registra una técnica MITRE ATT&CK usada en el engagement (id, nombre, táctica, herramienta y notas), para el mapa de técnicas y la comparación con el SOC (Purple). Requiere la aprobación de la persona.",
    parametros: obj({ id: ENG, mitre_id: { type: "string", maxLength: 20, description: "Por ejemplo T1059.001." }, name: { type: "string", maxLength: 200 },
      tactic: { type: "string", maxLength: 100 }, tool: { type: "string", maxLength: 100 }, notes: { type: "string", maxLength: 2000 }, phase_type: FASE }, ["id", "mitre_id"]),
    resumir: (e) => `Registrar la técnica ${e.mitre_id}${e.name ? ` (${corto(e.name, 40)})` : ""} en el engagement ${idc(e.id)}`, destino: enEng }),
  E({ nombre: "bitacora_agregar", modulo: "engagements", metodo: "POST", ruta: "/api/engagements/:id/phases/:phase/logs",
    descripcion: "Agrega una entrada a la bitácora de una fase: objetivo, herramienta, comando y notas. Requiere la aprobación de la persona.",
    parametros: obj({ id: ENG, phase: FASE, target: { type: "string", maxLength: 300 }, tool: { type: "string", maxLength: 100 },
      command: { type: "string", maxLength: 2000 }, notes: { type: "string", maxLength: 5000 } }, ["id", "phase"]),
    resumir: (e) => `Anotar en la bitácora de ${e.phase} del engagement ${idc(e.id)}: ${corto(e.tool || e.command || e.notes, 60)}`, destino: enEng }),
  E({ nombre: "fase_estado", modulo: "engagements", metodo: "PUT", ruta: "/api/engagements/:id/phases/:phase/status",
    descripcion: "Cambia el estado de una fase del engagement: no iniciada, en curso o completa. Requiere la aprobación de la persona.",
    parametros: obj({ id: ENG, phase: FASE, status: { type: "string", enum: ["not_started", "in_progress", "completed"] } }, ["id", "phase", "status"]),
    resumir: (e) => `Pasar la fase ${e.phase} del engagement ${idc(e.id)} a ${e.status}`, destino: enEng }),
  E({ nombre: "horas_registrar", modulo: "engagements", metodo: "POST", ruta: "/api/engagements/:id/time",
    descripcion: "Registra horas trabajadas en el engagement (a nombre de quien usa el asistente), con fase, nota y fecha. Requiere la aprobación de la persona.",
    parametros: obj({ id: ENG, hours: { type: "number", minimum: 0.1, maximum: 24 }, phase_type: FASE, note: { type: "string", maxLength: 500 },
      worked_on: { type: "string", pattern: "^\\d{4}-\\d{2}-\\d{2}$", description: "Fecha AAAA-MM-DD (por defecto hoy)." } }, ["id", "hours"]),
    resumir: (e) => `Registrar ${e.hours} h en el engagement ${idc(e.id)}${e.phase_type ? ` (${e.phase_type})` : ""}${e.worked_on ? ` el ${e.worked_on}` : ""}`, destino: enEng }),
  E({ nombre: "vulnerabilidad_estado", modulo: "vulnerabilidades", metodo: "PUT", ruta: "/api/vulnerabilidades/:id/estado",
    descripcion: "Cambia el estado de una vulnerabilidad de un cliente (abierto, en remediación, remediado, riesgo aceptado o falso positivo) con el motivo. Aceptar un riesgo lo decide un administrador o un auditor. Requiere la aprobación de la persona.",
    parametros: obj({ id: { type: "string", maxLength: 64 }, cliente: { type: "string", maxLength: 64, description: "Id del cliente dueño de la vulnerabilidad." },
      estado: { type: "string", enum: ["abierto", "en_remediacion", "remediado", "riesgo_aceptado", "falso_positivo"] },
      motivo: { type: "string", minLength: 3, maxLength: 1000 } }, ["id", "cliente", "estado", "motivo"]),
    resumir: (e) => `Pasar la vulnerabilidad ${idc(e.id)} a ${e.estado.replace("_", " ")}: "${corto(e.motivo, 60)}"` }),
  E({ nombre: "nota_crear", modulo: "biblioteca", metodo: "POST", ruta: "/api/notes",
    descripcion: "Crea una nota en la biblioteca personal (markdown, etiquetas), opcionalmente atada a un engagement. Requiere la aprobación de la persona.",
    parametros: obj({ title: { type: "string", minLength: 2, maxLength: 200 }, content: { type: "string", maxLength: 20000 },
      tags: { type: "array", maxItems: 10, items: { type: "string", maxLength: 40 } }, engagement_id: ENG }, ["title"]),
    resumir: (e) => `Crear la nota "${corto(e.title, 60)}"${e.engagement_id ? ` en el engagement ${idc(e.engagement_id)}` : ""}` }),
];

module.exports = { ESCRITURAS, cvss31, severidadDe };
