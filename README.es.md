[![English](https://img.shields.io/badge/lang-en-blue)](README.md)

<div align="center">
  <img src="logo.png" alt="Gungnir Logo" width="600"/>

  # Gungnir Community - Offensive Security Manager

  **Plataforma de gestión del ciclo de vida de pentesting - libre y open source**

  *Powered by [AllSafe Security Solutions](https://www.allsafe.com.ar)*

  ![Node.js](https://img.shields.io/badge/Node.js-24_LTS-339933?style=flat-square&logo=node.js&logoColor=white)
  ![React](https://img.shields.io/badge/React-19-61DAFB?style=flat-square&logo=react&logoColor=black)
  ![MySQL](https://img.shields.io/badge/MySQL-8.4_LTS-4479A1?style=flat-square&logo=mysql&logoColor=white)
  ![License](https://img.shields.io/badge/License-AGPL--3.0-blue?style=flat-square)
  ![Version](https://img.shields.io/badge/Version-1.5.3-blue?style=flat-square)

  [![Sitio web](https://img.shields.io/badge/Sitio_web-allsafe.com.ar%2Fgungnir--community-ff3131?style=for-the-badge&labelColor=1e324d)](https://allsafe.com.ar/gungnir-community/)
</div>

---

Gungnir Community es una plataforma de gestión de pentesting libre y open source que cubre todo el ciclo de vida del engagement - desde el onboarding del cliente hasta la entrega del informe PDF.

> El nombre proviene de Gungnir, la lanza de Odín en la mitología nórdica. Forjada por los enanos de Nidavellir, nunca falla su objetivo. Un símbolo de precisión y fuerza imparable.

---

## 🤝 Engagements de la Comunidad

Gungnir tiene un intercambio de engagements integrado: **exportá cualquier engagement como ZIP e importalo en cualquier instancia con un solo clic** - hallazgos, fases, operation logs, scope y archivos de evidencia incluidos.

La comunidad comparte walkthroughs, writeups CTF y templates metodológicos en la carpeta [`community-engagements/`](community-engagements/) de este repositorio. Descargá uno, importalo, y tenés un engagement completamente documentado listo para explorar.

El listado completo está en [`community-engagements/`](community-engagements/) - walkthroughs CTF (HTB, VulnHub), escenarios de entrenamiento y templates metodológicos, con nuevas contribuciones de la comunidad.

**Cómo importar:** Engagements → **Importar** → seleccioná el `.zip`. Todo se recrea automáticamente con nuevos IDs.

**Cómo compartir el tuyo:**
1. Abrí cualquier engagement → **Exportar ZIP** en el sidebar
2. Revisá el ZIP - sin credenciales reales, datos del cliente ni IPs de producción
3. Abrí un Pull Request agregando tu `.zip` a `community-engagements/` con una descripción breve

> ⚠️ Siempre inspeccioná los ZIPs de terceros antes de importarlos. El `engagement.json` es texto plano - podés abrirlo en cualquier editor.

---

## Qué es Gungnir Community?

Gungnir Community incluye todo lo que un equipo de pentesting necesita para ejecutar engagements profesionales:

- **Ciclo de vida completo del engagement** - clientes, fases (Planificación → Reconocimiento → Escaneo → Explotación → Post-Explotación → Reporte), o **modo custom** con fases completamente personalizadas (nombre libre, plan de trabajo, carga de documentos y actualizaciones de progreso); operation logs, gestión de scope, carga de evidencias por fase (con badge de conteo), mapeo MITRE ATT&CK
- **Exportar/Importar engagements (ZIP)** - exportá cualquier engagement como un ZIP portátil e importalo en cualquier instancia de Gungnir; incluye todo: hallazgos, fases, operation logs, scope, técnicas y archivos de evidencia
- **Editor de hallazgos** con calculadora visual CVSS 3.1, clasificación CWE + OWASP, seguimiento de estado y **Markdown** en descripción / pasos / recomendación (con vista previa)
- **Export CSV de hallazgos** por engagement (compatible con Excel), además del export ZIP
- **Auto-populate por CVE** - ingresá un CVE ID y Gungnir completa automáticamente el vector CVSS, score, descripción y CWE desde la API de NVD
- **Reporte PDF de pentesting** - salida profesional con secciones ejecutiva y técnica
- **Importación XML** - importar hallazgos desde Nessus (.nessus), Burp Suite (.xml), OpenVAS (.xml) y Nmap (-oX .xml) directamente en cualquier fase del engagement
- **Gestión de vulnerabilidades por cliente** - seguimiento continuo de los escaneos periódicos (Nessus, OpenVAS, Nmap, ZAP, Burp) y del análisis de código e imágenes (SARIF 2.1.0, Trivy, Nuclei) sobre un inventario único de activos, con deduplicación, cierre y reapertura automáticos, historial, EPSS y KEV de CISA gratis con actualización diaria, prioridad calculada y plazos por severidad; una vulnerabilidad puede pasar a un engagement como hallazgo
- **Arsenal de comandos** - 2.300+ comandos de pentesting buscables (Recon, Web, Network, Active Directory, Post-Explotación, Evasión y más) - incluye OWASP ZAP, tshark, searchsploit, smbmap, wes-ng, técnicas SysNative Windows y más
- **Templates de hallazgos** - 22 templates preconfigurados: web (SQLi, XSS, CSRF, SSRF, XXE, RCE, path traversal, etc.), **Active Directory** (Kerberoasting, AS-REP Roasting, envenenamiento LLMNR/NBT-NS), **IoT** (credenciales por defecto, firmware sin cifrar) y **Mobile** (almacenamiento inseguro, falta de certificate pinning) + biblioteca personalizada
- **Tema dark/light por usuario** persistido en la base de datos (te sigue entre dispositivos), la versión del producto visible en la app y un aviso para recargar cuando se publica una versión nueva
- **OSINT / Recon** - Shodan, VirusTotal, Censys, crt.sh, RDAP, DNS usando tus propias API keys (sin vendor lock-in)
- **Notas** - notas personales en markdown con sistema de tags, pin y compartir entre usuarios
- **Research Papers** - editor estructurado de investigación de vulnerabilidades (templates Black Hat / académico / técnico) con integración directa a Exploit-DB - buscá, previsualizá y guardá papers en tu biblioteca local
- **Auth** - JWT (12h), TOTP 2FA (RFC 6238), lockout de cuenta, control de acceso por rol
- **Asistente de IA (Forseti)** - se abre desde cualquier pantalla, sabe en qué estás y hace el trabajo del engagement: consulta y trabaja engagements, hallazgos y vulnerabilidades con los permisos de quien lo usa; cada cambio espera aprobación y queda en la auditoría, y nunca administra. **Solo IA local** (Ollama o un servidor compatible en tu red), así ningún dato del engagement sale de tu infraestructura. Mínimo `qwen2.5:7b`, recomendado `qwen2.5:14b`
- **Internacionalización** - Español (por defecto) e Inglés, configurable por usuario

> Buscás **Team Engagements** (colaboración multiusuario por engagement con visibilidad restringida por default, asignación de fases, feed de actividad y **presencia/sync en tiempo real por WebSocket**), **feeds de scanners Nessus/OpenVAS en vivo**, **sincronización con CRM AllSafe**, el **dashboard de Operaciones ejecutivo**, **writeups guardados y compartibles**, los **proveedores de IA pagos** para el asistente con multi-clave y configuración por organización (Community corre el asistente con **solo IA local**), o el **hosting SaaS multi-tenant con licenciamiento por cliente**? Esas funcionalidades están disponibles en [Gungnir Pro](https://www.allsafe.com.ar).

---

## Community vs Pro

| Funcionalidad | Community | Pro |
|---|:---:|:---:|
| Gestión de clientes | ✅ | ✅ |
| Ciclo de vida del engagement (fases, logs, scope, evidencias por fase) | ✅ | ✅ |
| Modo custom (fases completamente personalizadas) | ✅ | ✅ |
| Exportar/Importar engagements (ZIP) | ✅ | ✅ |
| Repositorio de engagements community | ✅ | ✅ |
| Editor de hallazgos (CVSS 3.1, CWE, OWASP, MITRE) | ✅ | ✅ |
| Reporte PDF de pentesting | ✅ | ✅ |
| Importación XML (Nessus, Burp, OpenVAS, Nmap) | ✅ | ✅ |
| Arsenal de comandos (2.300+ comandos, incl. OWASP ZAP) | ✅ | ✅ |
| Templates de hallazgos (22 built-in incl. AD / IoT / Mobile + personalizados) | ✅ | ✅ |
| Notas con compartir | ✅ | ✅ |
| Export CSV de hallazgos | ✅ | ✅ |
| Markdown en hallazgos (descripción / pasos / recomendación) | ✅ | ✅ |
| Tema dark/light por usuario (persistido) | ✅ | ✅ |
| OSINT / Recon (Shodan, VirusTotal, Censys, crt.sh, DNS) | ✅ | ✅ |
| Auto-populate por CVE (NVD) | ✅ | ✅ |
| TOTP 2FA + lockout de cuenta | ✅ | ✅ |
| Roles: admin / auditor / pentester | ✅ | ✅ |
| i18n: Español + Inglés | ✅ | ✅ |
| Audit log | ✅ | ✅ |
| Mapa de Ataque (canvas de topología de red interactivo) | ✅ | ✅ |
| Remediación / reprueba (retest) del hallazgo: fecha límite, diff de severidad, aceptación de riesgo | ✅ | ✅ |
| Registro de tiempo por fase y operador | ✅ | ✅ |
| Cobertura de metodología (checklist WSTG v4.2 + PTES, % de cobertura) | ✅ | ✅ |
| Export de capa MITRE ATT&CK Navigator (interoperable con Gjallarhorn) | ✅ | ✅ |
| Inventario de activos por cliente (inventario único, revisión de duplicados, vencimientos) | ✅ | ✅ |
| Gestión de vulnerabilidades: importación manual (Nessus, OpenVAS, Nmap, ZAP, Burp, SARIF 2.1.0, Trivy, Nuclei), deduplicación, cierre y reapertura, historial | ✅ | ✅ |
| Pase de una vulnerabilidad a un engagement (desde la ficha o en lote, sin duplicar) | ✅ | ✅ |
| EPSS y KEV de CISA (diario), prioridad calculada, plazos por severidad y métricas | ✅ | ✅ |
| Conectores programados de vulnerabilidades (Wazuh, OpenVAS) y API de importación para CI/CD | ❌ | ✅ |
| Anotaciones sobre evidencia (markup de capturas) | ✅ | ✅ |
| Avisos de hallazgos por correo / webhook | ✅ | ✅ |
| **Team Engagements** - membresía por engagement + visibilidad restringida por default | ❌ | ✅ |
| **Team Engagements** - asignación de fases + feed de actividad por engagement | ❌ | ✅ |
| **Colaboración en tiempo real** - presencia en vivo + auto-sync (WebSocket) | ❌ | ✅ |
| **Writeups** guardados y compartibles (en Community son un generador local) | ❌ | ✅ |
| Feed de scans Nessus en vivo | ❌ | ✅ |
| Feed de tareas OpenVAS en vivo | ❌ | ✅ |
| Sync CRM AllSafe | ❌ | ✅ |
| Dashboard de Operaciones (métricas ejecutivas, gráficos) | ❌ | ✅ |
| Branding PDF personalizado + logo de organización | ❌ | ✅ |
| **Puente Purple** (compara las técnicas del engagement con la capa de detección del SOC) | ❌ | ✅ |
| **Portal de cliente** de solo lectura (enlace con token, vista saneada) | ❌ | ✅ |
| **Bóveda de credenciales** capturadas, cifrada AES-256-GCM | ❌ | ✅ |
| **KB de hallazgos recurrentes** por cliente | ❌ | ✅ |
| **Multi-tenant / SaaS** (instancias aisladas por cliente, drill-down del staff) | ❌ | ✅ |
| **Licencias** (serial, plan, tope de usuarios, vencimiento, solo-lectura al vencer) | ❌ | ✅ |
| **Asistente de IA (Forseti)** - hace el trabajo del engagement con tus permisos, cada cambio espera aprobación, auditado | ✅ *(solo IA local)* | ✅ |
| Asistente de IA: **proveedores pagos** (Anthropic, OpenAI, DeepSeek, Grok, Gemini), multi-clave y config **por organización** | ❌ | ✅ |
| Research Papers (editor estructurado + integración Exploit-DB) | ✅ | ✅ |

> **Ruta de actualización (Community → Pro)**: el esquema de Pro es un **superconjunto** del de Community, así que tus datos migran sin perder nada. Si te self-hosteás Pro, las migraciones de esquema (aditivas) corren solas al primer arranque. Si pasás al SaaS alojado de AllSafe, se importan tus datos y se asignan a tu organización (tenant). En cualquier caso conservás todo.

---

## Screenshots

<div align="center">

**Dashboard**
<br/>
<img src="screenshots/1-dashboard.png" alt="Dashboard" width="900"/>

<br/><br/>

| **Editor de Hallazgos** | **Reporte PDF** |
|:---:|:---:|
| <img src="screenshots/2-editor-hallazgos.png" alt="Editor de Hallazgos" width="440"/> | <img src="screenshots/4-reportes.png" alt="Reporte PDF" width="440"/> |

<br/>

| **Arsenal de Comandos (2.300+ comandos)** | **Browser de Técnicas** |
|:---:|:---:|
| <img src="screenshots/3-arsenal-comandos.png" alt="Arsenal de Comandos" width="440"/> | <img src="screenshots/5-tecnicas.png" alt="Browser de Técnicas" width="440"/> |

<br/>

| **OSINT / Recon** | **Notas** |
|:---:|:---:|
| <img src="screenshots/8-OSINT.png" alt="OSINT Recon" width="440"/> | <img src="screenshots/9-notas.png" alt="Notas" width="440"/> |

<br/>

| **Research Papers - Integración Exploit-DB** | **Research Papers - Editor estructurado** |
|:---:|:---:|
| <img src="screenshots/10-explot-db.png" alt="Integración Exploit-DB" width="440"/> | <img src="screenshots/7-papers.png" alt="Editor Research Papers" width="440"/> |

<br/>

| **Biblioteca de Scripts** | **Mapa de Ataque** |
|:---:|:---:|
| <img src="screenshots/6-scripts.png" alt="Biblioteca de Scripts" width="440"/> | <img src="screenshots/11-attackmap.png" alt="Mapa de Ataque" width="440"/> |

<br/>

**Espacio de Trabajo del Engagement**
<br/>
<img src="screenshots/12-engagement.png" alt="Espacio de Trabajo del Engagement" width="900"/>

<br/><br/>

**Reporte PDF**
<br/>
<img src="screenshots/13-pdf.png" alt="Reporte PDF" width="900"/>

</div>

---

## Características principales

### Ciclo de vida del Engagement
- **Gestión de clientes** - empresa, industria, contacto, historial de engagements
- **Engagements** - ciclo de vida completo con fases estructuradas: Planificación → Reconocimiento → Escaneo → Explotación → Post-Explotación → Reporte; o **modo custom** - creá engagements con fases completamente personalizadas (nombre libre, plan de trabajo, carga de documentos y actualizaciones de progreso)
- **Operation logs** - registro con timestamp de comandos/herramientas por fase, con objetivo, herramienta, comando, notas y resultado (éxito/fallo); **Sync de scope** - importación de todos los targets únicos desde los logs al scope con puertos y OS inferidos
- **Gestión de scope** - activos en/fuera de scope con tipo de OS, lista de puertos, flag pwned y resumen de vulnerabilidades
- **Carga de evidencias** - adjuntos de archivos **por fase** (un panel de evidencias por fase); el sidebar muestra el contador (`ev.`) y el botón se destaca con un badge cuando hay archivos adjuntos; incluidas en el ZIP de exportación/importación
- **Mapeo MITRE ATT&CK** - técnicas vinculadas directamente al engagement
- **i18n** - interfaz completa en español e inglés, switcheable por usuario

### Hallazgos
- **Editor completo de hallazgos** con severidad (Crítico/Alto/Medio/Bajo/Info), seguimiento de estado, activo afectado, descripción, pasos para reproducir y resumen ejecutivo
- **Calculadora visual CVSS 3.1** - constructor interactivo de vector (AV/AC/PR/UI/S/C/I/A), score calculado en tiempo real
- **Mapeo CWE + OWASP** - clasificación por hallazgo
- **Táctica + técnica MITRE** - mapeadas a nivel de hallazgo
- **Campos de riesgo de negocio y explotabilidad**
- **Auto-populate por CVE** - ingresá un CVE ID, Gungnir consulta la API de NVD y completa automáticamente el vector CVSS, score, descripción y CWE
- **Templates de hallazgos** - 22 templates preconfigurados + biblioteca personalizada

### Reportes
- **Generación de PDF** - reporte de pentesting con secciones ejecutiva y técnica
- **Logo por operador** - subible desde la configuración de perfil

### Arsenal & Referencia
- **Biblioteca de comandos** - 2.300+ comandos de pentesting categorizados y buscables, incluyendo OWASP ZAP (scan pasivo, scan activo, scan API/OpenAPI, modo proxy, reporte HTML/JSON), Burp Suite, tshark, searchsploit, smbmap, wes-ng y más
- **Gestor de scripts** - almacená y organizá scripts propios
- **Biblioteca** - recursos de referencia y documentación interna
- **Writeups** - gestión de writeups de vulnerabilidades
- **Técnicas** - browser de técnicas ofensivas con mapeo MITRE
- **Notas** - notas personales en markdown con sistema de tags, pin y visor read-only con renderizado formateado; vinculables a un engagement; compartibles entre usuarios

### Asistente de IA (Forseti)
- **Trabaja dentro del sistema** - se abre desde cualquier pantalla, sabe en qué pantalla está la persona y hace el trabajo: consulta y trabaja engagements, hallazgos, el inventario de vulnerabilidades y el arsenal de comandos
- **Con los permisos de quien lo usa** - cada herramienta es la propia API del sistema llamada con la sesión de la persona: puede lo que ese rol (admin / pentester) puede y nada más, y nunca administra (usuarios, roles, configuración, credenciales, auditoría)
- **Nada cambia sin aprobación** - cada escritura queda propuesta hasta que la persona la aprueba, y lo que se hizo va a la auditoría
- **Solo IA local** - corre con Ollama o un servidor compatible con OpenAI en tu propia red; un proveedor que mandaría los datos afuera queda rechazado. Por privacidad, ningún dato del engagement sale de tu infraestructura. Se configura en el `.env` (`ASISTENTE_PROVEEDOR=ollama`). Modelos recomendados: mínimo `qwen2.5:7b` (~5 GB, GPU de 8 GB), recomendado `qwen2.5:14b` (~9 GB) para mejor razonamiento multi-paso
- Los proveedores pagos (Anthropic, OpenAI, DeepSeek, Grok, Gemini), cargar varias claves a la vez y la configuración por organización son solo de **Pro**

### Exportar/Importar Engagements
- **Exportar ZIP** - exportá cualquier engagement con fidelidad completa: hallazgos (CVSS, MITRE, CWE, estado original), operation logs (timestamps preservados), scope con puertos/OS/pwned, técnicas, metadata de fases; el nombre del archivo usa el titulo del engagement
- **Importar ZIP** - importá un ZIP en cualquier instancia de Gungnir; todos los datos se recrean con nuevos IDs; compatible con formato v1.0 y v2.0; el cliente se busca por nombre o se crea automáticamente
- **Repositorio community** - compartí y descargá templates de engagements vía [`community-engagements/`](community-engagements/); ideal para walkthroughs CTF, escenarios de entrenamiento y ejemplos metodológicos

### Importación XML de Scanners
Importar hallazgos desde archivos de salida de scanners directamente en cualquier fase del engagement:

| Scanner | Formato | Mapeo de severidad |
|---------|---------|-------------------|
| Nessus | `.nessus` (XML) | Plugin severity 0-4 → info/low/medium/high/critical |
| Burp Suite | `.xml` | String de severidad → mapeado |
| OpenVAS | `.xml` | Score base CVSS → bucket de severidad |
| Nmap | `-oX .xml` | Heurística por puerto → info por defecto |

### Gestión de vulnerabilidades
Seguimiento continuo por cliente, separado de los engagements: un engagement tiene principio y fin, y los escaneos periódicos muestran el estado de la infraestructura del cliente a lo largo del tiempo.
- **Inventario único de activos por cliente** - cada vulnerabilidad cuelga de un activo. Los escaneos suman los equipos que encuentran; la IP sola nunca une dos activos, queda para que la revise una persona
- **Importación manual** de archivos de Nessus, OpenVAS, Nmap, ZAP y Burp, y del análisis de código e imágenes en SARIF 2.1.0, Trivy JSON y Nuclei JSONL. Lo de código e imágenes cuelga del repositorio (`repo:servidor/org/app`) o de la imagen sin etiqueta (`imagen:registro/app`), como activos de software. Reimportar el mismo escaneo no duplica nada: el mismo CVE (o la misma regla del escáner) en el mismo activo y puerto es una sola vulnerabilidad, aunque la informen dos herramientas
- **Cierre y reapertura** - una vulnerabilidad se cierra sola solo cuando un escaneo de la misma herramienta cubrió su activo y no la volvió a encontrar; si vuelve, se reabre. Riesgo aceptado y falso positivo son decisiones de una persona y ninguna importación las cambia
- **Historial** de cada cambio y de cada importación, con lo nuevo, lo cerrado, lo reabierto y lo que siguió igual, y una pestaña de vulnerabilidades en cada activo
- **Pase a engagement** - desde la ficha o en lote desde el listado, una vulnerabilidad pasa a ser un hallazgo de un engagement del mismo cliente, sin duplicarse y con historial en los dos lados. Un retest aprobado aparece en la ficha con un atajo para cerrar la vulnerabilidad a mano; no la cierra solo
- **Prioridad y plazos** - EPSS (FIRST) y el catálogo KEV (CISA) se bajan una vez por día, gratis. La prioridad combina severidad, EPSS y KEV; plazos por severidad (7/30/90/120 días por defecto, propios de cada cliente si hace falta), con 15 días como máximo para lo que está en KEV. Métricas: vencidas, por vencer, en KEV, MTTR, antigüedad y tendencia de 12 semanas
- En instalaciones sin salida a internet, `VULN_FUENTES_EXTERNAS=0`: todo sigue funcionando con lo que ya está guardado
- Los conectores programados (Wazuh, OpenVAS) y la API de importación para CI/CD son de Gungnir Pro. El esquema de la base es el mismo, así que al pasar a Pro se conserva toda la historia

### OSINT / Recon
- **Shodan** - inteligencia de IPs, puertos abiertos, CVEs, geolocalización
- **VirusTotal** - reputación de dominios/IPs e inteligencia de amenazas
- **Censys** - datos de certificados e infraestructura
- **crt.sh** - enumeración de subdominios por certificate transparency
- **RDAP** - registro de dominio y datos de propietario
- **DNS** - resolución de registros A, MX, NS, TXT, CNAME

### Seguridad & Auth

La seguridad es una característica de primer nivel - la misma base de hardening que la suite comercial de AllSafe:

- **JWT** - expiración 12h con revocación por `token_version` al cambiar contraseña o deshabilitar usuario
- **TOTP 2FA** - RFC 6238, setup via código QR, deshabilitable con confirmación
- **Lockout de cuenta** - 5 intentos fallidos → bloqueo de 15 minutos, **persistido en la base de datos** (sobrevive reinicios)
- **bcrypt** para el hashing de contraseñas (salt por usuario)
- **Headers de seguridad** (Helmet) + **rate limiting HTTP** sobre la API (1000 req/15 min, los archivos del panel no cuentan); el ingreso tiene su propio límite de 30 intentos cada 15 minutos por dirección, además del bloqueo por cuenta
- **Control de acceso por rol** - `admin` / `auditor` / `pentester` con guards de rutas granulares
- **Audit log** - todas las acciones de creación/modificación/eliminación/importación registradas con usuario, IP y timestamp
- **SQL 100% parametrizado** - sin queries armadas por concatenación, sin vectores de inyección (OWASP Top 10 2021)
- **Arranque fail-fast** - el backend no inicia con un `JWT_SECRET` ausente, de ejemplo o de menos de 32 caracteres
- **CORS** restringido al origen configurado (sin comodín)

---

## Stack tecnológico

| Capa | Tecnología |
|------|-----------|
| Backend | Node.js 24 LTS + Express (single-file, arranque rápido) |
| Frontend | React 19 + Vite + TanStack Router |
| UI | shadcn/ui + Tailwind CSS v4 |
| State | Zustand (auth) + TanStack Query (server state) |
| Gráficos | Recharts |
| Base de datos | MySQL 8.4 LTS (8.0+) / MariaDB 10.11+ |
| Auth | JWT + bcryptjs + TOTP puro JS (RFC 6238) |
| PDF | jsPDF + html2canvas |
| File upload | multer (evidencias, XML de scanners, logos) |
| i18n | react-i18next |

---

## Requisitos

| Componente | Versión |
|---|---|
| Node.js | **24 LTS, 24.22.1 o posterior**. Esa versión trae los parches de seguridad de octubre de 2026. Node.js 20 está fuera de soporte y ya no recibe parches, por eso no se admite |
| MySQL | 8.4 LTS recomendada (funciona desde 8.0). También MariaDB 10.11 o posterior |
| Docker (opción B) | Docker Engine 24 o posterior con Compose v2. Las imágenes son `node:24-alpine` y `mysql:8.4` |
| Sistema operativo (opción A) | Ubuntu 22.04 / 24.04 o Debian 12, con las actualizaciones de seguridad al día |

Cada versión se revisa con `npm audit` en backend y frontend y sale con **0 vulnerabilidades conocidas** en sus dependencias. Mantené Node.js en el último parche de la 24 y reconstruí la imagen de Docker (`docker compose build --pull`) cuando salga uno nuevo.

## Instalación

### Opción A - Script de instalación (recomendado para servidores Linux)

```bash
git clone https://github.com/allsafe-ar/gungnir-community.git
cd gungnir-community
chmod +x install.sh && sudo ./install.sh
```

Probado en Ubuntu 22.04 / 24.04 y Debian 12. Instala Node.js, MySQL, nginx y PM2 automáticamente.

### Opción B - Docker

```bash
git clone https://github.com/allsafe-ar/gungnir-community.git
cd gungnir-community
cp .env.example .env
# Editá .env: definí DB_PASSWORD, DB_ROOT_PASSWORD y JWT_SECRET (openssl rand -hex 32)
docker compose up -d
```

### Opción C - Manual

```bash
# Backend
cd backend
npm install
cp .env.example .env
# Editá .env: credenciales de DB + JWT_SECRET fuerte (mín. 32 caracteres)
npm start

# Frontend
cd frontend
npm install
npm run build   # Build de producción → dist/
```

Credenciales iniciales (primer arranque): usuario `admin`. No hay contraseña por defecto: se toma de `ADMIN_PASSWORD_INICIAL` si está definida, y si no se genera una aleatoria que aparece **una sola vez** en el log del backend (`pm2 logs gungnir` o `docker compose logs app`). El primer ingreso obliga a cambiarla. Las cuentas que ya existen no se modifican.

Después de instalar, probá importar un engagement de la comunidad para explorar todas las funcionalidades: andá a **Engagements → Importar** y seleccioná un `.zip` de [`community-engagements/`](community-engagements/).

---

## Arquitectura

```
gungnir-community/
├── backend/
│   ├── server.js              # Backend Express single-file
│   ├── inventario/            # Módulo único de inventario de activos (copia del canónico de AllSafe)
│   ├── inventario-community.js  # Adaptador del inventario (activos por cliente)
│   ├── vulnerabilidades*.js   # Gestión de vulnerabilidades: rutas, motor, prioridad, EPSS/KEV
│   ├── importacion-escaneres.js # Parsers de escáneres para la gestión de vulnerabilidades
│   ├── integrations/
│   │   ├── recon.js           # Integraciones OSINT (Shodan, VT, Censys, etc.)
│   │   └── http.js            # Helper HTTP
│   ├── package.json
│   └── .env.example
└── frontend/
    ├── src/
    │   ├── features/          # Un directorio por dominio de feature
    │   ├── routes/            # Routing file-based con TanStack Router
    │   ├── components/        # Componentes UI compartidos + layout
    │   ├── stores/            # Zustand auth store
    │   ├── lib/               # API client, generación PDF, utilidades
    │   └── locales/           # es.json + en.json
    └── ...
```

---

## Roles

| Rol | Capacidades |
|-----|------------|
| `admin` | Acceso total - usuarios, configuración, todos los engagements, API keys |
| `auditor` | Crear y gestionar engagements y hallazgos, importar scans - sin gestión de usuarios |
| `pentester` | Operar dentro de los engagements asignados - crear hallazgos, logs, evidencias |

---

## Roadmap

### v1.1
- [x] Arsenal ampliado a 2.300+ comandos (tshark, searchsploit, smbmap, wes-ng, PS SysNative, OWASP ZAP y más)
- [x] **Exportar/Importar engagements (ZIP)** - intercambio portable entre instancias
- [x] **Repositorio de engagements community** - compartí y descargá templates vía `community-engagements/`
- [x] Edición inline del título del engagement
- [x] Auto-estado de engagement - cuando todas las fases se completan, el estado se actualiza automáticamente

### v1.2 - v1.5 (entregadas)
- [x] Markdown en hallazgos, export CSV, tema por usuario y templates nuevos de AD / IoT / Mobile (v1.2)
- [x] Remediación y reprueba (retest), registro de tiempo, cobertura WSTG v4.2 + PTES, export de capa ATT&CK Navigator, anotaciones sobre evidencia y avisos de hallazgos (v1.3)
- [x] Gestión de vulnerabilidades por cliente con EPSS, KEV, prioridad y plazos (v1.4)
- [x] Importación SARIF 2.1.0, Trivy y Nuclei, y pase de una vulnerabilidad a un engagement (v1.5)

### Próximo
- [ ] Promoción automática de hallazgos desde Nmap (reglas de riesgo por puerto)
- [ ] Más templates de engagements community (web app, AD, IoT, mobile)
- [ ] Templates de reportes Word/Docx

---

## Aviso Legal

Gungnir está diseñado exclusivamente para su uso en entornos autorizados: engagements de pentesting profesionales, ejercicios Red Team, auditorías de seguridad y competencias CTF - siempre con autorización escrita explícita del propietario del sistema.

El uso de herramientas de seguridad ofensiva contra sistemas sin autorización es ilegal en la mayoría de las jurisdicciones. AllSafe Security Solutions y los autores de esta plataforma no asumen ninguna responsabilidad por el uso no autorizado o ilícito. El operador es el único responsable de garantizar la autorización correspondiente antes de realizar cualquier evaluación de seguridad.

---

## Autor

Creado por **Eduardo Emiliano Alaniz** ([@h4wkby73](https://github.com/h4wkby73))
[AllSafe Security Solutions](https://www.allsafe.com.ar)

---

## Aviso de Marca Registrada

Los nombres "AllSafe", "AllSafe Security Solutions", "Gungnir" y todos los logos asociados son marcas comerciales de AllSafe Security Solutions. La licencia AGPL-3.0 que cubre este software no otorga ningun derecho sobre estas marcas o logos. No podés usarlos para identificar, respaldar ni promover productos derivados de este software sin autorización previa y por escrito de AllSafe Security Solutions.

---

## Licencia

GNU Affero General Public License v3.0 - ver archivo [LICENSE](LICENSE).

Si modificás y desplegás Gungnir Community como servicio, debés publicar tus modificaciones bajo la misma licencia.

---

## Seguridad

Encontraste una vulnerabilidad? Por favor reportala de forma privada - ver [SECURITY.md](SECURITY.md).

---

<div align="center">
  <sub>Powered by <a href="https://www.allsafe.com.ar">AllSafe Security Solutions</a></sub>
</div>
