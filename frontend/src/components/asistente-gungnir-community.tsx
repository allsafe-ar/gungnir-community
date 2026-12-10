/**
 * Adaptador de Gungnir Community para el panel del asistente (components/asistente/, copia del canónico de
 * utiles/asistente/ui). Acá va SOLO lo propio de Community: token, contexto de pantalla y recarga tras un cambio.
 *
 * Community es de una sola organización: no hay contexto de cliente (clientId siempre vacío) y no hay pantalla de
 * configuración de IA (el proveedor local sale del .env), así que no se define rutaConfiguracion.
 */
import { useSyncExternalStore } from 'react'
import { useNavigate, useRouterState } from '@tanstack/react-router'
import { useQueryClient } from '@tanstack/react-query'
import i18n from 'i18next'
import type { ConfigAsistente, ContextoPantalla, Destino } from '@/components/asistente/tipos'

// ── Recarga de la pantalla tras un cambio aprobado ──────────────────────────────────────────────────────────────
let version = 0
const oyentes = new Set<() => void>()
const suscribir = (f: () => void) => { oyentes.add(f); return () => { oyentes.delete(f) } }
export function useRecargaAsistente() {
  return useSyncExternalStore(suscribir, () => version)
}

// ── Contexto: en qué pantalla está la persona ───────────────────────────────────────────────────────────────────
const PANTALLAS: { prefijo: string; titulo: string }[] = [
  { prefijo: '/dashboard', titulo: 'Tablero' },
  { prefijo: '/engagements', titulo: 'Engagements' },
  { prefijo: '/hallazgos', titulo: 'Hallazgos' },
  { prefijo: '/clientes', titulo: 'Clientes' },
  { prefijo: '/vulnerabilidades', titulo: 'Vulnerabilidades' },
  { prefijo: '/activos', titulo: 'Inventario de activos' },
  { prefijo: '/biblioteca', titulo: 'Biblioteca' },
  { prefijo: '/notas', titulo: 'Notas' },
  { prefijo: '/papers', titulo: 'Papers' },
  { prefijo: '/templates', titulo: 'Plantillas de hallazgos' },
  { prefijo: '/tecnicas', titulo: 'Técnicas MITRE' },
  { prefijo: '/scripts', titulo: 'Scripts' },
  { prefijo: '/comandos', titulo: 'Arsenal' },
].sort((a, b) => b.prefijo.length - a.prefijo.length)

function useContextoCommunity(): ContextoPantalla {
  const ruta = useRouterState({ select: (s) => s.location.pathname })
  const p = PANTALLAS.find((x) => ruta === x.prefijo || ruta.startsWith(`${x.prefijo}/`))
  return { ruta, pestana: p?.titulo }
}

// ── Enlace a un hallazgo cambiado ───────────────────────────────────────────────────────────────────────────────
// La mayoría de los cambios aprobados son sobre un engagement (hallazgos, alcance, metodología): el enlace lleva al
// engagement. El `pestana` del destino trae el id del engagement.
function useIrACommunity() {
  const navegar = useNavigate()
  return (d: Destino) => {
    const eng = d.pestana
    if (eng) void navegar({ to: '/engagements/$engagementId', params: { engagementId: String(eng) } })
    else void navegar({ to: '/engagements' })
  }
}
function describirDestinoCommunity(d: Destino) {
  if (d.tipo === 'hallazgo') return d.detalle ? `Hallazgo · ${d.detalle}` : 'Ver el hallazgo'
  return 'Ver el cambio'
}

export const configAsistenteGungnirCommunity: ConfigAsistente = {
  base: '/api',
  token: () => localStorage.getItem('gungnir_token'),
  idioma: () => (i18n.language || 'es').slice(0, 2),
  useContexto: useContextoCommunity,
  alExpirar: () => window.dispatchEvent(new CustomEvent('session-expired')),
  useAlCambiar: () => {
    const qc = useQueryClient()
    return () => { qc.invalidateQueries(); version++; oyentes.forEach((f) => f()) }
  },
  useIrA: useIrACommunity,
  describirDestino: describirDestinoCommunity,
  modulos: {
    tablero: 'el tablero', engagements: 'los engagements', hallazgos: 'los hallazgos', alcance: 'el alcance',
    evidencias: 'las evidencias', metodologia: 'la metodología', clientes: 'los clientes', plantillas: 'las plantillas',
    vulnerabilidades: 'las vulnerabilidades', inventario: 'el inventario de activos', biblioteca: 'la biblioteca',
    arsenal: 'el arsenal', inteligencia: 'la inteligencia',
  },
  sugerencias: () => [
    'Qué engagements están abiertos y en qué fase va cada uno?',
    'Resumime los hallazgos críticos y altos del engagement, con su CVSS y estado de remediación.',
    'Qué vulnerabilidades continuas están fuera de plazo por severidad?',
  ],
}
