<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import {
  Activity, ArrowUpRight, Blocks, CircleHelp,
  Clock3, Eye, EyeOff, Fingerprint, Gauge, KeyRound, LayoutDashboard,
  LockKeyhole, LogOut, Menu, Moon, RefreshCw, Search, Server, Settings2, Sun,
  ShieldAlert, ShieldCheck, SlidersHorizontal, Waves, X,
} from '@lucide/vue'
import type { Overview } from '../../server/utils/waf'

const { t, formatLocale, translateError } = useConsoleLocale()

type View = 'overview' | 'traffic' | 'sites' | 'protection' | 'settings'
const view = ref<View>('overview')
const accessKey = ref('')
const secretKey = ref('')
const showSecret = ref(false)
const busy = ref(false)
const error = ref('')
const sidebarOpen = ref(false)
const darkMode = ref(false)
const lastUpdated = ref<Date | null>(null)
const { data: sessionData } = await useFetch<{ authenticated: boolean }>('/api/auth/session', {
  default: () => ({ authenticated: false }),
})
const authenticated = ref(sessionData.value?.authenticated === true)
const data = ref<Overview | null>(null)
if (authenticated.value) {
  const { data: initialData } = await useFetch<Overview>('/api/overview', { default: () => null })
  data.value = initialData.value
}
let refreshTimer: number | undefined

const nav = [
  { id: 'overview' as const, icon: LayoutDashboard },
  { id: 'traffic' as const, icon: Activity },
  { id: 'sites' as const, icon: Server },
  { id: 'protection' as const, icon: ShieldCheck },
  { id: 'settings' as const, icon: SlidersHorizontal },
]
const pageTitle = computed(() => t(view.value))
const readiness = computed(() => data.value?.readiness?.ready === true)
const partialOverview = computed(() => data.value && Object.values(data.value).includes(null))
const rateLimitLabel = computed(() => {
  const enabled = data.value?.rateLimit?.enabled
  return typeof enabled === 'boolean' ? t(enabled ? 'enabled' : 'disabled') : '—'
})
const requestTotal = computed(() => numberAt(data.value?.stats, 'stats.total_requests', 'total_requests'))
const eventTotal = computed(() => numberAt(data.value?.stats, 'stats.total_events', 'total_events'))
const mode = computed(() => String(data.value?.stats.mode ?? '—'))
const modeLabel = computed(() => {
  const value = mode.value.toLowerCase()
  return value === 'block' || value === 'monitor' ? t(value) : mode.value
})

function numberAt(value: unknown, ...paths: string[]) {
  for (const path of paths) {
    const found = path.split('.').reduce<unknown>((current, part) =>
      current && typeof current === 'object' ? (current as Record<string, unknown>)[part] : undefined, value)
    if (typeof found === 'number') return new Intl.NumberFormat(formatLocale.value).format(found)
  }
  return '—'
}
function textValue(value: unknown, fallback = '—') {
  return typeof value === 'string' || typeof value === 'number' ? String(value) : fallback
}
async function connect() {
  error.value = ''
  busy.value = true
  try {
    await $fetch('/api/auth/login', {
      method: 'POST',
      body: { accessKey: accessKey.value, secretKey: secretKey.value },
    })
    authenticated.value = true
    secretKey.value = ''
    accessKey.value = ''
  } catch (reason) {
    error.value = readConsoleError(reason)
    return
  } finally {
    busy.value = false
  }
  await refresh()
  if (!authenticated.value) return
  if (refreshTimer) window.clearInterval(refreshTimer)
  refreshTimer = window.setInterval(() => void refresh(), 15000)
}
async function refresh() {
  if (!authenticated.value || busy.value) return
  busy.value = true
  try {
    data.value = await $fetch<Overview>('/api/overview')
    lastUpdated.value = new Date()
    error.value = ''
  } catch (reason) {
    const status = reason && typeof reason === 'object' ? (reason as { statusCode?: number }).statusCode : undefined
    if (status === 401) {
      if (refreshTimer) window.clearInterval(refreshTimer)
      refreshTimer = undefined
      authenticated.value = false
      data.value = null
    }
    error.value = readConsoleError(reason)
  } finally {
    busy.value = false
  }
}
async function disconnect() {
  if (refreshTimer) window.clearInterval(refreshTimer)
  refreshTimer = undefined
  try { await $fetch('/api/auth/logout', { method: 'POST' }) } catch { /* cookie expires at session end */ }
  authenticated.value = false
  data.value = null
  accessKey.value = ''
  secretKey.value = ''
  error.value = ''
}
function eventField(event: unknown, field: string) {
  return event && typeof event === 'object' ? (event as Record<string, unknown>)[field] : undefined
}
onMounted(() => {
  const savedTheme = localStorage.getItem('webxtra-theme') ?? localStorage.getItem('o3-theme') ?? localStorage.getItem('waf-console-theme')
  darkMode.value = savedTheme === 'dark'
  document.documentElement.classList.toggle('dark-mode', darkMode.value)
  if (authenticated.value) {
    if (data.value) lastUpdated.value = new Date()
    refreshTimer = window.setInterval(() => void refresh(), 15000)
  }
})
function toggleTheme() {
  darkMode.value = !darkMode.value
  localStorage.setItem('webxtra-theme', darkMode.value ? 'dark' : 'light')
  document.documentElement.classList.toggle('dark-mode', darkMode.value)
}
onBeforeUnmount(() => {
  if (refreshTimer) window.clearInterval(refreshTimer)
})
</script>

<template>
  <main v-if="!authenticated" class="login-shell">
    <section class="login-visual">
      <div class="brand brand-large"><span class="brand-mark"><img class="brand-symbol" src="/brand/webxtra-mark.svg" alt="" /></span><span>Webxtra<span class="brand-muted">/</span>WAF</span></div>
      <div class="visual-copy">
        <h1>{{ t('visibility') }}<br /><span>{{ t('control') }}</span><br />{{ t('trust') }}</h1>
        <p>{{ t('loginPitch') }}</p>
      </div>
      <div class="login-art" aria-hidden="true"><div class="login-art-core"><ShieldCheck :size="38" /></div><span></span><i></i><b></b></div>
    </section>
    <section class="login-panel">
      <div class="login-top"><span class="brand brand-small"><span class="brand-mark"><img class="brand-symbol" src="/brand/webxtra-mark.svg" alt="" /></span>Webxtra<span class="brand-muted">/</span>WAF</span><div class="topbar-actions"><LanguageSelect /><button class="theme-button" :aria-label="darkMode ? t('lightModeAction') : t('darkModeAction')" :title="darkMode ? t('lightMode') : t('darkMode')" @click="toggleTheme"><Sun v-if="darkMode" :size="17"/><Moon v-else :size="17"/></button></div></div>
      <div class="login-card">
        <h2>{{ t('welcomeBack') }}</h2>
        <p class="form-subtitle">{{ t('loginIntro') }}</p>
        <form @submit.prevent="connect">
          <label class="field-label" for="access-key">{{ t('accessKey') }}</label>
          <div class="input-wrap"><KeyRound :size="17" /><input id="access-key" v-model="accessKey" autocomplete="username" :placeholder="t('accessKeyPlaceholder')" required /></div>
          <label class="field-label" for="secret-key">{{ t('secretKey') }}</label>
          <div class="input-wrap"><Fingerprint :size="17" /><input id="secret-key" v-model="secretKey" :type="showSecret ? 'text' : 'password'" autocomplete="current-password" placeholder="••••••••••••••••••••••••" required /><button class="reveal-button" type="button" :aria-label="showSecret ? t('hide') : t('show')" @click="showSecret = !showSecret"> <EyeOff v-if="showSecret" :size="16" /><Eye v-else :size="16" /></button></div>
          <div v-if="error" class="form-error"><ShieldAlert :size="16" />{{ translateError(error) }}</div>
          <button class="primary-button login-button" :disabled="busy" type="submit"><span>{{ busy ? t('connecting') : t('connect') }}</span><ArrowUpRight v-if="!busy" :size="17" /><span v-else class="spinner"></span></button>
        </form>
        <div class="credential-note"><LockKeyhole :size="15" /><span>{{ t('credentialNote') }}</span></div>
      </div>
      <div class="login-footer"><span>Webxtra WAF</span><a href="https://github.com/yestefir/webxtra/issues"><CircleHelp :size="14" /> {{ t('help') }}</a></div>
    </section>
  </main>

  <main v-else class="app-shell">
    <aside class="sidebar" :class="{ 'sidebar-open': sidebarOpen }">
      <div class="sidebar-brand"><span class="brand-mark"><img class="brand-symbol" src="/brand/webxtra-mark.svg" alt="" /></span><span>Webxtra<span class="brand-muted">/</span>WAF</span><button :aria-label="t('closeMenu')" class="mobile-close" @click="sidebarOpen = false"><X :size="18" /></button></div>
      <nav class="side-nav">
        <button v-for="item in nav" :key="item.id" :class="{ active: view === item.id }" @click="view = item.id; sidebarOpen = false"><component :is="item.icon" :size="18" /><span>{{ t(item.id) }}</span><span v-if="item.id === 'overview' && !readiness" class="nav-alert"></span></button>
      </nav>
      <div class="sidebar-spacer"></div>
      <div class="sidebar-bottom"><button @click="disconnect"><LogOut :size="16" /> {{ t('signOut') }}</button></div>
    </aside>
    <div v-if="sidebarOpen" class="mobile-backdrop" @click="sidebarOpen = false"></div>
    <section class="main-area">
      <header class="topbar"><div class="topbar-left"><button :aria-label="t('openMenu')" class="mobile-menu" @click="sidebarOpen = true"><Menu :size="20" /></button><div class="breadcrumbs"><span>Webxtra WAF</span><span class="crumb-slash">/</span><b>{{ pageTitle }}</b></div></div><div class="topbar-actions"><LanguageSelect /><button class="theme-button" :aria-label="darkMode ? t('lightModeAction') : t('darkModeAction')" :title="darkMode ? t('lightMode') : t('darkMode')" @click="toggleTheme"><Sun v-if="darkMode" :size="17"/><Moon v-else :size="17"/></button></div></header>
      <div class="page-content">
        <div class="page-heading"><div><h1>{{ pageTitle }}</h1></div><div class="heading-actions"><span class="updated-label"><Clock3 :size="14" /> {{ lastUpdated?.toLocaleTimeString(formatLocale) ?? '—' }}</span><button class="secondary-button" :disabled="busy" @click="refresh"><RefreshCw :size="15" :class="{ spin: busy }" /> {{ t('refresh') }}</button></div></div>
        <div v-if="error" class="connection-warning"><ShieldAlert :size="17" /><span>{{ translateError(error) }}</span><button @click="refresh">{{ t('retry') }}</button></div>
        <div v-else-if="partialOverview" class="connection-warning" role="status"><ShieldAlert :size="17" /><span>{{ t('partialOverview') }}</span><button @click="refresh">{{ t('retry') }}</button></div>
        <template v-if="view === 'overview'">
          <div class="metric-grid">
            <article class="metric-card"><div class="metric-top"><span class="metric-icon blue"><Activity :size="18" /></span><span class="metric-caption">{{ t('totalRequests') }}</span></div><div class="metric-value">{{ requestTotal }}</div><div class="metric-foot"><span class="neutral-trend">{{ t('sinceStartup') }}</span></div></article>
            <article class="metric-card"><div class="metric-top"><span class="metric-icon red"><ShieldAlert :size="18" /></span><span class="metric-caption">{{ t('eventTotal') }}</span></div><div class="metric-value">{{ eventTotal }}</div><div class="metric-foot"><span class="neutral-trend">{{ t('recordedEvents') }}</span></div></article>
            <article class="metric-card"><div class="metric-top"><span class="metric-icon green"><ShieldCheck :size="18" /></span><span class="metric-caption">{{ t('protectionStatus') }}</span><span class="metric-menu">•••</span></div><div class="metric-value metric-word"><span class="status-indicator" :class="readiness ? 'online' : 'offline'"></span>{{ readiness ? t('active') : t('degraded') }}</div><div class="metric-foot"><span :class="readiness ? 'positive-trend' : 'negative-trend'">{{ readiness ? t('ready') : t('checkStatus') }}</span><span>{{ t('readinessCheck') }}</span></div><div class="card-watermark"><ShieldCheck :size="66" /></div></article>
            <article class="metric-card"><div class="metric-top"><span class="metric-icon violet"><Gauge :size="18" /></span><span class="metric-caption">{{ t('operatingModeHeading') }}</span><span class="metric-menu">•••</span></div><div class="metric-value metric-word">{{ modeLabel }}</div><div class="metric-foot"><span class="neutral-trend"><SlidersHorizontal :size="14" /> {{ t('configuration') }}</span><span>{{ t('currentMode') }}</span></div><div class="mode-track"><span :class="mode.toLowerCase() === 'block' ? 'track-on' : ''"></span><span :class="mode.toLowerCase() !== 'block' ? 'track-on' : ''"></span></div><div class="mode-labels"><small>{{ t('modeBlock') }}</small><small>{{ t('modeMonitor') }}</small></div></article>
          </div>
          <div class="content-grid"><section class="panel events-panel"><div class="panel-heading"><div><h2>{{ t('recentEvents') }}</h2></div><button class="text-button" @click="view = 'traffic'">{{ t('allEvents') }} <ArrowUpRight :size="15" /></button></div><div v-if="data?.events?.length" class="event-list"><div v-for="(event, index) in data.events" :key="String(eventField(event, 'id') ?? index)" class="event-row"><span class="event-icon" :class="String(eventField(event, 'severity') ?? 'medium').toLowerCase()"><ShieldAlert :size="16" /></span><div class="event-main"><b>{{ textValue(eventField(event, 'category'), t('wafEvent')) }}</b><span>{{ textValue(eventField(event, 'ip'), t('unknownIp')) }} <i>·</i> {{ textValue(eventField(event, 'site'), t('unknownSite')) }}</span></div><span class="event-severity" :class="String(eventField(event, 'severity') ?? 'medium').toLowerCase()">{{ textValue(eventField(event, 'severity'), 'INFO') }}</span><span class="event-time">{{ textValue(eventField(event, 'created_at') ?? eventField(event, 'time'), '—') }}</span></div></div><div v-else class="empty-state"><div><ShieldCheck :size="22" /></div><b>{{ t(data?.events === null ? 'eventsUnavailable' : 'noEvents') }}</b></div></section>
            <section class="panel health-panel"><div class="panel-heading"><h2>{{ t('serviceHealth') }}</h2></div><div class="health-score"><div class="health-ring" :class="{ degraded: !readiness }"><div><b>{{ readiness ? 'OK' : '—' }}</b></div></div><div class="health-copy"><b>{{ readiness ? t('healthy') : t('reviewNeeded') }}</b></div></div><div class="health-divider"></div><div class="health-row"><span class="health-icon"><Server :size="15" /></span><span>{{ t('wafEngine') }}</span><b :class="readiness ? 'health-ok' : 'health-bad'">{{ readiness ? t('active') : t('degraded') }}</b></div><div class="health-row"><span class="health-icon"><Blocks :size="15" /></span><span>{{ t('ruleEngine') }}</span><b class="health-neutral">{{ textValue(data?.rules?.status, data?.rules ? t('connected') : '—') }}</b></div><div class="health-row"><span class="health-icon"><Gauge :size="15" /></span><span>{{ t('rateLimiter') }}</span><b class="health-neutral">{{ rateLimitLabel }}</b></div><button class="health-detail" @click="view = 'protection'">{{ t('protectionDetails') }} <ArrowUpRight :size="14" /></button></section></div>
          <div class="bottom-grid"><section class="panel telemetry-panel"><div class="panel-heading"><div><h2>{{ t('trafficChart') }}</h2></div></div><div class="telemetry-empty"><Waves :size="28"/><span>{{ t('noData') }}</span></div></section><section class="panel telemetry-panel"><div class="panel-heading"><div><h2>{{ t('connection') }}</h2></div></div><div class="monitor-summary"><span class="status-indicator" :class="readiness ? '' : 'offline'"></span><div><b>{{ lastUpdated?.toLocaleString(formatLocale) ?? '—' }}</b><small>{{ t('refreshInterval') }}</small></div></div><div class="monitor-summary"><Server :size="16"/><div><b>{{ t('privateApi') }}</b></div></div><div class="monitor-summary"><Gauge :size="16"/><div><b>{{ modeLabel }}</b></div></div></section></div>
        </template>
        <template v-else-if="view === 'traffic'"><section class="panel full-panel"><div class="panel-heading"><h2>{{ t('securityEvents') }}</h2><button class="secondary-button" @click="refresh"><RefreshCw :size="15" /> {{ t('refresh') }}</button></div><div v-if="data?.events?.length" class="event-list event-list-large"><div v-for="(event, index) in data.events" :key="String(eventField(event, 'id') ?? index)" class="event-row"><span class="event-icon medium"><ShieldAlert :size="16" /></span><div class="event-main"><b>{{ textValue(eventField(event, 'category'), t('wafEvent')) }}</b><span>{{ textValue(eventField(event, 'ip'), t('unknownIp')) }} <i>·</i> {{ textValue(eventField(event, 'site'), t('unknownSite')) }}</span></div><span class="event-severity medium">{{ textValue(eventField(event, 'severity'), 'INFO') }}</span><span class="event-time">{{ textValue(eventField(event, 'created_at') ?? eventField(event, 'time'), '—') }}</span></div></div><div v-else class="empty-state"><div><Search :size="21" /></div><b>{{ t(data?.events === null ? 'eventsUnavailable' : 'noEventRecords') }}</b></div></section></template>
        <template v-else-if="view === 'sites'"><SitesPanel /></template>
        <template v-else-if="view === 'protection'"><h2 class="page-section-title">{{ t('protectionServices') }}</h2><div class="protection-grid"><article class="panel protection-card"><div class="protection-title"><span class="metric-icon green"><ShieldCheck :size="18" /></span><div><b>{{ t('wafEngine') }}</b></div><span class="service-badge" :class="readiness ? 'good' : 'bad'">{{ readiness ? t('active') : t('degraded') }}</span></div><p>{{ t('wafEngineDescription') }}</p><div class="protection-meta"><span>{{ t('operatingMode') }}</span><b>{{ modeLabel }}</b></div></article><article class="panel protection-card"><div class="protection-title"><span class="metric-icon violet"><Blocks :size="18" /></span><div><b>{{ t('ruleEngine') }}</b></div><span class="service-badge" :class="data?.rules ? 'good' : 'muted'">{{ data?.rules ? t('connected') : '—' }}</span></div><p>{{ t('rulesDescription') }}</p><div class="protection-meta"><span>{{ t('status') }}</span><b>{{ textValue(data?.rules?.status, '—') }}</b></div></article><article class="panel protection-card"><div class="protection-title"><span class="metric-icon orange"><Gauge :size="18" /></span><div><b>{{ t('rateLimiter') }}</b></div><span class="service-badge" :class="data?.rateLimit?.enabled === true ? 'good' : 'muted'">{{ rateLimitLabel }}</span></div><p>{{ t('rateLimiterDescription') }}</p><div class="protection-meta"><span>{{ t('backend') }}</span><b>{{ textValue(data?.rateLimit?.backend, '—') }}</b></div></article></div><SiteSwitches /></template>
        <template v-else><section class="panel settings-panel"><div class="panel-heading"><h2>{{ t('wafSettings') }}</h2></div><div class="settings-notice"><Settings2 :size="19"/><div><b>{{ t('siteSettingsLocation') }}</b><span>{{ t('siteSettingsDescription') }}</span></div></div><div class="settings-row"><div><b>WAF API</b><span>{{ t('internalApiDescription') }}</span></div><code>{{ t('internal') }}</code></div><div class="settings-row"><div><b>{{ t('apiVersion') }}</b></div><code>v1</code></div><div class="settings-row"><div><b>{{ t('credentials') }}</b><span>{{ t('encryptedSession') }}</span></div><span class="credential-status"><LockKeyhole :size="14"/> {{ t('active') }}</span></div><button class="danger-button" @click="disconnect"><LogOut :size="15"/> {{ t('signOut') }}</button></section></template>
      </div>
    </section>
  </main>
</template>

