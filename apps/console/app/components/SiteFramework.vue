<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { RefreshCw } from '@lucide/vue'

type Status = {
  site: string; mode: 'auto' | 'nextjs' | 'general'; state: 'learning' | 'nextjs' | 'general'
  signals: number; signals_required: number; clean: number; clean_required: number
  evidence: string | null; since: number
}
const props = defineProps<{ site: Record<string, any>; published: boolean }>()
const emit = defineEmits<{ touch: [] }>()

const status = ref<Status | null>(null)
const busy = ref(false)
const error = ref('')

// `null` is automatic, an empty list is general rules only.
const mode = computed(() => {
  const packs = props.site.rule_packs
  if (!Array.isArray(packs)) return 'auto'
  return packs.includes('nextjs') ? 'nextjs' : 'general'
})
function choose(value: string) {
  props.site.rule_packs = value === 'auto' ? null : value === 'nextjs' ? ['nextjs'] : []
  emit('touch')
}

const label = computed(() => {
  const item = status.value
  if (!item) return ''
  if (item.state === 'nextjs') return 'Next.js tespit edildi, paket açık'
  if (item.state === 'general') return 'Next.js izi yok, paket kapalı'
  return item.signals
    ? `Öğreniyor: ${item.signals}/${item.signals_required} Next.js izi, paket açık`
    : `Öğreniyor: ${item.clean}/${item.clean_required} sayfa, paket açık`
})

async function load(reset = false) {
  if (!props.published) return
  busy.value = true
  error.value = ''
  const name = props.site.name
  try {
    const data = reset
      ? await $fetch<{ sites: Status[] }>('/api/manage/config/detection/reset', { method: 'POST', body: { site: name } })
      : await $fetch<{ sites: Status[] }>('/api/manage/config/detection')
    status.value = data.sites.find((item) => item.site === name) ?? null
  } catch {
    error.value = 'Algılama durumu alınamadı.'
  } finally {
    busy.value = false
  }
}
onMounted(() => load())
watch(() => [props.site.name, props.published], () => { status.value = null; load() })
</script>

<template>
  <div class="framework">
    <h4>Uygulama çatısı <small>mod taslağa kaydedilir</small></h4>
    <select :value="mode" @change="choose(($event.target as HTMLSelectElement).value)">
      <option value="auto">Otomatik algıla</option>
      <option value="nextjs">Next.js</option>
      <option value="general">Yalnızca genel kurallar</option>
    </select>
    <p v-if="error" class="sub">{{ error }}</p>
    <template v-else-if="status?.mode === 'auto'">
      <p class="state">{{ label }}</p>
      <p v-if="status.evidence" class="sub">İz: <code>{{ status.evidence }}</code></p>
      <p class="sub">Son durum değişikliği: {{ new Date(status.since * 1000).toLocaleString('tr-TR') }}</p>
      <div class="bar">
        <button class="secondary-button" :disabled="busy" @click="load()">Durumu yenile</button>
        <button class="secondary-button" :disabled="busy" @click="load(true)"><RefreshCw :size="14" /> Yeniden algıla</button>
      </div>
    </template>
  </div>
</template>

<style scoped>
.framework { display: grid; gap: 8px; justify-items: start }
h4 { margin: 0; font-size: 13px }
h4 small { color: var(--muted); font-weight: 400; font-size: 11px; margin-left: 6px }
select { border: 1px solid var(--line); background: var(--surface-2); color: var(--text); border-radius: 6px; padding: 9px 11px; font: 13px var(--mono); outline: none }
.state { margin: 0; font-size: 13px }
.sub { color: var(--muted); font-size: 12px; margin: 0 }
.bar { display: flex; gap: 10px }
</style>
