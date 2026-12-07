<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { FilePlus2, Save, Trash2, TriangleAlert, Wand2 } from '@lucide/vue'

const { t, translateError } = useConsoleLocale()

type Change = { path: string; kind: 'added' | 'removed' | 'changed' }
type PageChange = Change
type Info = { path: string; size: number }
type PageList = { published: Info[]; draft: Info[] | null; changes: Change[] }
type PageFile = { path: string; source: 'draft' | 'published' | 'builtin'; content: string }
type State = { pages: { enabled: boolean }; draft: null | { page_changes: PageChange[] } } & Record<string, any>

const props = defineProps<{ state: State | null; hosts: string[]; restrict?: boolean }>()
const emit = defineEmits<{ update: [state: State] }>()

type Kind = 'challenge' | 'maintenance'
const kinds: Kind[] = ['challenge', 'maintenance']
const shared = ['index.html', 'theme.css', 'vars.json', 'src/styles.css', 'src/runtime.js', 'src/app.js']
const filesOf = (kind: Kind) => [...shared, kind === 'challenge' ? 'src/pow.js' : 'src/api.js']


const host = ref('')
const kind = ref<Kind>('maintenance')
const file = ref('index.html')
const content = ref('')
const loaded = ref('')
const source = ref<PageFile['source'] | 'new'>('new')
const list = ref<PageList | null>(null)
const busy = ref(false)
const error = ref('')
const notice = ref<(() => string) | null>(null)

const path = computed(() => `${host.value}/${kind.value}/${file.value}`)
const hostValid = computed(() => host.value === '_default' || /^[a-z0-9_][a-z0-9._-]*$/.test(host.value))
const current = computed(() => list.value?.draft ?? list.value?.published ?? [])
const exists = (name: string) => current.value.some((item) => item.path === `${host.value}/${kind.value}/${name}`)
const changeOf = (name: string) =>
  props.state?.draft?.page_changes.find((item) => item.path === `${host.value}/${kind.value}/${name}`)?.kind
const dirty = computed(() => content.value !== loaded.value)
const suggestions = computed(() => {
  const seen = new Set<string>(['_default', ...props.hosts])
  for (const item of current.value) seen.add(item.path.split('/')[0] ?? '')
  return [...seen].filter(Boolean).sort()
})

async function call<T>(target: string, method = 'GET', body?: unknown): Promise<T> {
  try {
    return await $fetch<T>(`/api/manage/${target}`, { method: method as 'GET', body: body as Record<string, unknown> })
  } catch (reason) {
    throw new Error(readConsoleError(reason))
  }
}

async function run(action: () => Promise<void>) {
  busy.value = true
  error.value = ''
  notice.value = null
  try {
    await action()
  } catch (reason) {
    error.value = (reason as Error).message
  } finally {
    busy.value = false
  }
}

async function refreshList() {
  list.value = await call<PageList>('config/pages')
}

async function open() {
  notice.value = null
  if (!hostValid.value || !host.value) {
    content.value = loaded.value = ''
    source.value = 'new'
    return
  }
  if (!exists(file.value)) {
    content.value = loaded.value = ''
    source.value = 'new'
    return
  }
  const page = await call<PageFile>(`config/page?path=${encodeURIComponent(path.value)}`)
  content.value = loaded.value = page.content
  source.value = page.source
}

const load = () => run(async () => {
  if (!props.state?.pages.enabled) return
  await refreshList()
  await open()
})
onMounted(load)
// Inside a site, only that site's host names are offered.
watch(() => props.hosts, (hosts) => {
  if (props.restrict && hosts.length && !hosts.includes(host.value)) host.value = hosts[0]!
}, { immediate: true })
watch(() => props.state?.pages.enabled, load)
watch(kind, () => {
  if (!filesOf(kind.value).includes(file.value)) file.value = 'index.html'
})
watch([host, kind, file], () => void run(open))

const save = () => run(async () => {
  const next = await call<State>('config/page', 'PUT', { path: path.value, content: content.value })
  emit('update', next)
  await refreshList()
  loaded.value = content.value
  source.value = 'draft'
  notice.value = () => t('pageSaved')
})

const remove = () => run(async () => {
  const next = await call<State>(`config/page?path=${encodeURIComponent(path.value)}`, 'DELETE')
  emit('update', next)
  await refreshList()
  content.value = loaded.value = ''
  source.value = 'new'
  notice.value = () => t('pageRemoved')
})

const useBuiltin = () => run(async () => {
  const page = await call<PageFile>(`config/page?path=${encodeURIComponent(path.value)}&source=builtin`)
  content.value = page.content
  notice.value = () => t('builtinLoaded')
})

const label = { added: 'new', removed: 'pendingRemoval', changed: 'changed' } as const
</script>

<template>
  <section class="pages">
    <div class="row-head">
      <b>{{ t('pageTemplates') }}</b>
      <span class="sub">{{ t('pageTemplateWorkflow') }}</span>
    </div>

    <p v-if="state && !state.pages.enabled" class="msg warn">
      <TriangleAlert :size="15" /> {{ t('enablePages', { directory: 'pages_dir' }) }}
    </p>

    <template v-else>
      <p v-if="error" class="msg bad"><TriangleAlert :size="15" /> {{ translateError(error) }}</p>
      <p v-if="notice" class="msg good">{{ notice() }}</p>

      <div class="pick">
        <label>{{ t('hostName') }}
          <select v-if="restrict" v-model="host"><option v-for="item in hosts" :key="item" :value="item">{{ item === '_default' ? t('defaultHost') : item }}</option></select>
          <template v-else>
            <input v-model.trim="host" list="page-hosts" :placeholder="t('hostPlaceholder')" :class="{ invalid: host && !hostValid }" />
            <datalist id="page-hosts"><option v-for="item in suggestions" :key="item" :value="item" /></datalist>
          </template>
        </label>
        <div class="seg" role="tablist">
          <button v-for="item in kinds" :key="item" :class="{ active: kind === item }" @click="kind = item">{{ t(item) }}</button>
        </div>
      </div>
      <p v-if="host && !hostValid" class="msg bad">{{ t('invalidHost') }}</p>

      <div v-if="host && hostValid" class="editor">
        <ul class="files">
          <li v-for="name in filesOf(kind)" :key="name">
            <button :class="{ active: file === name }" @click="file = name">
              <span class="dot" :class="{ on: exists(name) }"></span>{{ name }}
              <em v-if="changeOf(name)" class="tag" :class="changeOf(name)">{{ t(label[changeOf(name)!]) }}</em>
            </button>
          </li>
        </ul>
        <div class="body">
          <div class="row-head">
            <code>{{ path }}</code>
            <span class="sub">
              <template v-if="source === 'new'">{{ t('noPageFile') }}</template>
              <template v-else-if="source === 'draft'">{{ t('inDraft') }}</template>
              <template v-else>{{ t('published') }}</template>
            </span>
          </div>
          <textarea v-model="content" spellcheck="false" rows="18" :placeholder="source === 'new' ? t('defaultTemplatePlaceholder') : ''"></textarea>
          <p class="sub">{{ t(kind === 'challenge' ? 'challengeTemplateHint' : 'maintenanceTemplateHint') }}</p>
          <div class="bar">
            <button class="secondary-button" :disabled="busy || !dirty || !content" @click="save"><Save :size="15" /> {{ t('saveDraft') }}</button>
            <button class="secondary-button" :disabled="busy" :title="t('loadBuiltinTitle')" @click="useBuiltin"><Wand2 :size="15" /> {{ t('loadBuiltin') }}</button>
            <button class="danger-button" :disabled="busy || source === 'new'" @click="remove"><Trash2 :size="15" /> {{ t('removeFile') }}</button>
            <span v-if="dirty" class="sub">{{ t('unsavedChanges') }}</span>
          </div>
        </div>
      </div>
      <p v-else class="sub"><FilePlus2 :size="14" /> {{ t('chooseHost') }}</p>
    </template>
  </section>
</template>

<style scoped>
.pages { display: grid; gap: 12px }
.row-head, .bar { display: flex; gap: 10px; align-items: center; flex-wrap: wrap }
.row-head { justify-content: space-between }
.sub { color: var(--muted); font-size: 12px; margin: 0 }
.pick { display: flex; gap: 14px; align-items: flex-end; flex-wrap: wrap }
.pick label { display: flex; flex-direction: column; gap: 6px; font-size: 12px; color: var(--muted); min-width: 260px }
input, select, textarea {
  border: 1px solid var(--line); background: var(--surface-2); color: var(--text);
  border-radius: 6px; padding: 9px 11px; font: 13px var(--mono); outline: none; min-width: 0;
}
input:focus, select:focus, textarea:focus { border-color: var(--blue) }
input.invalid { border-color: var(--red) }
textarea { width: 100%; resize: vertical; line-height: 1.5; tab-size: 2; white-space: pre; overflow: auto }
.seg { display: flex; gap: 6px }
.seg button, .files button {
  padding: 7px 14px; border: 1px solid var(--line); border-radius: 6px;
  background: var(--surface-2); color: var(--text); font-size: 12px;
}
.seg button.active, .files button.active { border-color: var(--blue); color: var(--blue); font-weight: 600 }
.editor { display: grid; grid-template-columns: 210px minmax(0, 1fr); gap: 14px }
.files { list-style: none; margin: 0; padding: 0; display: grid; gap: 6px; align-content: start }
.files button { width: 100%; text-align: left; display: flex; align-items: center; gap: 8px; font-family: var(--mono) }
.dot { width: 7px; height: 7px; border-radius: 50%; background: var(--line); flex: none }
.dot.on { background: var(--green) }
.body { display: grid; gap: 10px; min-width: 0 }
.msg { display: flex; gap: 8px; align-items: flex-start; padding: 10px 12px; border-radius: 6px; font-size: 12px; margin: 0 }
.msg.bad { background: color-mix(in srgb, var(--red) 12%, transparent); color: var(--red); border: 1px solid color-mix(in srgb, var(--red) 30%, transparent) }
.msg.good { background: color-mix(in srgb, var(--green) 12%, transparent); color: var(--green); border: 1px solid color-mix(in srgb, var(--green) 30%, transparent) }
.msg.warn { background: color-mix(in srgb, #e1b87f 16%, transparent); color: #b8812f; border: 1px solid color-mix(in srgb, #e1b87f 40%, transparent) }
.tag { font-size: 10px; font-style: normal; padding: 1px 7px; border-radius: 10px; margin-left: auto }
.tag.added { background: color-mix(in srgb, var(--green) 18%, transparent); color: var(--green) }
.tag.removed { background: color-mix(in srgb, var(--red) 18%, transparent); color: var(--red) }
.tag.changed { background: color-mix(in srgb, var(--blue) 18%, transparent); color: var(--blue) }
@media (max-width: 800px) { .editor { grid-template-columns: 1fr } }
</style>
