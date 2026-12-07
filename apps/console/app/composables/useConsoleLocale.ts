import en from '../locales/en.json'
import tr from '../locales/tr.json'

type Locale = 'en' | 'tr'
type MessageKey = keyof typeof en
type MessageValues = Record<string, string | number>

const catalogs: Record<Locale, Record<MessageKey, string>> = { en, tr }
const errorKeys = new Map<string, MessageKey>([
  ['Invalid credentials', 'invalidCredentials'],
  ['Invalid credentials or WAF API unavailable', 'credentialsOrUnavailable'],
  ['Too many login attempts', 'tooManyAttempts'],
  ['Not authenticated', 'notAuthenticated'],
  ['Challenge is not configured', 'challengeNotConfigured'],
  ['WAF API request failed', 'upstreamFailure'],
  ['Failed to fetch', 'upstreamFailure'],
  ['The operation failed.', 'operationFailed'],
])

export function readConsoleError(reason: unknown) {
  const failure = reason as {
    data?: { error?: unknown; statusMessage?: string; message?: string }
    statusMessage?: string
    message?: string
  } | null
  const apiError = failure?.data?.error
  if (typeof apiError === 'string' && apiError) return apiError
  return failure?.data?.statusMessage ?? failure?.data?.message ?? failure?.statusMessage
    ?? failure?.message ?? 'The operation failed.'
}

export function useConsoleLocale() {
  const preference = useCookie<string>('webxtra-locale', {
    default: () => 'en',
    maxAge: 60 * 60 * 24 * 365,
    sameSite: 'lax',
    path: '/',
  })
  const current = useState<Locale>('console-locale', () => preference.value === 'tr' ? 'tr' : 'en')
  const locale = computed<Locale>({
    get: () => current.value,
    set: (value) => {
      current.value = value
      preference.value = value
    },
  })
  const formatLocale = computed(() => locale.value === 'tr' ? 'tr-TR' : 'en-US')

  function t(key: MessageKey, values?: MessageValues) {
    const message = catalogs[locale.value][key]
    return values ? message.replace(/\{(\w+)\}/g, (marker, name: string) => String(values[name] ?? marker)) : message
  }

  function formatCount(kind: 'site' | 'page', count: number) {
    const form = count === 1 ? 'One' : 'Other'
    return t(kind === 'site' ? `siteCount${form}` : `pageCount${form}`, {
      count: new Intl.NumberFormat(formatLocale.value).format(count),
    })
  }

  function translateError(message: string) {
    const key = errorKeys.get(message)
    return key ? t(key) : message
  }

  return { locale, formatLocale, t, formatCount, translateError }
}
