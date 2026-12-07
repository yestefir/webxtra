<script setup lang="ts">
const { locale, t } = useConsoleLocale()

useHead(() => ({
  htmlAttrs: { lang: locale.value },
  meta: [{ name: 'description', content: t('consoleDescription') }],
}))
</script>

<template><NuxtPage /></template>
