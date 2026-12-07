<script setup lang="ts">
import en from '../locales/en.json'
import tr from '../locales/tr.json'

const { locale, t } = useConsoleLocale()
</script>

<template>
  <select v-model="locale" class="language-select" :aria-label="t('language')">
    <option value="en" lang="en">{{ en.languageName }}</option>
    <option value="tr" lang="tr">{{ tr.languageName }}</option>
  </select>
</template>

<style scoped>
.language-select {
  height: 34px;
  padding: 0 8px;
  color: var(--text);
  background: var(--surface);
  border: 1px solid var(--line);
  border-radius: 6px;
  font-size: 12px;
}
</style>
