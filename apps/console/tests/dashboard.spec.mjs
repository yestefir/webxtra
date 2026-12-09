import { spawn } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { once } from 'node:events'
import { createServer } from 'node:http'
import { expect, test } from '@playwright/test'

const accessKey = randomBytes(12).toString('hex')
const secretKey = randomBytes(24).toString('hex')

async function listen(server) {
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  return server.address().port
}

function close(server) {
  return new Promise(resolve => server.close(resolve))
}

test('loads the dashboard on login and keeps available data during a WAF outage', async ({ page }) => {
  let degraded = false
  const waf = createServer((request, response) => {
    const path = new URL(request.url, 'http://localhost').pathname
    const routes = {
      '/v1/auth/verify': {},
      '/v1/stats': { total_requests: degraded ? 43 : 42, mode: 'block' },
      '/v1/readyz': { ready: !degraded, checks: { database: degraded ? 'unavailable' : 'ok' } },
      '/v1/events': degraded ? { error: 'Events unavailable' } : [],
      '/v1/rules/status': { status: 'loaded' },
      '/v1/rate-limit': { enabled: true },
    }
    response.statusCode = !(path in routes) ? 404 : degraded && ['/v1/readyz', '/v1/events'].includes(path) ? 503 : 200
    response.setHeader('Content-Type', 'application/json')
    response.end(JSON.stringify(routes[path] ?? {}))
  })
  const wafPort = await listen(waf)
  const reservation = createServer()
  const port = await listen(reservation)
  await close(reservation)
  const base = `http://127.0.0.1:${port}`
  const server = spawn(process.execPath, ['.output/server/index.mjs'], {
    env: {
      ...process.env,
      NODE_ENV: 'production',
      NITRO_HOST: '127.0.0.1',
      NITRO_PORT: String(port),
      NUXT_WAF_API_URL: `http://127.0.0.1:${wafPort}`,
      NUXT_SESSION_PASSWORD: randomBytes(32).toString('hex'),
    },
    stdio: 'inherit',
  })

  try {
    await expect.poll(async () => {
      try {
        return (await page.request.get(`${base}/api/auth/session`, { timeout: 1000 })).status()
      } catch {
        return 0
      }
    }).toBe(200)

    await page.goto(base)
    await page.locator('#access-key').fill(accessKey)
    await page.locator('#secret-key').fill(secretKey)
    const firstOverview = page.waitForResponse(response => new URL(response.url()).pathname === '/api/overview', { timeout: 5000 })
    await page.locator('button[type=submit]').click()
    expect((await firstOverview).ok()).toBe(true)
    await expect(page.getByText('42', { exact: true })).toBeVisible()

    degraded = true
    await page.getByRole('button', { name: 'Refresh', exact: true }).click()
    await expect(page.getByText('43', { exact: true })).toBeVisible()
    await expect(page.getByText('Degraded', { exact: true }).first()).toBeVisible()
    await expect(page.getByText('Some dashboard data is unavailable.')).toBeVisible()
    await expect(page.getByText('Event data is unavailable')).toBeVisible()
  } finally {
    if (server.exitCode === null && server.signalCode === null) {
      const exited = once(server, 'exit')
      server.kill()
      await exited
    }
    await close(waf)
  }
})
