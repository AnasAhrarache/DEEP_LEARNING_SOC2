// Real screenshots for the report. Started by make_demo.py --screenshots, with every backend real and a new database.
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))
const { chromium, expect } = createRequire(join(here, '../frontend/package.json'))('@playwright/test')
const plan = JSON.parse(readFileSync(process.argv[2], 'utf8'))
const accounts = JSON.parse(readFileSync(plan.accounts, 'utf8'))
const folder = join(here, '../docs/screenshots')
mkdirSync(folder, { recursive: true })

const browser = await chromium.launch()
const page = await browser.newPage({ viewport: { width: 1280, height: 860 }, baseURL: plan.url })
page.setDefaultTimeout(20_000)
const pictures = {} // saved together at the end, so that a failure never leaves a mixed set
async function shot(name) {
  await page.waitForLoadState('networkidle')
  if (await page.getByText('Mock data', { exact: true }).count()) throw new Error(`${name} shows mock data`)
  pictures[name] = await page.screenshot()
}
const menu = (name) => page.getByRole('navigation').getByRole('link', { name }).click()
async function investigate(id) {
  await page.goto(`/incidents/${encodeURIComponent(id)}`)
  await page.getByRole('button', { name: 'Investigate', exact: true }).click()
  await expect(page.getByRole('button', { name: 'Investigate again' })).toBeEnabled({ timeout: 900_000 })
}

try {
  await page.goto('/')
  await page.getByLabel('User name').fill('approver')
  await page.getByLabel('Password').fill(accounts.approver)
  await page.getByRole('button', { name: 'Sign in' }).click()
  await expect(page.getByRole('heading', { name: 'Incidents' })).toBeVisible()

  await investigate(plan.unclear)
  await expect(page.getByRole('heading', { name: 'Out of scope: not enough evidence' })).toBeVisible()
  await shot('out-of-scope')

  await investigate(plan.incident)
  await expect(page.locator('.verdict')).toContainText('True positive')
  await shot('incident')
  await menu('Incidents')
  await expect(page.getByRole('heading', { name: 'Incidents' })).toBeVisible() // the page before has tables too
  await expect(page.locator('tbody')).toContainText('Out of scope')
  await shot('incidents')
  await page.goBack()
  await page.locator('a[href^="/graph?node="]').first().click()
  await expect(page.locator('.node').first()).toBeVisible()
  await shot('graph')

  await menu('Approvals')
  const action = page.locator('article.action').filter({ hasText: 'Block IP address' }).first()
  await action.getByLabel('Comment').fill('Confirmed with the network team')
  await shot('approvals')
  await action.getByRole('button', { name: 'Approve' }).click()
  await action.getByRole('button', { name: 'Execute in sandbox' }).click()
  await expect(action).toHaveCount(0, { timeout: 60_000 })

  await menu('Audit log')
  await page.getByLabel('Event').selectOption('execution')
  await expect(page.locator('tbody')).toContainText('"status":"executed"')
  await page.getByRole('button', { name: 'Verify the chain' }).click()
  await expect(page.getByText('The chain is intact.')).toBeVisible()
  await shot('audit')

  await menu('Monitoring')
  await expect(page.getByRole('row').filter({ hasText: 'Investigation latency' })).toContainText('median')
  await shot('monitoring')

  await menu('Experiments')
  await expect(page.locator('.chart').first()).toBeVisible()
  await shot('experiments')

  for (const [name, image] of Object.entries(pictures)) writeFileSync(join(folder, `${name}.png`), image)
  writeFileSync(plan.result, '[]')
  console.log(`${Object.keys(pictures).length} screenshots in docs/screenshots`)
} catch (error) {
  await page.screenshot({ path: join(plan.work, 'failure.png') }).catch(() => undefined)
  console.error(error)
  process.exitCode = 1
} finally {
  await browser.close()
}
