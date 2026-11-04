import { test, expect } from '@playwright/test';

test('UI-01: login público sin sesión', async ({ page }) => {
  await page.goto('/login');
  await expect(page.getByRole('heading', { name: 'Audit Hub' })).toBeVisible();
  await expect(page.locator('#username')).toBeVisible();
  await expect(page.locator('#password')).toBeVisible();
});

test('UI-02: API protegida sin autenticación', async ({ request }) => {
  const response = await request.get('/api/v1/agents');
  expect(response.status()).toBe(401);
});

test('UI-03: rechazo de contraseña incorrecta', async ({ page }) => {
  await page.goto('/login');
  await page.locator('#username').fill('usuario-inexistente-e2e');
  await page.locator('#password').fill('no-es-la-clave-correcta');
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.locator('#login-error')).toContainText('Invalid username or password');
  await expect(page).toHaveURL(/\/login$/);
});

test('UI-04: login, dashboard y logout del administrador de pruebas', async ({ page }) => {
  const user = process.env.PW_TEST_USERNAME;
  const password = process.env.PW_TEST_PASSWORD;
  test.skip(!user || !password, 'Requiere credenciales efímeras de staging');
  await page.goto('/login');
  await page.locator('#username').fill(user!);
  await page.locator('#password').fill(password!);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page).toHaveURL(/\/$/);
  await expect(page.locator('#agents-body')).toBeVisible();
  const agents = await page.request.get('/api/v1/agents');
  expect(agents.ok()).toBeTruthy();
  const dashboard = await page.request.get('/api/v1/dashboard');
  expect(dashboard.ok()).toBeTruthy();
  await page.locator('#logout').click();
  await expect(page).toHaveURL(/\/login$/);
  const response = await page.request.get('/api/v1/agents');
  expect(response.status()).toBe(401);
});
