// Records the README demo against a running instance.
// Usage (see .github/assets/README.md):
//   docker run --rm --network host -u "$(id -u):$(id -g)" -e HOME=/tmp -e BASE=http://127.0.0.1:14400 \
//     -v "$PWD/scripts:/rec" -w /rec mcr.microsoft.com/playwright:v1.66.0-noble \
//     sh -c 'npm i -s --no-save playwright@1.66.0 && node record-demo.mjs'
import { chromium } from 'playwright';

const browser = await chromium.launch();
const size = { width: Number(process.env.WIDTH || 1920), height: Number(process.env.HEIGHT || 1080) };
const ctx = await browser.newContext({ viewport: size, recordVideo: { dir: './video', size } });
const page = await ctx.newPage();
await page.goto(`${process.env.BASE || 'http://localhost:14400'}/`);
await page.waitForTimeout(700);
await page.getByRole('button', { name: /I UNDERSTAND/i }).click();
await page.waitForTimeout(400);
await page.click('#targetInput');
await page.keyboard.type(process.env.TARGET || 'github.com', { delay: 80 });
await page.click('#runBtn');
await page.waitForSelector('[data-service="blocklists"] details', { timeout: 30000 });
await page.waitForTimeout(1500);

// Results keep streaming in above, so pin each section in place while it is shown.
const pin = async (find, ms) => {
  for (let t = 0; t < ms; t += 250) {
    await page.evaluate(find);
    await page.waitForTimeout(250);
  }
};
const section = (s) => `document.querySelector('.service-section[data-service="${s}"]')?.scrollIntoView({ block: 'start' })`;
await page.waitForSelector('[data-service="whois"] details', { timeout: 30000 });
await pin(section('whois'), 2200);
await pin(section('dnssec'), 2600);
await pin(section('blocklists'), 3000);
await page.waitForSelector('[data-service="http"] details', { timeout: 30000 });
await pin(section('http'), 2500);
await pin(`[...document.querySelectorAll('[data-service="http"] .dns-type, [data-service="http"] dt')]
  .find((el) => el.textContent.includes('FIREWALL'))?.scrollIntoView({ block: 'start' })`, 5000);
await page.waitForTimeout(1200);
await ctx.close();
await browser.close();
