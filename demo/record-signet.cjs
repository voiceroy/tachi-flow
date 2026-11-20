// Records the tachi-flow demo against the hosted server's signet desks,
// following demo-plan.md. Writes raw-signet.webm plus cuts-signet.json
// (spans to drop: waits for signet blocks).
//
// The demo identity must already hold signet coins and Tachi VTXOs:
//   SIGNET_USER=path/to/user.json   {secret_hex, pubkey_hex, tachi_xonly_hex, l1_address}
//   SPEND=path/to/spend             signs a P2WPKH spend (see .scratch/spend)
// The page's faucet only answers a browser, so the script pays the swap's
// fund address from the identity's own coins, as the user would by hand.
const { chromium } = require('playwright');
const { execFileSync } = require('child_process');
const fs = require('fs');
const path = require('path');

const URL = process.env.DEMO_URL || 'https://tachi-flow-production.up.railway.app/?net=signet';
const BTC_API = 'https://mempool.space/signet/api';
const USER = JSON.parse(fs.readFileSync(process.env.SIGNET_USER, 'utf8'));
const SPEND = process.env.SPEND;
const OUT = __dirname;
const W = 1440, H = 900;
const IN_SATS = 12000, OUT_SATS = 10000, CURVE_SATS = 150000;

const log = (...a) => console.error(new Date().toISOString().slice(11, 19), ...a);

// The explorer sometimes drops a connection; retry rather than lose the run.
async function api(url, opts) {
  for (let i = 0; ; i++) {
    try { return await fetch(url, { ...opts, signal: AbortSignal.timeout(20000) }); } catch (e) {
      if (i >= 8) throw e;
      log('retrying', url, e.cause?.code || e.message);
      await new Promise((r) => setTimeout(r, 5000));
    }
  }
}

// Pay `sats` to `dest` from the identity's largest confirmed coin; change back to it.
async function payFrom(dest, sats) {
  const utxos = await (await api(`${BTC_API}/address/${USER.l1_address}/utxo`)).json();
  const fee = 400;
  const u = utxos.filter((x) => x.status.confirmed).sort((a, b) => b.value - a.value)[0];
  if (!u || u.value < sats + fee + 600) throw new Error('identity has no coin big enough for ' + sats);
  const hex = execFileSync(SPEND, [USER.secret_hex, u.txid, String(u.vout), String(u.value), dest,
    String(sats), String(fee), USER.l1_address], { env: { ...process.env, BITCOIN_NETWORK: 'signet' } })
    .toString().trim();
  const r = await api(`${BTC_API}/tx`, { method: 'POST', body: hex });
  const txid = (await r.text()).trim();
  if (!r.ok) throw new Error('broadcast: ' + txid);
  return txid;
}
const confirmed = async (txid) => {
  try { return (await (await api(`${BTC_API}/tx/${txid}/status`)).json()).confirmed; } catch { return false; }
};

(async () => {
  const browser = await chromium.launch({ executablePath: process.env.CHROMIUM || '/usr/bin/chromium' });
  const ctx = await browser.newContext({
    viewport: { width: W, height: H },
    timezoneId: 'Asia/Kolkata',
    recordVideo: { dir: OUT, size: { width: W, height: H } },
  });
  // Present as the funded signet identity.
  await ctx.addInitScript((u) => {
    if (sessionStorage.getItem('demo-seeded')) return;
    sessionStorage.setItem('demo-seeded', '1');
    localStorage.setItem('tachi-flow-net', 'signet');
    localStorage.setItem('tachi-flow-demo-keys:signet', JSON.stringify(u));
    localStorage.removeItem('tachi-flow-demo-keys:signet:swap');
  }, USER);
  const page = await ctx.newPage();
  const t0 = Date.now();
  const now = () => (Date.now() - t0) / 1000;
  const cuts = [];
  let cutFrom = null;
  const cutStart = () => { cutFrom = now(); };
  const cutEnd = () => { cuts.push([cutFrom, now()]); cutFrom = null; };
  const pause = (ms) => page.waitForTimeout(ms);

  await page.goto(URL);
  await page.waitForFunction('document.getElementById("books").querySelector("table")', null, { timeout: 180000 });
  await pause(1500);

  // Overlay: caption bar, title card, fake cursor.
  await page.addStyleTag({ content: `
    #demo-cap { position: fixed; left: 50%; bottom: 28px; transform: translateX(-50%);
      max-width: 1100px; width: calc(100% - 160px); z-index: 9999; pointer-events: none;
      background: rgba(8,10,14,.92); border: 1px solid #f4c14e55; border-radius: 12px;
      padding: 16px 24px; color: #f3f5f8; font: 500 22px/1.4 Inter, system-ui, sans-serif;
      box-shadow: 0 10px 40px rgba(0,0,0,.5); transition: opacity .35s; }
    #demo-cap small { display: block; color: #f4c14e; font-size: 14px; letter-spacing: .08em;
      text-transform: uppercase; margin-bottom: 4px; }
    #demo-card { position: fixed; inset: 0; z-index: 10000; display: flex; flex-direction: column;
      align-items: center; justify-content: center; background: #0b0e13; color: #f3f5f8;
      font: 500 24px/1.5 Inter, system-ui, sans-serif; text-align: center; transition: opacity .6s; }
    #demo-card h1 { font: 700 64px/1.1 Inter, system-ui, sans-serif; margin: 0 0 18px; color: #f4c14e; }
    #demo-card p { margin: 6px 0; color: #c9d2de; max-width: 900px; }
    #demo-card ul { text-align: left; color: #c9d2de; font-size: 22px; margin-top: 18px; }
    #demo-cursor { position: fixed; z-index: 9998; width: 22px; height: 22px; border-radius: 50%;
      background: rgba(244,193,78,.85); border: 2px solid #fff; pointer-events: none;
      transform: translate(-50%,-50%); transition: left .6s ease, top .6s ease; left: 50%; top: 50%; }
    .demo-hl { outline: 3px solid #f4c14e !important; outline-offset: 4px; border-radius: 8px; }
  ` });
  await page.evaluate(() => {
    const c = document.createElement('div'); c.id = 'demo-cap'; c.style.opacity = 0;
    document.body.appendChild(c);
    const k = document.createElement('div'); k.id = 'demo-cursor'; document.body.appendChild(k);
  });

  const caption = async (label, text, ms = 0) => {
    await page.evaluate(([l, t]) => {
      const c = document.getElementById('demo-cap');
      c.innerHTML = (l ? `<small>${l}</small>` : '') + t;
      c.style.opacity = 1;
    }, [label, text]);
    if (ms) await pause(ms);
  };
  const card = async (html, ms) => {
    await page.evaluate((h) => {
      let d = document.getElementById('demo-card');
      if (!d) { d = document.createElement('div'); d.id = 'demo-card'; document.body.appendChild(d); }
      d.innerHTML = h; d.style.opacity = 1;
    }, html);
    await pause(ms);
    await page.evaluate(() => { document.getElementById('demo-card').style.opacity = 0; });
    await pause(700);
    await page.evaluate(() => document.getElementById('demo-card').remove());
  };
  const show = async (sel, ms = 900) => {
    await page.locator(sel).first().evaluate((e) => e.scrollIntoView({ behavior: 'smooth', block: 'center' }));
    await pause(ms);
  };
  const point = async (sel) => {
    const box = await page.locator(sel).first().boundingBox();
    await page.evaluate(([x, y]) => {
      const k = document.getElementById('demo-cursor'); k.style.left = x + 'px'; k.style.top = y + 'px';
    }, [box.x + box.width / 2, box.y + box.height / 2]);
    await pause(700);
  };
  const highlight = async (sel, ms = 1800) => {
    const el = page.locator(sel).first();
    await el.evaluate((e) => e.classList.add('demo-hl'));
    await pause(ms);
    await el.evaluate((e) => e.classList.remove('demo-hl'));
  };
  const click = async (sel) => {
    await show(sel, 700);
    await point(sel);
    await page.click(sel);
    await pause(500);
  };
  const waitFor = async (expr, timeoutMs) => {
    const end = Date.now() + timeoutMs;
    while (Date.now() < end) {
      const v = await page.evaluate(expr).catch(() => null);
      if (v) return v;
      await pause(2000);
    }
    throw new Error('timed out waiting for ' + expr);
  };
  const swapIs = (cond) => `typeof swap !== "undefined" && swap && (${cond})`;
  const section = (title) => `section:has(h2:text-is("${title}"))`;

  // --- 0:00 Title + problem ---------------------------------------------------
  await card(`<h1>tachi-flow</h1>
    <p>Leave a Tachi TAURUS vault in minutes, not a week.</p>
    <p style="color:#8b98a8;font-size:20px">Competing swap desks trade bitcoin ⇄ Tachi coins (VTXOs) · live on Tachi signet</p>`, 4500);
  await caption('The problem', 'Turning Tachi coins back into bitcoin on your own (a vault exit) waits ~1008 blocks: about a week.', 4000);
  await show(section('Marketplace'), 1200);
  await caption('Marketplace', 'Two live desks on signet hold both kinds of coins, so you swap in minutes for a small fee. Each carries a public fill/default score.');
  await highlight(section('Marketplace') + ' table', 4500);

  // --- 0:40 Quotes --------------------------------------------------------------
  await show(section('Get a quote'), 1000);
  await caption('Get quotes', 'Bitcoin → Tachi coins first. Ask every desk at once.');
  await page.selectOption('#side', 'in');
  await point('#amount');
  await page.fill('#amount', String(IN_SATS));
  await pause(800);
  await click('#btnQuote');
  await waitFor('document.getElementById("quoteBox").innerText.includes("Signed")', 60000);
  await caption('Signed quotes', 'Every offer is firm, expiring and signed by the desk\'s key (BIP340), so the desk can\'t change it later. Prices move with each desk\'s stock.');
  await highlight('#quoteBox', 6000);

  // --- Inbound swap -------------------------------------------------------------
  await click('#btnOpen');
  await waitFor(swapIs('swap.id'), 30000);
  await caption('Accept', 'Accepting opens a lock (HTLC): my bitcoin is released to the desk only if it pays me, otherwise it comes back after a timeout.', 4500);
  await click('#btnFund');
  await waitFor(swapIs('swap.fund_address'), 60000);
  if (!(await page.evaluate('swap.faucet_txid'))) {
    const fundAddr = await page.evaluate('swap.fund_address');
    const fundTxid = await payFrom(fundAddr, IN_SATS + 3000);
    log('inbound', await page.evaluate('swap.id'), 'paid fund address', fundTxid);
    await caption('Pay the lock', 'Signet\'s faucet only answers a browser, so my own wallet pays the swap\'s fund address and the page forwards it into the lock.');
    await point('#fundTxid');
    await page.fill('#fundTxid', fundTxid);
    await pause(1200);
    await click('#btnFund');
  }
  await waitFor(swapIs('swap.l1_lock_txid'), 5 * 60 * 1000);
  await show(section('Swap'), 800);
  await caption('Locked', 'My bitcoin is locked on signet. The desk pays once the lock has 1 confirmation (~10 min), so a replaced lock can\'t take its coins.');
  await highlight('#status', 4500);
  cutStart();
  await waitFor(swapIs('swap.status === "claimed"'), 60 * 60 * 1000);
  cutEnd();
  await show(section('Swap'), 900);
  await caption('Claimed', 'The desk paid my Tachi coins first, then claimed the bitcoin with the revealed secret. A week-long exit, skipped.');
  await highlight(section('Swap'), 5500);

  // --- Outbound swap ------------------------------------------------------------
  await show(section('Get a quote'), 1000);
  await caption('Swap out', 'Now the reverse: Tachi coins → bitcoin.');
  await page.selectOption('#side', 'out');
  // Show the deadline discount on a big exit (curve only, no swap): small
  // swaps sit at the fee floor at every deadline.
  await point('#amount');
  await page.fill('#amount', String(CURVE_SATS));
  await page.evaluate('refreshCurve()');
  await waitFor('document.getElementById("curve").querySelector("table")', 60000);
  const pts = await page.evaluate(`j("/v1/price-curve?side=out&amount_sats=${CURVE_SATS}").then(r => r[0])`);
  const first = pts.points[0].fee_sats, last = pts.points[pts.points.length - 1].fee_sats;
  await show('#curve', 900);
  await caption('Deadlines', `Waiting longer is cheaper: on a ${CURVE_SATS.toLocaleString('en')}-sat exit, ${pts.lp_id} charges ${first.toLocaleString('en')} sats now but ${last.toLocaleString('en')} with a 1008-block deadline (${Math.round((1 - last / first) * 100)}% off), because it can batch.`);
  await highlight('#curve', 7000);
  await show(section('Get a quote'), 900);
  await caption('Swap out', `Back to a ${OUT_SATS.toLocaleString('en')}-sat exit with deadline now. I accept the best quote, and the desk locks its bitcoin before I send anything.`);
  await page.fill('#amount', String(OUT_SATS));
  await pause(800);
  await click('#btnQuote');
  await waitFor('document.getElementById("quoteBox").innerText.includes("Signed")', 60000);
  await click('#btnOpen');
  await waitFor(swapIs('swap.l1_lock_txid'), 3 * 60 * 1000);
  const lockTxid = await page.evaluate('swap.l1_lock_txid');
  log('outbound', await page.evaluate('swap.id'), 'desk lock', lockTxid);
  await show(section('Swap'), 800);
  await caption('Desk locks first', 'The desk had to lock its bitcoin before I send anything, so I can\'t be cheated. Send only works once that lock confirms.');
  await highlight('#status', 5000);
  cutStart();
  for (let i = 0; i < 360 && !(await confirmed(lockTxid)); i++) await pause(10000);
  // Let the server's own view of the chain catch up with the explorer's.
  await pause(45000);
  cutEnd();
  await caption('Send', 'The lock has a confirmation. I send my Tachi coins and receive the bitcoin.');
  const paid = swapIs('swap.status === "lp_settled" || swap.status === "claimed"');
  await click('#btnPayOut');
  for (let i = 0; i < 12 && !(await page.evaluate(paid)); i++) {
    await pause(15000);
    if (!(await page.evaluate(paid))) await page.click('#btnPayOut');
  }
  await waitFor(paid, 60000);
  await pause(1500);
  await caption('Send again', 'Clicking twice never pays twice.');
  await click('#btnPayOut');
  await pause(3500);
  cutStart();
  await waitFor(swapIs('swap.status === "claimed"'), 30 * 60 * 1000);
  cutEnd();
  await show(section('Swap'), 900);
  await caption('Claimed', 'Done: the bitcoin is on my signet address.');
  await highlight(section('Swap'), 5000);
  await show(section('Recent swaps'), 1000);
  await caption('Recent swaps', 'Both directions, each with its signet and Tachi transactions linked.');
  await highlight(section('Recent swaps'), 5000);

  // --- Quick tour ---------------------------------------------------------------
  await show(section('Get a quote'), 900);
  await caption('Big exits', 'Too big for one desk? Split it across desks, cheapest first.');
  await page.fill('#amount', '60000');
  await pause(600);
  await show(section('Split a big exit across desks'), 900);
  await point('#maxLeg');
  await page.fill('#maxLeg', '35000');
  await click('#btnPlan');
  await waitFor('document.getElementById("planBox").innerText.includes("legs")', 60000);
  await caption('Split exit', 'One plan, several firm legs, each priced by its desk\'s stock and settled as its own swap.');
  await highlight('#planBox', 5000);

  await show(section('Sell a maturing claim'), 1000);
  await caption('Claim advances', 'Waiting out a vault refund? Sell it: the desk pays now, at a discount, and collects when it matures.', 4000);
  await page.evaluate(async () => {
    const list = await j('/v1/advances');
    const a = list.find((x) => x.kind === 'vault_refund' && x.status === 'collected');
    if (a) showAdvance(a);
  });
  await show('#advBox', 800);
  await caption('A real vault', 'This advance was on a real TAURUS vault refund on signet: 5 of 7 validator signatures verified, 27,751 sats paid at once, collected at maturity.');
  await highlight('#advBox', 7000);

  // --- Wrap ---------------------------------------------------------------------
  await show(section('Desk stats'), 1200);
  await caption('', 'Every swap, advance and default feeds the stats and each desk\'s score.', 4000);
  await card(`<h1>tachi-flow</h1>
    <ul>
      <li>Minutes instead of a ~1008-block vault exit</li>
      <li>Competing desks · signed quotes · split exits · deadlines</li>
      <li>Both directions locked by HTLCs with a refund timeout</li>
      <li>Advances on real TAURUS vault refunds</li>
      <li>Live on Tachi regtest and signet · known limits in the README</li>
    </ul>
    <p style="color:#8b98a8;font-size:18px;margin-top:22px">Recorded on Tachi signet · OP_Freedom bounty #10</p>`, 6000);

  await page.close();
  const video = await page.video().path();
  await ctx.close();
  await browser.close();
  fs.renameSync(video, path.join(OUT, 'raw-signet.webm'));
  fs.writeFileSync(path.join(OUT, 'cuts-signet.json'), JSON.stringify(cuts));
  console.log('done', JSON.stringify(cuts));
})().catch((e) => { console.error(e); process.exit(1); });
