// Sign-in gate for the whole site, run by Vercel before any page is served.
// Nobody receives the app's HTML until they sign in, so it can't be bypassed from the browser.
//
// LOGINS live in the shared database (table app_users) and are managed in the Admin Portal
// at /admin: add people, change roles, reset passwords, deactivate or delete. Only a salted
// one-way fingerprint of each password is stored — never the password itself.
// Every sign-in attempt is recorded, and a login is paused for 15 minutes after 10 wrong tries.

import Anthropic from '@anthropic-ai/sdk';

export const config = { matcher: '/:path*' };

const ITERATIONS = 150000; // must match tools/new-login.ps1
const COOKIE = 'aw_session';
const SESSION_HOURS = 12;
const enc = new TextEncoder();
const hex = buf => Array.from(new Uint8Array(buf), b => b.toString(16).padStart(2, '0')).join('');
const unhex = h => new Uint8Array((h.match(/../g) || []).map(x => parseInt(x, 16)));

// Password → session key (slow on purpose, to resist guessing)
async function deriveKey(password, saltHex) {
  const base = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: unhex(saltHex), iterations: ITERATIONS }, base, 256);
  return hex(bits);
}
const fingerprint = async keyHex => hex(await crypto.subtle.digest('SHA-256', enc.encode(keyHex)));
const newSalt = () => hex(crypto.getRandomValues(new Uint8Array(16)));

// ---------------------------------------------------------------------
// Shared database (Supabase). The publishable key is public by design: the tables are
// locked, and the database functions check each person's sign-in key and role themselves
// (see supabase/setup.sql). The sign-in key stays in the HttpOnly cookie; the browser's
// scripts never see it.
// ---------------------------------------------------------------------
const SUPABASE_URL = 'https://ciodjmejeazhsbmsnreg.supabase.co';
const SUPABASE_KEY = 'sb_publishable_1pFhbHwJ76v-Q6DnToJfoQ_k3KU8Ibf';

async function call(fn, args) {
  const res = await fetch(`${SUPABASE_URL}/rest/v1/rpc/${fn}`, {
    method: 'POST',
    headers: { apikey: SUPABASE_KEY, 'content-type': 'application/json' },
    body: JSON.stringify(args)
  });
  const text = await res.text();
  let data = null; try { data = JSON.parse(text); } catch (e) { data = text; }
  return { ok: res.ok, status: res.status, data, text };
}
const json = (obj, status = 200) => new Response(JSON.stringify(obj), { status, headers: { 'content-type': 'application/json', 'cache-control': 'no-store' } });
// pass a database answer back to the page; database errors keep their message so the Admin Portal can show it
async function rpc(fn, args) {
  const r = await call(fn, args);
  if (r.ok) return new Response(r.text, { headers: { 'content-type': 'application/json', 'cache-control': 'no-store' } });
  const msg = r.data && typeof r.data === 'object' ? r.data.message : '';
  return json({ error: 'database', status: r.status, message: msg || '', detail: r.text.slice(0, 300) }, r.status === 403 || r.status === 401 ? 403 : 502);
}

// The session cookie carries the user ID and the key derived from their password.
function readCookie(req) {
  const m = (req.headers.get('cookie') || '').match(new RegExp('(?:^|;\\s*)' + COOKIE + '=([^;]+)'));
  if (!m) return null;
  const dot = m[1].lastIndexOf('.');
  if (dot < 1) return null;
  const user = decodeURIComponent(m[1].slice(0, dot)), key = m[1].slice(dot + 1);
  return /^[0-9a-f]{64}$/.test(key) ? { user, key } : null;
}
// …and the database confirms it is still valid (deactivated, deleted or reset logins stop working at once)
async function whoami(s) {
  if (!s) return null;
  const r = await call('cw_whoami', { p_user: s.user, p_key: s.key });
  return r.ok && r.data && r.data.user ? r.data : null;
}

const passwordProblem = p => (typeof p !== 'string' || p.length < 8) ? 'Passwords need at least 8 characters.'
  : (!/[A-Za-z]/.test(p) || !/[0-9]/.test(p)) ? 'Passwords need letters and numbers.' : '';


// ---------------------------------------------------------------------
// AI help (Claude). The key lives only in Vercel's environment variables (ANTHROPIC_API_KEY);
// the browser never sees it. Each task has a fixed instruction and answer shape, is open only to
// the roles that need it, and receives the least data possible: long numbers (Aadhaar, bank
// accounts, phones) are cut to their last 4 digits before anything leaves, and Aadhaar files are
// never sent. Every answer is a suggestion; a person confirms it in the app, which records who.
// ---------------------------------------------------------------------
const AI_MODEL = process.env.AI_MODEL || 'claude-opus-5-5';
const S = (props, req) => ({ type: 'object', additionalProperties: false, properties: props, required: req || Object.keys(props) });
const STR = { type: 'string' }, NUM = { type: 'number' };
const ARR = items => ({ type: 'array', items });
const LEVEL = { type: 'string', enum: ['high', 'medium', 'low'] };
const HR = ['hr_admin'], LINE = ['hr_admin', 'gm_production', 'production_manager', 'supervisor'];
const AI_COMMON = 'You help the HR team of Aristo (India), which employs contract manpower through labour contractors. ' +
  'Write in plain, short English for busy HR and production staff. Your answer is only a suggestion: a person checks and confirms it, so say clearly when you are unsure. ' +
  'Never invent facts that are not in the data. Personal numbers are masked; never try to guess them.';
const AI_TASKS = {
  // 1. payroll vs invoice vs attendance: the app finds the differences by rule; the AI explains and ranks them
  payroll_check: { roles: HR, effort: 'medium', max: 6000,
    system: 'Review the payroll, attendance and invoice check for one month. The "issues" were found by fixed rules in the app; explain each in one sentence, rank them by money at risk and urgency, and suggest the next action. Add anything else in the data that looks wrong (extra days, wrong rate, missing PF / ESI, totals that do not add up). Refer to employees only by Emp ID.',
    schema: S({ summary: STR, items: ARR(S({ ref: STR, severity: LEVEL, finding: STR, action: STR })) }) },
  // 2. licence / agreement: read the dates from the uploaded document
  doc_dates: { roles: HR, effort: 'low', max: 3000, files: true,
    system: 'Read the attached contractor document (agreement, CLRA licence, Form II or similar) and pull out its key details. Dates must be YYYY-MM-DD; leave a field empty when the document does not show it. Confidence is high only when the date is printed clearly.',
    schema: S({ docType: STR, number: STR, party: STR, startDate: STR, expiryDate: STR, maxWorkers: STR, confidence: LEVEL, notes: STR }) },
  // 3. CV against the requisition
  cv_match: { roles: HR, effort: 'low', max: 3000, files: true,
    system: 'Compare the attached CV with the requisition. Score 0-100 how well the candidate fits the position, skill level, experience and qualification asked for. If the requisition includes a job description, must-have requirements and competencies, check every must-have one by one: name each must-have the CV does not show in the gaps, and do not rate the fit "strong" while a must-have is missing. List concrete strengths and gaps, and questions for the interview. Do not judge on age, gender, religion, caste, region or other personal traits.',
    schema: S({ score: NUM, fit: { type: 'string', enum: ['strong', 'possible', 'weak'] }, strengths: ARR(STR), gaps: ARR(STR), questions: ARR(STR), summary: STR }) },
  // 4. onboarding: are the name, date of birth and Aadhaar last 4 the same on every document?
  doc_crosscheck: { roles: HR, effort: 'low', max: 3000, files: true,
    system: 'Check that the candidate\'s name, date of birth and Aadhaar last 4 digits agree across the form, the attached CV / certificates and the text read from the Aadhaar card. Small spelling differences and initials are "minor"; a different date of birth or different last 4 digits is a "mismatch". If a value is missing from a document, say "not shown".',
    schema: S({ overall: { type: 'string', enum: ['match', 'minor differences', 'mismatch', 'not enough data'] }, checks: ARR(S({ field: STR, values: STR, result: { type: 'string', enum: ['match', 'minor', 'mismatch', 'not shown'] } })), notes: STR }) },
  // 5. attendance patterns (Emp IDs and numbers only)
  attendance_alerts: { roles: LINE, effort: 'low', max: 4000,
    system: 'From the attendance numbers per employee (Emp ID only), pick out the ones that need attention: frequent absence, many late check-ins, absence rising month on month, or several days absent in a row (absconding risk). Explain each in one line and suggest a fair next step (talk to the employee, inform the contractor, check leave records). Do not label anyone; say what the numbers show.',
    schema: S({ summary: STR, alerts: ARR(S({ empId: STR, risk: LEVEL, pattern: STR, action: STR })) }) },
  // 6a. interview notes summary for the HR Head
  interview_summary: { roles: ['hr_admin', 'gm_production'], effort: 'low', max: 2000,
    system: 'Summarise this candidate\'s hiring record for the HR Head, who gives the final approval: each interview\'s view, the grade and salary proposed, and anything unresolved or contradictory. Be neutral; do not recommend approving or rejecting.',
    schema: S({ summary: STR, points: ARR(STR), openQuestions: ARR(STR) }) },
  // 6b. reply draft for a ticket
  ticket_reply: { roles: ['hr_admin', 'gm_production', 'production_manager', 'supervisor', 'contractor'], effort: 'low', max: 1500,
    system: 'Draft a short, polite reply to this internal ticket for the person handling it. Use only facts in the ticket; where the handler must add a fact or a date, leave a [square bracket] placeholder.',
    schema: S({ reply: STR }) },
  // 7. headcount suggestion on the requisition form
  headcount: { roles: LINE, effort: 'low', max: 2000,
    system: 'Suggest how many people to request for this position in this department, from the current headcount, absence, people leaving, open requisitions and the count the requester typed. Keep it practical and explain in two or three short lines.',
    schema: S({ suggested: NUM, low: NUM, high: NUM, reasoning: STR }) },
  // ---- second round: each one prepares a step; the same person still decides ----
  compliance_check: { roles: HR, effort: 'medium', max: 4000, files: true,
    system: 'The attached documents are a contractor\'s statutory papers for one month (PF / ESI challans, ECR, or similar). Compare what they show with the app\'s payroll figures for that contractor and month: number of employees covered, PF and ESI amounts, month, and the licence limit on workers. List each check as ok, differs or not shown.',
    schema: S({ summary: STR, checks: ARR(S({ check: STR, document: STR, app: STR, result: { type: 'string', enum: ['ok', 'differs', 'not shown'] } })) }) },
  interview_kit: { roles: LINE, effort: 'low', max: 2500,
    system: 'Prepare a short interview kit for this position on a factory floor: practical questions to test the skill and grade asked for, safety questions, and a scorecard of 4-6 criteria the interviewer rates 1-5. No questions about personal life, religion, caste, marriage or family plans.',
    schema: S({ questions: ARR(STR), safety: ARR(STR), scorecard: ARR(STR) }) },
  salary_suggest: { roles: HR, effort: 'low', max: 2000,
    system: 'Suggest a monthly gross salary for this selected candidate from the grade budget, the salaries of current employees in the same designation and grade (numbers only), and the interview results. Stay within the grade budget unless the data clearly justifies otherwise, and say so. The HR Head decides.',
    schema: S({ suggested: NUM, low: NUM, high: NUM, reasoning: STR }) },
  ticket_route: { roles: ['hr_admin', 'gm_production', 'production_manager', 'supervisor', 'contractor'], effort: 'low', max: 1000,
    system: 'Pick the department (only from the list given) and the priority (Normal, High or Urgent) for this new internal ticket. Urgent only for safety, injury, legal or wage-payment problems.',
    schema: S({ department: STR, priority: { type: 'string', enum: ['Normal', 'High', 'Urgent'] }, reason: STR }) },
  announcement_draft: { roles: LINE, effort: 'low', max: 1500,
    system: 'Write a short, clear announcement for factory staff and contractors from the notes given: a title of a few words and a body of 2-5 short sentences. Simple English that is easy to translate.',
    schema: S({ title: STR, body: STR }) },
  req_draft: { roles: LINE, effort: 'low', max: 1500,
    system: 'Draft the "why needed" and the justification for this manpower requisition from the details given, in 2-3 plain sentences each, and list warnings (a similar open requisition, over the grade budget, headcount already at strength). Only use the facts given.',
    schema: S({ why: STR, justification: STR, warnings: ARR(STR) }) },
  change_check: { roles: HR, effort: 'low', max: 1500,
    system: 'A contractor asked to change an employee\'s details. Compare the requested new values with the text read from the employee\'s supporting document (numbers are masked to their last 4 digits; compare those). Say whether the document supports the change.',
    schema: S({ verdict: { type: 'string', enum: ['supports the change', 'does not match', 'cannot tell'] }, notes: STR }) },
  exit_review: { roles: ['hr_admin', 'production_manager', 'supervisor', 'gm_production'], effort: 'low', max: 2000,
    system: 'Review this separation: summarise it, say whether it reads as a normal resignation, absconding, termination or contract end, and list what to check before the full and final settlement (notice served, PPE and assets returned, last attendance, pending dues).',
    schema: S({ type: { type: 'string', enum: ['resignation', 'absconding', 'termination', 'contract end', 'unclear'] }, summary: STR, fnfChecks: ARR(STR) }) },
  notice_letter: { roles: HR, effort: 'low', max: 1500,
    system: 'Draft a short, polite letter to the contractor about an employee who has not reported for work, asking them to contact the employee and confirm within 3 days whether the employee will return. Leave [square brackets] for anything HR must fill in. Do not accuse the employee.',
    schema: S({ subject: STR, letter: STR }) },
  leave_advice: { roles: ['hr_admin', 'production_manager', 'supervisor', 'gm_production'], effort: 'low', max: 1000,
    system: 'Advise the approver on this leave or attendance-correction request from the facts given: leave balance, days asked, how many others in the team are away those days, and recent attendance. Recommend approve, check first, or reject, with one short reason. The approver decides.',
    schema: S({ advice: { type: 'string', enum: ['approve', 'check first', 'reject'] }, reason: STR }) },
  invoice_read: { roles: HR, effort: 'medium', max: 3000, files: true,
    system: 'Read the attached contractor invoice and compare it with the app\'s figures for the same contractor and month (wages, employer PF / ESI, service charge, GST, total, number of workers). List every difference.',
    schema: S({ invoiceNo: STR, period: STR, read: S({ wages: NUM, employerPfEsi: NUM, serviceCharge: NUM, gst: NUM, total: NUM, workers: NUM }), differences: ARR(STR), summary: STR }) },
  ppe_forecast: { roles: LINE, effort: 'low', max: 2000,
    system: 'From the PPE stock, what was issued in the last 90 days and the joinings expected (open requisitions and approved candidates), suggest how much of each item to reorder now so stock lasts about 60 days.',
    schema: S({ items: ARR(S({ item: STR, inStock: NUM, suggestedOrder: NUM, reason: STR })), summary: STR }) },
  worker_help: { roles: ['employee'], effort: 'low', max: 800,
    system: 'You answer questions from a contract worker using the Aristo worker app (/me). The app lets them: check in and out, see this month\'s check-ins, apply for leave (it goes to the supervisor, then HR), ask for an attendance correction, request a change to their profile (goes to HR), see their payslip details, and resign. Earned leave is 1 day for every 20 days worked, after 240 days worked. Answer in the language asked for, in 1-4 short sentences. For pay, PF, ESI or personal disputes, tell them to raise it with HR or their contractor. Never promise a decision.',
    schema: S({ answer: STR }) }
};
// cut long digit runs (Aadhaar, bank account, phone) to their last 4, and drop fields that hold such numbers
const maskText = t => String(t).replace(/\d(?:[ ]?\d){8,}/g, m => 'XXXX' + m.replace(/\D/g, '').slice(-4));
const SECRET_KEY = /aadhaar|aadhar|account|uan|^pan$|esic?no|password/i;
const maskAll = v => typeof v === 'string' ? maskText(v).slice(0, 20000)
  : Array.isArray(v) ? v.slice(0, 600).map(maskAll)
  : v && typeof v === 'object' ? Object.fromEntries(Object.entries(v).slice(0, 80).map(([k, x]) => [k, SECRET_KEY.test(k) && !/last4/i.test(k) ? '[removed]' : maskAll(x)]))
  : v;
let anthropic = null;

async function aiRoute(body, s) {
  if (!process.env.ANTHROPIC_API_KEY) return json({ error: 'ai-off', message: 'AI is not switched on yet. Add ANTHROPIC_API_KEY in Vercel (Settings → Environment Variables) and redeploy.' }, 503);
  const task = AI_TASKS[String(body.task || '')];
  if (!task) return json({ error: 'bad request' }, 400);
  const me = await whoami(s);
  const role = me && (me.role === 'admin' ? 'hr_admin' : me.role);
  if (!me || !task.roles.includes(role) || me.access === 'viewer') return json({ error: 'not allowed', message: 'This AI help is not available for your login.' }, 403);

  const content = [];
  if (task.files) {
    // documents are fetched here with the person's own sign-in, so the database still decides who may read them
    for (const id of (Array.isArray(body.docIds) ? body.docIds : []).slice(0, 4)) {
      const r = await call('cw_doc_get', { p_user: s.user, p_key: s.key, p_id: String(id) });
      const d = r.ok && r.data && typeof r.data === 'object' ? r.data : null;
      // Aadhaar, PAN and bank papers are never sent (the app reads them on the HR computer and sends only masked text)
      if (!d || !d.data || ['aadhaar', 'pan', 'bank'].includes(d.kind) || d.data.length > 7000000) continue;
      if (d.mime === 'application/pdf') content.push({ type: 'document', source: { type: 'base64', media_type: 'application/pdf', data: d.data }, title: String(d.name || 'document').slice(0, 120) });
      else if (/^image\/(png|jpeg|gif|webp)$/.test(d.mime)) content.push({ type: 'image', source: { type: 'base64', media_type: d.mime, data: d.data } });
    }
  }
  content.push({ type: 'text', text: 'Data (JSON):\n' + JSON.stringify(maskAll(body.input || {})) });

  anthropic = anthropic || new Anthropic();
  try {
    const res = await anthropic.beta.messages.create({
      model: AI_MODEL, max_tokens: task.max,
      betas: ['server-side-fallback-2026-07-01'], fallbacks: 'default',
      system: AI_COMMON + '\n\n' + task.system,
      output_config: { effort: task.effort, format: { type: 'json_schema', schema: task.schema } },
      messages: [{ role: 'user', content }]
    });
    if (res.stop_reason === 'refusal') return json({ error: 'refused', message: 'The AI declined this request. Please check it yourself.' }, 422);
    if (res.stop_reason === 'max_tokens') return json({ error: 'too-long', message: 'The AI answer was cut short. Try again with less data.' }, 422);
    const text = res.content.filter(b => b.type === 'text').map(b => b.text).join('');
    let result; try { result = JSON.parse(text); } catch (e) { return json({ error: 'unreadable', message: 'The AI answer could not be read. Please try again.' }, 502); }
    return json({ ok: true, result, model: res.model, usage: { in: res.usage.input_tokens, out: res.usage.output_tokens } });
  } catch (e) {
    if (e instanceof Anthropic.RateLimitError) return json({ error: 'busy', message: 'The AI is busy. Please try again in a minute.' }, 429);
    if (e instanceof Anthropic.AuthenticationError) return json({ error: 'ai-key', message: 'The AI key in Vercel is not valid.' }, 503);
    if (e instanceof Anthropic.BadRequestError) return json({ error: 'ai-request', message: 'The AI could not take this request (' + String(e.message || '').slice(0, 160) + ').' }, 400);
    if (e instanceof Anthropic.APIError) return json({ error: 'ai', message: 'The AI service had a problem (' + (e.status || '') + '). Please try again.' }, 502);
    return json({ error: 'ai', message: 'The AI could not be reached. Please try again.' }, 502);
  }
}

async function api(req, url, s) {
  const body = req.method === 'POST' ? await req.json().catch(() => null) : null;
  if (req.method === 'POST' && !body) return json({ error: 'bad request' }, 400);
  const who = { p_user: s.user, p_key: s.key };

  if (url.pathname === '/api/load' && req.method === 'GET') return rpc('cw_load', who);
  if (url.pathname === '/api/save' && req.method === 'POST') {
    return rpc('cw_save', Object.assign({}, who, {
      p_upserts: body.upserts || [], p_deletes: body.deletes || [], p_settings: body.settings || {}, p_audit: body.audit || []
    }));
  }
  // candidate documents: POST uploads one file (base64), GET ?id= returns it
  if (url.pathname === '/api/doc' && req.method === 'POST') {
    if (!body.id || !body.data) return json({ error: 'bad request' }, 400);
    return rpc('cw_doc_put', Object.assign({}, who, {
      p_id: String(body.id), p_candidate: String(body.candidate || ''), p_kind: String(body.kind || 'other'),
      p_name: String(body.name || 'document'), p_mime: String(body.mime || 'application/octet-stream'), p_data: String(body.data),
      p_contractor: String(body.contractor || ''), p_division: String(body.division || '')
    }));
  }
  if (url.pathname === '/api/doc' && req.method === 'GET') return rpc('cw_doc_get', Object.assign({}, who, { p_id: String(url.searchParams.get('id') || '') }));
  // AI help: GET says whether it is switched on; POST runs one task (see aiRoute)
  if (url.pathname === '/api/ai' && req.method === 'GET') return json({ on: !!process.env.ANTHROPIC_API_KEY });
  if (url.pathname === '/api/ai' && req.method === 'POST') return aiRoute(body, s);
  if (url.pathname === '/api/event' && req.method === 'POST') {
    return rpc('cw_event', Object.assign({}, who, { p_kind: String(body.kind || ''), p_meta: body.meta && typeof body.meta === 'object' ? body.meta : {} }));
  }
  // change your own password: the current one must match this session; the new key replaces the cookie
  if (url.pathname === '/api/change-password' && req.method === 'POST') {
    const saltRes = await call('cw_login_salt', { p_user: s.user });
    if (!saltRes.ok || typeof saltRes.data !== 'string') return json({ error: 'unavailable', message: 'Please try again in a minute.' }, 503);
    if ((await deriveKey(String(body.current || ''), saltRes.data)) !== s.key) return json({ error: 'password', message: 'Your current password is not right.' }, 400);
    const problem = passwordProblem(body.password);
    if (problem) return json({ error: 'password', message: problem }, 400);
    const salt = newSalt(), key = await deriveKey(String(body.password), salt);
    const r = await call('cw_change_password', Object.assign({}, who, { p_fp: await fingerprint(key), p_salt: salt }));
    if (!r.ok) return json({ error: 'database', message: (r.data && r.data.message) || 'Could not change the password.' }, 400);
    const h = new Headers({ 'content-type': 'application/json', 'cache-control': 'no-store' });
    h.append('set-cookie', cookie(encodeURIComponent(s.user) + '.' + key, SESSION_HOURS * 3600));
    return new Response('{"ok":true}', { headers: h });
  }

  // ---- Admin Portal (the database refuses anyone who isn't an admin) ----
  if (url.pathname === '/api/admin/overview' && req.method === 'GET') return rpc('cw_admin_overview', who);
  if (url.pathname === '/api/admin/save-user' && req.method === 'POST') {
    let fp = null, salt = null;
    if (body.password) {
      const problem = passwordProblem(body.password);
      if (problem) return json({ error: 'password', message: problem }, 400);
      salt = newSalt(); fp = await fingerprint(await deriveKey(String(body.password), salt));
    }
    return rpc('cw_admin_save_user', Object.assign({}, who, {
      p_target: String(body.user || ''), p_role: String(body.role || ''), p_contractor: String(body.contractor || ''),
      p_division: String(body.division || ''), p_name: String(body.name || ''), p_active: body.active !== false, p_fp: fp, p_salt: salt
    }));
  }
  if (url.pathname === '/api/admin/delete-user' && req.method === 'POST') return rpc('cw_admin_delete_user', Object.assign({}, who, { p_target: String(body.user || '') }));
  // worker logins in bulk (at most 20 a call: each password takes a moment to protect)
  if (url.pathname === '/api/admin/create-logins' && req.method === 'POST') {
    const list = Array.isArray(body.rows) ? body.rows.slice(0, 20) : [];
    const rows = [];
    for (const r of list) {
      if (passwordProblem(r.password)) continue;
      const salt = newSalt();
      rows.push({ user: String(r.user || ''), empId: String(r.empId || ''), name: String(r.name || ''), salt, fp: await fingerprint(await deriveKey(String(r.password), salt)) });
    }
    return rpc('cw_admin_create_logins', Object.assign({}, who, { p_rows: rows }));
  }
  if (url.pathname === '/api/admin/contractors' && req.method === 'POST') return rpc('cw_admin_set_contractors', Object.assign({}, who, { p_list: Array.isArray(body.list) ? body.list : [] }));
  if (url.pathname === '/api/admin/sheet' && req.method === 'POST') {
    return rpc('cw_admin_set_sheet', Object.assign({}, who, { p_url: String(body.url || '').trim(), p_token: String(body.token || ''), p_enabled: body.enabled !== false }));
  }
  // email notifications: each login's address, on / off, and a test email
  if (url.pathname === '/api/admin/set-email' && req.method === 'POST') {
    return rpc('cw_admin_set_email', Object.assign({}, who, { p_target: String(body.user || ''), p_email: String(body.email || '').trim() }));
  }
  if (url.pathname === '/api/admin/set-access' && req.method === 'POST') {
    return rpc('cw_admin_set_access', Object.assign({}, who, { p_target: String(body.user || ''), p_access: String(body.access || '') }));
  }
  if (url.pathname === '/api/admin/mail' && req.method === 'POST') {
    return rpc('cw_admin_mail', Object.assign({}, who, { p_what: String(body.what || ''), p_to: String(body.to || '').trim() }));
  }
  if (url.pathname === '/api/admin/sheet-send' && req.method === 'POST') {
    return rpc('cw_admin_sheet_send', Object.assign({}, who, { p_what: String(body.what || ''), p_summary: body.summary && typeof body.summary === 'object' ? body.summary : {} }));
  }
  if (url.pathname === '/api/admin/rename-contractor' && req.method === 'POST') {
    return rpc('cw_admin_rename_contractor', Object.assign({}, who, { p_old: String(body.old || ''), p_new: String(body.new || '') }));
  }
  return json({ error: 'not found' }, 404);
}

const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const cookie = (value, maxAge) => `${COOKIE}=${value}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;

function page({ error = '', user = '' }, status = 200) {
  const html = `<!doctype html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<link rel="manifest" href="/manifest.webmanifest"><meta name="theme-color" content="#080807">
<link rel="icon" href="/icons/icon-192.png"><link rel="apple-touch-icon" href="/icons/apple-touch-icon.png">
<meta name="apple-mobile-web-app-capable" content="yes"><meta name="apple-mobile-web-app-title" content="Aristo">
<title>Sign in · Aristo Contract Manpower</title>
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=DM+Sans:opsz,wght@9..40,400;9..40,500;9..40,600&family=Playfair+Display:ital,wght@0,700;1,500&display=swap">
<style>
:root{color-scheme:dark;--bg:#1a1917;--card:#24221f;--ink:#fff;--cream:#f5f0e8;--muted:#a39d94;--gold:#c4a882;--gold-hover:#d4bc9a;--line:rgba(255,255,255,.16);--danger:#ef5f64}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px 16px;background:var(--bg);color:var(--cream);font:14px/1.6 "DM Sans",system-ui,sans-serif}
.card{width:100%;max-width:400px;background:var(--card);border:1px solid rgba(255,255,255,.1);border-radius:12px;padding:36px 32px}
.mark{font-weight:600;letter-spacing:4px;color:var(--ink);font-size:15px}
.rule{width:32px;height:2px;background:var(--gold);margin:14px 0 22px}
.eyebrow{font-family:"Playfair Display",Georgia,serif;font-style:italic;color:var(--gold);font-size:15px}
h1{font-family:"Playfair Display",Georgia,serif;color:var(--ink);font-size:30px;line-height:36px;margin:2px 0 24px}
label{display:block;font-size:11px;font-weight:500;letter-spacing:1px;text-transform:uppercase;color:var(--muted);margin-bottom:6px}
input{width:100%;font:inherit;color:var(--ink);background:var(--bg);border:1px solid var(--line);border-radius:8px;padding:10px 12px;min-height:44px;outline:none;margin-bottom:16px}
input:focus{border-color:var(--gold)}
:focus-visible{outline:2px solid var(--gold);outline-offset:2px}
button{width:100%;min-height:46px;margin-top:6px;border:0;border-radius:0;background:var(--gold);color:#000;font:600 12px "DM Sans",sans-serif;letter-spacing:2px;text-transform:uppercase;cursor:pointer}
button:hover{background:var(--gold-hover)}
.err{border:1px solid var(--danger);color:var(--danger);border-radius:8px;padding:10px 12px;margin-bottom:18px;font-size:13px}
.foot{margin-top:22px;font-size:12px;color:var(--muted)}
</style></head><body>
<main class="card">
  <div class="mark">ARISTO</div><div class="rule"></div>
  <span class="eyebrow">Contract manpower</span>
  <h1>Sign in</h1>
  ${error ? `<div class="err" role="alert">${esc(error)}</div>` : ''}
  <form method="post" action="/login">
    <label for="u">User ID</label>
    <input id="u" name="username" autocomplete="username" autocapitalize="none" spellcheck="false" required value="${esc(user)}" ${user ? '' : 'autofocus'}>
    <label for="p">Password</label>
    <input id="p" name="password" type="password" autocomplete="current-password" required ${user ? 'autofocus' : ''}>
    <button type="submit">Sign in</button>
  </form>
  <p class="foot">For Aristo HR and approved contractors. Ask HR if you need access.</p>
</main></body></html>`;
  return new Response(html, {
    status,
    headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'x-frame-options': 'DENY' }
  });
}

const redirect = (to, setCookie) => {
  const h = new Headers({ location: to, 'cache-control': 'no-store' });
  if (setCookie) h.append('set-cookie', setCookie);
  return new Response(null, { status: 303, headers: h });
};

// Tells Vercel to carry on and serve the requested page
const pass = () => new Response(null, { headers: { 'x-middleware-next': '1' } });

const PUBLIC_FILES = new Set(['/manifest.webmanifest', '/icons/icon-192.png', '/icons/icon-512.png', '/icons/icon-maskable-512.png', '/icons/apple-touch-icon.png']);
const ADMIN_PAGES = new Set(['/admin', '/admin.html']);
const SELF_SERVICE_PAGES = new Set(['/me', '/ess.html']);
const EMPLOYEE_PAGES = new Set(['/me', '/ess.html', '/sw.js']);
const homeOf = role => role === 'admin' ? '/admin' : role === 'employee' ? '/me' : '/';

export default async function middleware(req) {
  const url = new URL(req.url);

  if (url.pathname === '/logout') return redirect('/', cookie('', 0));

  // app icon and install manifest: phones fetch these before anyone signs in; they hold nothing private
  if (PUBLIC_FILES.has(url.pathname)) return pass();

  // daily keep-alive (Vercel Cron, see vercel.json): one harmless database read so the free
  // Supabase project never counts as inactive and gets paused. Reveals nothing and changes nothing.
  if (url.pathname === '/api/keepalive' && req.method === 'GET') {
    const r = await call('cw_login_salt', { p_user: '__keepalive__' }).catch(() => ({ ok: false, status: 0 }));
    return json({ ok: !!r.ok, at: new Date().toISOString() }, r.ok ? 200 : 502);
  }

  if (url.pathname === '/login' && req.method === 'POST') {
    const form = await req.formData().catch(() => null);
    const user = String(form?.get('username') || '').trim().toLowerCase();
    const pwd = String(form?.get('password') || '');
    const saltRes = await call('cw_login_salt', { p_user: user });
    if (!saltRes.ok || typeof saltRes.data !== 'string') return page({ error: 'Sign-in is unavailable right now. Please try again in a minute.', user }, 503);
    const key = await deriveKey(pwd, saltRes.data);
    const ip = (req.headers.get('x-forwarded-for') || '').split(',')[0].trim();
    const r = await call('cw_login', { p_user: user, p_key: key, p_ip: ip, p_ua: req.headers.get('user-agent') || '' });
    if (r.ok && r.data && r.data.ok) {
      return redirect(homeOf(r.data.role), cookie(encodeURIComponent(user) + '.' + key, SESSION_HOURS * 3600));
    }
    const msg = r.data && r.data.locked ? 'Too many wrong attempts. This login is paused for 15 minutes.'
      : r.data && r.data.inactive ? 'This login has been switched off. Please contact HR.'
      : 'That user ID and password don’t match. Check and try again.';
    return page({ error: msg, user }, 401);
  }

  const s = readCookie(req);

  // the API checks the sign-in itself inside each database call
  if (url.pathname.startsWith('/api/')) {
    if (!s) return json({ error: 'signed out' }, 401);
    return api(req, url, s);
  }

  const me = await whoami(s);
  if (!me) {
    if (url.pathname === '/whoami') return json({ error: 'signed out' }, 401);
    return page({}, 401);
  }
  if (url.pathname === '/login') return redirect(homeOf(me.role));
  if (url.pathname === '/whoami') return json(me);
  // workers only ever get their own self-service page; everyone else never gets it
  if (me.role === 'employee') return EMPLOYEE_PAGES.has(url.pathname) ? pass() : redirect('/me');
  if (SELF_SERVICE_PAGES.has(url.pathname)) return redirect('/');
  if (ADMIN_PAGES.has(url.pathname) && me.role !== 'admin') return redirect('/');
  return pass();
}
