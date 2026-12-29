import express from 'express';
import cookieParser from 'cookie-parser';
import jwt from 'jsonwebtoken';
import bcrypt from 'bcryptjs';
import { createClient } from '@supabase/supabase-js';
import dotenv from 'dotenv';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

dotenv.config();

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webDir = __dirname;
const app = express();
const port = Number(process.env.PORT || 3000);

const supabaseUrl = process.env.SUPABASE_URL;
const supabaseAnonKey = process.env.SUPABASE_ANON_KEY;
const jwtSecret = process.env.JWT_SECRET;

if (!supabaseUrl || !supabaseAnonKey || !jwtSecret) {
  console.error('缺少环境变量：SUPABASE_URL、SUPABASE_ANON_KEY、JWT_SECRET');
  process.exit(1);
}

const supabase = createClient(supabaseUrl, supabaseAnonKey, {
  auth: { persistSession: false, autoRefreshToken: false }
});

const serviceRoleKey = process.env.SUPABASE_SERVICE_ROLE_KEY;
const adminDb = serviceRoleKey
  ? createClient(supabaseUrl, serviceRoleKey, {
      auth: { persistSession: false, autoRefreshToken: false }
    })
  : null;

app.use(express.json({ limit: '2mb' }));
app.use(cookieParser());
app.use(express.static(webDir));

function signToken(user) {
  return jwt.sign({ sub: user.id, email: user.email }, jwtSecret, { expiresIn: '7d' });
}

function requireAuth(req, res, next) {
  const token = req.cookies?.wb_token;
  if (!token) return res.status(401).json({ error: '请先登录' });
  try {
    const payload = jwt.verify(token, jwtSecret);
    req.userId = payload.sub;
    req.userEmail = payload.email;
    next();
  } catch {
    return res.status(401).json({ error: '登录已过期，请重新登录' });
  }
}

async function getProfile(userId) {
  const client = adminDb || supabase;
  const { data, error } = await client
    .from('profiles')
    .select('id,email,display_name,role,is_active')
    .eq('id', userId)
    .single();
  if (error) throw error;
  if (!data?.is_active) throw new Error('账号已停用');
  return data;
}

function asyncHandler(fn) {
  return (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
}

app.post('/api/auth/login', asyncHandler(async (req, res) => {
  const { email, password } = req.body || {};
  if (!email || !password) return res.status(400).json({ error: '请输入邮箱和密码' });

  const { data, error } = await supabase.auth.signInWithPassword({ email: email.trim().toLowerCase(), password });
  if (error || !data.user) return res.status(401).json({ error: '邮箱或密码不正确' });

  const profile = await getProfile(data.user.id);
  const token = signToken(data.user);
  if (adminDb) {
    const { error: syncError } = await adminDb
      .from('profiles')
      .upsert({
        id: data.user.id,
        email: data.user.email,
        display_name: profile.display_name || data.user.user_metadata?.display_name || '',
        role: profile.role || 'member',
        is_active: true
      }, { onConflict: 'id' });
    if (syncError) throw syncError;
  }
  res.cookie('wb_token', token, {
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env.NODE_ENV === 'production',
    maxAge: 7 * 24 * 60 * 60 * 1000
  });
  res.json({ user: profile });
}));

app.post('/api/auth/logout', (req, res) => {
  res.clearCookie('wb_token');
  res.json({ ok: true });
});

app.get('/api/auth/me', requireAuth, asyncHandler(async (req, res) => {
  const profile = await getProfile(req.userId);
  res.json({ user: profile });
}));

app.get('/api/bootstrap', requireAuth, asyncHandler(async (req, res) => {
  const db = adminDb || supabase;
  const [profile, customers, tasks, memos, adSpend, links] = await Promise.all([
    getProfile(req.userId),
    db.from('customers').select('*').order('created_at', { ascending: false }),
    db.from('tasks').select('*').order('due_date', { ascending: true }),
    db.from('memos').select('*').order('created_at', { ascending: false }),
    db.from('ad_spend').select('*').order('stat_date', { ascending: false }).limit(2000),
    db.from('client_links').select('id,customer_id,token,label,is_active,last_viewed_at,created_at').order('created_at', { ascending: false })
  ]);
  if (customers.error) throw customers.error;
  if (tasks.error) throw tasks.error;
  if (memos.error) throw memos.error;
  res.json({
    user: profile,
    customers: customers.data || [],
    tasks: tasks.data || [],
    memos: memos.data || [],
    ad_spend: adSpend.error ? [] : (adSpend.data || []),
    client_links: links.error ? [] : (links.data || []),
    ad_spend_ready: !adSpend.error
  });
}));

function cleanPayload(body, fields) {
  const result = {};
  for (const field of fields) {
    if (body[field] !== undefined) result[field] = body[field];
  }
  return result;
}

app.post('/api/customers', requireAuth, asyncHandler(async (req, res) => {
  const payload = cleanPayload(req.body, ['name', 'contact', 'phone', 'company', 'stage', 'note']);
  if (!payload.name?.trim()) return res.status(400).json({ error: '客户名称不能为空' });
  payload.created_by = req.userId;
  const { data, error } = await (adminDb || supabase).from('customers').insert(payload).select().single();
  if (error) return res.status(400).json({ error: error.message });
  res.json({ item: data });
}));

app.patch('/api/customers/:id', requireAuth, asyncHandler(async (req, res) => {
  const payload = cleanPayload(req.body, ['name', 'contact', 'phone', 'company', 'stage', 'note']);
  const { data, error } = await (adminDb || supabase).from('customers').update(payload).eq('id', req.params.id).select().single();
  if (error) return res.status(400).json({ error: error.message });
  res.json({ item: data });
}));

app.delete('/api/customers/:id', requireAuth, asyncHandler(async (req, res) => {
  const profile = await getProfile(req.userId);
  if (profile.role !== 'admin') return res.status(403).json({ error: '仅管理员可删除客户' });
  const { error } = await (adminDb || supabase).from('customers').delete().eq('id', req.params.id);
  if (error) return res.status(400).json({ error: error.message });
  res.json({ ok: true });
}));

app.post('/api/tasks', requireAuth, asyncHandler(async (req, res) => {
  const payload = cleanPayload(req.body, ['title', 'customer_id', 'customer_name', 'owner_id', 'owner_name', 'due_date', 'priority', 'status', 'note']);
  if (!payload.title?.trim()) return res.status(400).json({ error: '任务名称不能为空' });
  payload.created_by = req.userId;
  const { data, error } = await (adminDb || supabase).from('tasks').insert(payload).select().single();
  if (error) return res.status(400).json({ error: error.message });
  res.json({ item: data });
}));

app.patch('/api/tasks/:id', requireAuth, asyncHandler(async (req, res) => {
  const payload = cleanPayload(req.body, ['title', 'customer_id', 'customer_name', 'owner_id', 'owner_name', 'due_date', 'priority', 'status', 'note']);
  const { data, error } = await (adminDb || supabase).from('tasks').update(payload).eq('id', req.params.id).select().single();
  if (error) return res.status(400).json({ error: error.message });
  res.json({ item: data });
}));

app.delete('/api/tasks/:id', requireAuth, asyncHandler(async (req, res) => {
  const profile = await getProfile(req.userId);
  if (profile.role !== 'admin') return res.status(403).json({ error: '仅管理员可删除任务' });
  const { error } = await (adminDb || supabase).from('tasks').delete().eq('id', req.params.id);
  if (error) return res.status(400).json({ error: error.message });
  res.json({ ok: true });
}));

app.post('/api/memos', requireAuth, asyncHandler(async (req, res) => {
  const payload = cleanPayload(req.body, ['title', 'content']);
  if (!payload.title?.trim() || !payload.content?.trim()) return res.status(400).json({ error: '标题和内容不能为空' });
  payload.created_by = req.userId;
  const { data, error } = await (adminDb || supabase).from('memos').insert(payload).select().single();
  if (error) return res.status(400).json({ error: error.message });
  res.json({ item: data });
}));

app.patch('/api/memos/:id', requireAuth, asyncHandler(async (req, res) => {
  const payload = cleanPayload(req.body, ['title', 'content']);
  const { data, error } = await (adminDb || supabase).from('memos').update(payload).eq('id', req.params.id).select().single();
  if (error) return res.status(400).json({ error: error.message });
  res.json({ item: data });
}));

app.delete('/api/memos/:id', requireAuth, asyncHandler(async (req, res) => {
  const profile = await getProfile(req.userId);
  if (profile.role !== 'admin') return res.status(403).json({ error: '仅管理员可删除备忘' });
  const { error } = await (adminDb || supabase).from('memos').delete().eq('id', req.params.id);
  if (error) return res.status(400).json({ error: error.message });
  res.json({ ok: true });
}));

/* ---------------- 投流花费（内部） ---------------- */

const SPEND_FIELDS = ['customer_id', 'customer_name', 'platform', 'stat_date', 'spend', 'impressions', 'clicks', 'leads', 'note'];

function toNum(v, def = 0) {
  const n = Number(v);
  return Number.isFinite(n) ? n : def;
}

function cleanSpend(body) {
  const p = cleanPayload(body, SPEND_FIELDS);
  if (p.spend !== undefined) p.spend = Math.max(0, toNum(p.spend));
  for (const f of ['impressions', 'clicks', 'leads']) {
    if (p[f] !== undefined) p[f] = Math.max(0, Math.round(toNum(p[f])));
  }
  if (p.stat_date === '') p.stat_date = null;
  if (p.customer_id === '') p.customer_id = null;
  return p;
}

async function fillCustomerName(payload) {
  if (!payload.customer_id) {
    delete payload.customer_id;
    return payload;
  }
  const { data } = await (adminDb || supabase)
    .from('customers').select('name').eq('id', payload.customer_id).single();
  payload.customer_name = data?.name || payload.customer_name || '';
  return payload;
}

app.post('/api/ad-spend', requireAuth, asyncHandler(async (req, res) => {
  const payload = await fillCustomerName(cleanSpend(req.body));
  if (!payload.customer_id && !payload.customer_name?.trim()) {
    return res.status(400).json({ error: '请选择客户' });
  }
  payload.created_by = req.userId;
  const { data, error } = await (adminDb || supabase).from('ad_spend').insert(payload).select().single();
  if (error) return res.status(400).json({ error: error.message });
  res.json({ item: data });
}));

app.patch('/api/ad-spend/:id', requireAuth, asyncHandler(async (req, res) => {
  const payload = await fillCustomerName(cleanSpend(req.body));
  const { data, error } = await (adminDb || supabase)
    .from('ad_spend').update(payload).eq('id', req.params.id).select().single();
  if (error) return res.status(400).json({ error: error.message });
  res.json({ item: data });
}));

app.delete('/api/ad-spend/:id', requireAuth, asyncHandler(async (req, res) => {
  const profile = await getProfile(req.userId);
  if (profile.role !== 'admin') return res.status(403).json({ error: '仅管理员可删除投流记录' });
  const { error } = await (adminDb || supabase).from('ad_spend').delete().eq('id', req.params.id);
  if (error) return res.status(400).json({ error: error.message });
  res.json({ ok: true });
}));

/* ---------------- 客户只读链接（内部管理） ---------------- */

app.post('/api/client-links', requireAuth, asyncHandler(async (req, res) => {
  const customerId = (req.body?.customer_id || '').trim();
  if (!customerId) return res.status(400).json({ error: '请选择客户' });

  const { data: exists } = await (adminDb || supabase)
    .from('client_links').select('*').eq('customer_id', customerId).maybeSingle();
  if (exists) return res.json({ item: exists });

  const { data: customer, error: cErr } = await (adminDb || supabase)
    .from('customers').select('name').eq('id', customerId).single();
  if (cErr) return res.status(400).json({ error: '客户不存在' });

  const token = crypto.randomBytes(18).toString('hex');
  const { data, error } = await (adminDb || supabase)
    .from('client_links')
    .insert({ customer_id: customerId, token, label: customer?.name || '', created_by: req.userId })
    .select().single();
  if (error) return res.status(400).json({ error: error.message });
  res.json({ item: data });
}));

app.patch('/api/client-links/:id', requireAuth, asyncHandler(async (req, res) => {
  const payload = cleanPayload(req.body || {}, ['label', 'is_active']);
  const { data, error } = await (adminDb || supabase)
    .from('client_links').update(payload).eq('id', req.params.id).select().single();
  if (error) return res.status(400).json({ error: error.message });
  res.json({ item: data });
}));

app.delete('/api/client-links/:id', requireAuth, asyncHandler(async (req, res) => {
  const profile = await getProfile(req.userId);
  if (profile.role !== 'admin') return res.status(403).json({ error: '仅管理员可撤销客户链接' });
  const { error } = await (adminDb || supabase).from('client_links').delete().eq('id', req.params.id);
  if (error) return res.status(400).json({ error: error.message });
  res.json({ ok: true });
}));

/* ---------------- 客户只读看板（公开，凭 token） ---------------- */

app.get('/api/client/:token', asyncHandler(async (req, res) => {
  res.set('Cache-Control', 'no-store');
  const token = String(req.params.token || '').trim();
  if (!token || token.length < 24) return res.status(404).json({ error: '链接无效' });

  const db = adminDb || supabase;
  const { data: link, error: lErr } = await db
    .from('client_links').select('*').eq('token', token).maybeSingle();
  if (lErr) return res.status(500).json({ error: '服务暂不可用' });
  if (!link || !link.is_active) return res.status(404).json({ error: '链接无效或已停用' });

  const { data: customer } = await db
    .from('customers').select('name,company,stage').eq('id', link.customer_id).single();
  const { data: rows, error: rErr } = await db
    .from('ad_spend')
    .select('stat_date,platform,spend,impressions,clicks,leads,note')
    .eq('customer_id', link.customer_id)
    .not('stat_date', 'is', null)
    .order('stat_date', { ascending: false })
    .limit(500);
  if (rErr) return res.status(500).json({ error: '服务暂不可用' });

  const list = rows || [];
  const now = new Date();
  const thisMonth = `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}`;
  const sum = (arr, key) => arr.reduce((s, x) => s + Number(x[key] || 0), 0);

  const total = { spend: sum(list, 'spend'), impressions: sum(list, 'impressions'), clicks: sum(list, 'clicks'), leads: sum(list, 'leads') };
  const month = list.filter(r => String(r.stat_date || '').startsWith(thisMonth));
  const monthSum = { spend: sum(month, 'spend'), impressions: sum(month, 'impressions'), clicks: sum(month, 'clicks'), leads: sum(month, 'leads') };

  const byMonthMap = new Map();
  for (const r of list) {
    const m = String(r.stat_date || '').slice(0, 7);
    if (!m) continue;
    const cur = byMonthMap.get(m) || { month: m, spend: 0, leads: 0, clicks: 0, impressions: 0 };
    cur.spend += Number(r.spend || 0);
    cur.leads += Number(r.leads || 0);
    cur.clicks += Number(r.clicks || 0);
    cur.impressions += Number(r.impressions || 0);
    byMonthMap.set(m, cur);
  }
  const byMonth = [...byMonthMap.values()].sort((a, b) => b.month.localeCompare(a.month)).slice(0, 12);

  const byPlatformMap = new Map();
  for (const r of list) {
    const p = (r.platform || '未标注').trim() || '未标注';
    const cur = byPlatformMap.get(p) || { platform: p, spend: 0, leads: 0, clicks: 0, impressions: 0 };
    cur.spend += Number(r.spend || 0);
    cur.leads += Number(r.leads || 0);
    cur.clicks += Number(r.clicks || 0);
    cur.impressions += Number(r.impressions || 0);
    byPlatformMap.set(p, cur);
  }
  const byPlatform = [...byPlatformMap.values()].sort((a, b) => b.spend - a.spend);

  // 最近 60 天逐日，供趋势图使用
  const byDay = list.slice(0, 60).map(r => ({
    date: r.stat_date, spend: Number(r.spend || 0), leads: Number(r.leads || 0), clicks: Number(r.clicks || 0)
  })).reverse();

  db.from('client_links').update({ last_viewed_at: new Date().toISOString() }).eq('id', link.id).then(() => {});

  res.json({
    customer: { name: customer?.name || link.label || '客户', company: customer?.company || '', stage: customer?.stage || '' },
    summary: { total: total, month: monthSum },
    by_month: byMonth,
    by_platform: byPlatform,
    by_day: byDay,
    rows: list.slice(0, 200).map(r => ({
      date: r.stat_date, platform: r.platform || '', spend: Number(r.spend || 0),
      impressions: r.impressions || 0, clicks: r.clicks || 0, leads: r.leads || 0, note: r.note || ''
    })),
    generated_at: new Date().toISOString()
  });
}));

app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).json({ error: err.message || '服务器错误' });
});

app.listen(port, () => {
  console.log(`团队工作台已启动：http://localhost:${port}`);
});
