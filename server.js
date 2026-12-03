// ============================================================
// FRISBEE CLUB TOOL - Full Stack Server
// ============================================================
const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cookieParser = require('cookie-parser');
const Database = require('better-sqlite3');

const app = express();
const SECRET = 'frisbee_secret_2024';
const db = new Database('frisbee.db');

// Khởi tạo database
db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  password TEXT NOT NULL,
  role TEXT DEFAULT 'user',
  balance INTEGER DEFAULT 0,
  bank_name TEXT, bank_account TEXT, bank_holder TEXT,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS tasks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  title TEXT, link TEXT, type TEXT, reward INTEGER,
  status TEXT DEFAULT 'active',
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS submissions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER, task_id INTEGER, proof_url TEXT,
  status TEXT DEFAULT 'pending',
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS withdrawals (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER, amount INTEGER,
  status TEXT DEFAULT 'pending',
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
`);

// Tạo admin mặc định
const adminExists = db.prepare("SELECT id FROM users WHERE role='admin'").get();
if (!adminExists) {
  db.prepare("INSERT INTO users (username,password,role) VALUES (?,?,?)")
    .run('admin', bcrypt.hashSync('admin123', 10), 'admin');
  console.log('✅ Đã tạo admin: admin / admin123');
}

app.use(express.json());
app.use(cookieParser());

function getUser(req) {
  const token = req.cookies.token;
  if (!token) return null;
  try { return jwt.verify(token, SECRET); } catch { return null; }
}
function requireAuth(req, res, next) {
  const u = getUser(req);
  if (!u) return res.status(401).json({ error: 'Chưa đăng nhập' });
  req.user = u; next();
}
function requireAdmin(req, res, next) {
  const u = getUser(req);
  if (!u || u.role !== 'admin') return res.status(403).json({ error: 'Forbidden' });
  req.user = u; next();
}

// APIs
app.post('/api/register', (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.status(400).json({ error: 'Thiếu thông tin' });
  try {
    db.prepare("INSERT INTO users (username,password) VALUES (?,?)").run(username, bcrypt.hashSync(password, 10));
    res.json({ ok: true });
  } catch { res.status(400).json({ error: 'Tên đã tồn tại' }); }
});

app.post('/api/login', (req, res) => {
  const { username, password } = req.body;
  const user = db.prepare("SELECT * FROM users WHERE username=?").get(username);
  if (!user || !bcrypt.compareSync(password, user.password))
    return res.status(401).json({ error: 'Sai tài khoản/mật khẩu' });
  const token = jwt.sign({ id: user.id, username: user.username, role: user.role }, SECRET, { expiresIn: '7d' });
  res.cookie('token', token, { httpOnly: true, maxAge: 7*24*3600*1000, sameSite: 'none', secure: true });
  res.json({ ok: true, role: user.role });
});

app.post('/api/logout', (req, res) => { res.clearCookie('token'); res.json({ ok: true }); });

app.get('/api/me', requireAuth, (req, res) => {
  const u = db.prepare("SELECT id,username,role,balance,bank_name,bank_account,bank_holder FROM users WHERE id=?").get(req.user.id);
  res.json(u);
});

app.get('/api/tasks', (req, res) => { res.json(db.prepare("SELECT * FROM tasks WHERE status='active' ORDER BY id DESC").all()); });
app.post('/api/tasks', requireAdmin, (req, res) => {
  const { title, link, type, reward } = req.body;
  db.prepare("INSERT INTO tasks (title,link,type,reward) VALUES (?,?,?,?)").run(title, link, type, reward);
  res.json({ ok: true });
});

app.get('/api/submissions', requireAuth, (req, res) => {
  let rows = req.user.role === 'admin'
    ? db.prepare(`SELECT s.*, u.username, t.title, t.reward FROM submissions s JOIN users u ON u.id=s.user_id JOIN tasks t ON t.id=s.task_id ORDER BY s.id DESC`).all()
    : db.prepare(`SELECT s.*, t.title, t.reward FROM submissions s JOIN tasks t ON t.id=s.task_id WHERE s.user_id=? ORDER BY s.id DESC`).all(req.user.id);
  res.json(rows);
});
app.post('/api/submissions', requireAuth, (req, res) => {
  const { task_id, proof_url } = req.body;
  db.prepare("INSERT INTO submissions (user_id,task_id,proof_url) VALUES (?,?,?)").run(req.user.id, task_id, proof_url);
  res.json({ ok: true });
});
app.patch('/api/submissions/:id', requireAdmin, (req, res) => {
  const { status } = req.body;
  const sub = db.prepare("SELECT * FROM submissions WHERE id=?").get(req.params.id);
  if (!sub || sub.status !== 'pending') return res.status(400).json({ error: 'Invalid' });
  db.prepare("UPDATE submissions SET status=? WHERE id=?").run(status, req.params.id);
  if (status === 'approved') {
    const task = db.prepare("SELECT reward FROM tasks WHERE id=?").get(sub.task_id);
    db.prepare("UPDATE users SET balance=balance+? WHERE id=?").run(task.reward, sub.user_id);
  }
  res.json({ ok: true });
});

app.post('/api/bank', requireAuth, (req, res) => {
  const { bank_name, bank_account, bank_holder } = req.body;
  db.prepare("UPDATE users SET bank_name=?,bank_account=?,bank_holder=? WHERE id=?").run(bank_name, bank_account, bank_holder, req.user.id);
  res.json({ ok: true });
});

app.get('/api/withdraw', requireAdmin, (req, res) => {
  res.json(db.prepare(`SELECT w.*, u.username, u.bank_name, u.bank_account, u.bank_holder FROM withdrawals w JOIN users u ON u.id=w.user_id ORDER BY w.id DESC`).all());
});
app.post('/api/withdraw', requireAuth, (req, res) => {
  const { amount } = req.body;
  if (amount < 20000) return res.status(400).json({ error: 'Tối thiểu 20.000đ' });
  const user = db.prepare("SELECT balance, bank_account FROM users WHERE id=?").get(req.user.id);
  if (!user.bank_account) return res.status(400).json({ error: 'Chưa nhập STK' });
  if (user.balance < amount) return res.status(400).json({ error: 'Số dư không đủ' });
  db.prepare("UPDATE users SET balance=balance-? WHERE id=?").run(amount, req.user.id);
  db.prepare("INSERT INTO withdrawals (user_id,amount) VALUES (?,?)").run(req.user.id, amount);
  res.json({ ok: true });
});
app.patch('/api/withdraw/:id', requireAdmin, (req, res) => {
  db.prepare("UPDATE withdrawals SET status=? WHERE id=?").run(req.body.status, req.params.id);
  res.json({ ok: true });
});

// GIAO DIỆN FRONTEND
const HTML = `
<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>🥏 Frisbee Club</title>
<script src="https://cdn.tailwindcss.com"></script>
</head>
<body class="bg-green-50 min-h-screen">
<div id="app"></div>

<script>
const api = async (url, opts={}) => {
  const res = await fetch(url, { headers:{'Content-Type':'application/json'}, ...opts });
  return { ok: res.ok, data: await res.json() };
};
const app = document.getElementById('app');
let state = { user: null, view: 'login', tasks: [], subs: [], wds: [], msg: '' };

async function refresh() {
  const me = await api('/api/me');
  state.user = me.ok ? me.data : null;
  if (state.user) {
    state.tasks = (await api('/api/tasks')).data;
    state.subs = (await api('/api/submissions')).data;
    if (state.user.role === 'admin') state.wds = (await api('/api/withdraw')).data;
  }
  render();
}

function setMsg(m) { state.msg = m; render(); setTimeout(()=>{ state.msg=''; render(); }, 3000); }

function render() {
  if (!state.user) return renderAuth();
  if (state.user.role === 'admin') return renderAdmin();
  return renderUser();
}

function renderAuth() {
  app.innerHTML = \`
  <div class="flex items-center justify-center min-h-screen p-4">
    <div class="bg-white p-8 rounded-2xl shadow-lg w-full max-w-sm">
      <h1 class="text-2xl font-bold text-green-700 mb-6 text-center">🥏 Frisbee Club</h1>
      <div class="flex gap-2 mb-4">
        <button onclick="state.view='login';render()" class="flex-1 py-2 rounded \${state.view==='login'?'bg-green-600 text-white':'bg-gray-100'}">Đăng nhập</button>
        <button onclick="state.view='register';render()" class="flex-1 py-2 rounded \${state.view==='register'?'bg-green-600 text-white':'bg-gray-100'}">Đăng ký</button>
      </div>
      <input id="u" class="w-full border p-2 rounded mb-2" placeholder="Tên đăng nhập">
      <input id="p" type="password" class="w-full border p-2 rounded mb-2" placeholder="Mật khẩu">
      <button onclick="submitAuth()" class="w-full bg-green-600 text-white py-2 rounded font-semibold mt-2">
        \${state.view==='login'?'Đăng nhập':'Đăng ký'}
      </button>
      \${state.msg ? \`<p class="text-sm text-red-500 mt-3 text-center">\${state.msg}</p>\` : ''}
      <p class="text-xs text-gray-400 mt-4 text-center">Admin mặc định: admin / admin123</p>
    </div>
  </div>\`;
}

async function submitAuth() {
  const username = document.getElementById('u').value;
  const password = document.getElementById('p').value;
  const url = state.view==='login' ? '/api/login' : '/api/register';
  const r = await api(url, { method:'POST', body: JSON.stringify({ username, password }) });
  if (!r.ok) return setMsg(r.data.error || 'Lỗi');
  if (state.view === 'register') { setMsg('Đăng ký xong! Đăng nhập nhé'); state.view='login'; return; }
  await refresh();
}

function logout() { api('/api/logout',{method:'POST'}).then(refresh); }

function renderUser() {
  const u = state.user;
  app.innerHTML = \`
  <div class="max-w-2xl mx-auto p-4">
    <div class="flex justify-between items-center mb-4">
      <h1 class="text-xl font-bold text-green-700">🥏 Xin chào, \${u.username}</h1>
      <button onclick="logout()" class="text-sm text-red-500">Đăng xuất</button>
    </div>
    <div class="bg-white rounded-xl p-4 mb-4 shadow">
      <p class="text-sm text-gray-500">Số dư ví</p>
      <p class="text-2xl font-bold text-green-600">\${u.balance.toLocaleString()}đ</p>
    </div>
    <div class="flex gap-2 mb-3 overflow-x-auto">
      \${[['tasks','Nhiệm vụ'],['subs','Lịch sử'],['bank','Ngân hàng'],['withdraw','Rút tiền']].map(([k,l])=>
        \`<button onclick="state.view='\${k}';render()" class="px-3 py-1 rounded text-sm whitespace-nowrap \${state.view==='\${k}'?'bg-green-600 text-white':'bg-white'}">\${l}</button>\`
      ).join('')}
    </div>
    \${state.msg ? \`<p class="bg-green-100 text-green-700 p-2 rounded mb-2 text-sm">\${state.msg}</p>\` : ''}
    <div id="content"></div>
  </div>\`;
  renderUserContent();
}

function renderUserContent() {
  const c = document.getElementById('content');
  if (state.view === 'tasks') {
    c.innerHTML = state.tasks.map(t => \`
      <div class="bg-white p-3 rounded shadow mb-2">
        <p class="font-semibold">\${t.title}</p>
        <p class="text-sm text-gray-600">\${t.type} — \${t.reward}đ</p>
        <a href="\${t.link}" target="_blank" class="text-blue-500 text-sm underline">Mở link</a>
        <button onclick="submitProof(\${t.id})" class="ml-3 bg-green-600 text-white px-2 py-1 rounded text-xs">Nộp minh chứng</button>
      </div>\`).join('') || '<p class="text-gray-500 text-sm">Chưa có nhiệm vụ</p>';
  } else if (state.view === 'subs') {
    c.innerHTML = state.subs.map(s => \`
      <div class="bg-white p-3 rounded shadow mb-2 text-sm">
        <p>\${s.title} — \${s.reward}đ</p>
        <p class="\${s.status==='approved'?'text-green-600':s.status==='rejected'?'text-red-500':'text-yellow-600'}">\${s.status}</p>
      </div>\`).join('') || '<p class="text-gray-500 text-sm">Chưa nộp gì</p>';
  } else if (state.view === 'bank') {
    const u = state.user;
    c.innerHTML = \`
      <div class="bg-white p-3 rounded shadow space-y-2">
        <input id="bn" class="w-full border p-2 rounded" placeholder="Tên ngân hàng" value="\${u.bank_name||''}">
        <input id="ba" class="w-full border p-2 rounded" placeholder="Số tài khoản" value="\${u.bank_account||''}">
        <input id="bh" class="w-full border p-2 rounded" placeholder="Chủ tài khoản" value="\${u.bank_holder||''}">
        <button onclick="saveBank()" class="bg-green-600 text-white px-3 py-1 rounded text-sm">Lưu</button>
      </div>\`;
  } else if (state.view === 'withdraw') {
    c.innerHTML = \`
      <div class="bg-white p-3 rounded shadow space-y-2">
        <p class="text-sm">Tối thiểu 20.000đ</p>
        <input id="amt" type="number" class="w-full border p-2 rounded" value="20000">
        <button onclick="doWithdraw()" class="bg-green-600 text-white px-3 py-1 rounded text-sm">Yêu cầu rút</button>
      </div>\`;
  }
}

async function submitProof(taskId) {
  const url = prompt('Dán link minh chứng (bài like/share/cmt của bạn):');
  if (!url) return;
  const r = await api('/api/submissions', { method:'POST', body: JSON.stringify({ task_id: taskId, proof_url: url }) });
  if (r.ok) { setMsg('Đã gửi, chờ admin duyệt!'); await refresh(); }
  else setMsg(r.data.error);
}

async function saveBank() {
  const r = await api('/api/bank', { method:'POST', body: JSON.stringify({
    bank_name: document.getElementById('bn').value,
    bank_account: document.getElementById('ba').value,
    bank_holder: document.getElementById('bh').value,
  })});
  if (r.ok) { setMsg('Đã lưu STK'); await refresh(); }
  else setMsg(r.data.error);
}

async function doWithdraw() {
  const amount = +document.getElementById('amt').value;
  const r = await api('/api/withdraw', { method:'POST', body: JSON.stringify({ amount }) });
  if (r.ok) { setMsg('Đã tạo yêu cầu rút'); await refresh(); }
  else setMsg(r.data.error);
}

function renderAdmin() {
  app.innerHTML = \`
  <div class="max-w-3xl mx-auto p-4">
    <div class="flex justify-between items-center mb-4">
      <h1 class="text-xl font-bold">👑 Admin Panel</h1>
      <button onclick="logout()" class="text-sm text-red-500">Đăng xuất</button>
    </div>
    <div class="flex gap-2 mb-3">
      \${[['subs','Duyệt'],['tasks','Tạo NV'],['wds','Rút tiền']].map(([k,l])=>
        \`<button onclick="state.view='\${k}';render()" class="px-3 py-1 rounded text-sm \${state.view==='\${k}'?'bg-green-600 text-white':'bg-white'}">\${l}</button>\`
      ).join('')}
    </div>
    \${state.msg ? \`<p class="bg-green-100 p-2 rounded mb-2 text-sm">\${state.msg}</p>\` : ''}
    <div id="content"></div>
  </div>\`;
  renderAdminContent();
}

function renderAdminContent() {
  const c = document.getElementById('content');
  if (state.view === 'subs') {
    const pending = state.subs.filter(s => s.status === 'pending');
    c.innerHTML = pending.map(s => \`
      <div class="bg-white p-3 rounded shadow mb-2 text-sm">
        <p><b>\${s.username}</b> — \${s.title} (\${s.reward}đ)</p>
        <a href="\${s.proof_url}" target="_blank" class="text-blue-500 underline">Xem minh chứng</a>
        <div class="mt-2 flex gap-2">
          <button onclick="reviewSub(\${s.id},'approved')" class="bg-green-600 text-white px-3 py-1 rounded">Duyệt</button>
          <button onclick="reviewSub(\${s.id},'rejected')" class="bg-red-500 text-white px-3 py-1 rounded">Từ chối</button>
        </div>
      </div>\`).join('') || '<p class="text-gray-500 text-sm">Không có minh chứng chờ duyệt</p>';
  } else if (state.view === 'tasks') {
    c.innerHTML = \`
      <div class="bg-white p-3 rounded shadow space-y-2">
        <input id="t_title" class="w-full border p-2 rounded" placeholder="Tiêu đề (VD: Like bài viết CLB)">
        <input id="t_link" class="w-full border p-2 rounded" placeholder="Link bài viết FB">
        <select id="t_type" class="w-full border p-2 rounded">
          <option value="like">Like (500đ)</option>
          <option value="cmt">Comment (500đ)</option>
          <option value="share">Share (1000đ)</option>
        </select>
        <button onclick="createTask()" class="bg-green-600 text-white px-3 py-1 rounded">Tạo nhiệm vụ</button>
      </div>\`;
  } else if (state.view === 'wds') {
    c.innerHTML = state.wds.map(w => \`
      <div class="bg-white p-3 rounded shadow mb-2 text-sm">
        <p><b>\${w.username}</b> — \${w.amount.toLocaleString()}đ</p>
        <p>\${w.bank_name||'?'} / \${w.bank_account||'?'} / \${w.bank_holder||'?'}</p>
        <p class="\${w.status==='pending'?'text-yellow-600':'text-green-600'}">\${w.status}</p>
        \${w.status==='pending'?\`<button onclick="markWd(\${w.id},'paid')" class="bg-green-600 text-white px-3 py-1 rounded mt-1">Đã chuyển khoản</button>\`:''}
      </div>\`).join('') || '<p class="text-gray-500 text-sm">Chưa có yêu cầu rút</p>';
  }
}

async function reviewSub(id, status) {
  await api('/api/submissions/'+id, { method:'PATCH', body: JSON.stringify({ status }) });
  await refresh();
}
async function createTask() {
  const type = document.getElementById('t_type').value;
  const reward = type === 'share' ? 1000 : 500;
  const r = await api('/api/tasks', { method:'POST', body: JSON.stringify({
    title: document.getElementById('t_title').value,
    link: document.getElementById('t_link').value,
    type, reward
  })});
  if (r.ok) { setMsg('Đã tạo nhiệm vụ'); await refresh(); }
  else setMsg(r.data.error);
}
async function markWd(id, status) {
  await api('/api/withdraw/'+id, { method:'PATCH', body: JSON.stringify({ status }) });
  await refresh();
}

// Init
refresh();
</script>
</body>
</html>
`;

app.get('/', (req, res) => res.send(HTML));

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log('🚀 Chạy tại http://localhost:' + PORT));
