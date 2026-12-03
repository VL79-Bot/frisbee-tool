const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cookieParser = require('cookie-parser');
const Database = require('better-sqlite3');
const path = require('path');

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

// APIs (Giữ nguyên như cũ)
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

const HTML = `...`; // (Đoạn HTML mình sẽ để bên dưới)

app.get('/', (req, res) => res.send(HTML));
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log('🚀 Chạy tại http://localhost:' + PORT));
