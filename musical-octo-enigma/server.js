const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const path = require('path');

const app = express();
app.use(cors());
app.use(express.json());
app.use(express.static('public'));

const db = new sqlite3.Database('./database.db');
const SECRET = 'mysecretkey12345';

// 创建表
db.run(`CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE, password TEXT)`);
db.run(`CREATE TABLE IF NOT EXISTS tasks (id INTEGER PRIMARY KEY AUTOINCREMENT, userId INTEGER, content TEXT, category TEXT, priority TEXT, date TEXT, completed INTEGER DEFAULT 0)`);

// 注册
app.post('/register', async (req, res) => {
  try {
    const hashed = await bcrypt.hash(req.body.password, 10);
    db.run('INSERT INTO users (username, password) VALUES (?,?)', [req.body.username, hashed], function(err) {
      res.json({ success: !err });
    });
  } catch(e) { res.json({ success: false }); }
});

// 登录
app.post('/login', (req, res) => {
  db.get('SELECT * FROM users WHERE username = ?', [req.body.username], async (err, user) => {
    if (!user) return res.json({ success: false });
    const match = await bcrypt.compare(req.body.password, user.password);
    if (!match) return res.json({ success: false });
    const token = jwt.sign({ id: user.id }, SECRET);
    res.json({ success: true, token });
  });
});

// 鉴权
function auth(req, res, next) {
  jwt.verify(req.headers.token, SECRET, (err, decoded) => {
    if (err) return res.sendStatus(401);
    req.userId = decoded.id;
    next();
  });
}

// 任务接口
app.get('/tasks', auth, (req, res) => {
  db.all('SELECT * FROM tasks WHERE userId = ?', [req.userId], (err, rows) => res.json(rows));
});

app.post('/tasks', auth, (req, res) => {
  const { content, category, priority, date } = req.body;
  db.run('INSERT INTO tasks (userId, content, category, priority, date) VALUES (?,?,?,?,?)',
    [req.userId, content, category, priority, date], function() {
      res.json({ id: this.lastID });
    });
});

app.put('/tasks/:id', auth, (req, res) => {
  db.run('UPDATE tasks SET completed = ? WHERE id = ? AND userId = ?',
    [req.body.completed, req.params.id, req.userId], () => res.json({}));
});

app.delete('/tasks/:id', auth, (req, res) => {
  db.run('DELETE FROM tasks WHERE id = ? AND userId = ?', [req.params.id, req.userId], () => res.json({}));
});

app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'public/index.html'));
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));