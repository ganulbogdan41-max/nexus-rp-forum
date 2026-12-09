const express = require('express');
const session = require('express-session');
const SQLiteStoreFactory = require('connect-sqlite3');
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const path = require('path');
const fs = require('fs');

const app = express();
const SQLiteStore = SQLiteStoreFactory(session);
const port = process.env.PORT || 3000;
const dbPath = process.env.DATABASE_PATH || path.join(__dirname, 'nexus.sqlite');
fs.mkdirSync(path.dirname(path.resolve(dbPath)), { recursive: true });
const db = new Database(dbPath);
db.pragma('journal_mode = WAL');
db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE,
 password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS categories (
 id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE,
 description TEXT NOT NULL, icon TEXT NOT NULL, sort_order INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS topics (
 id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
 category_id INTEGER NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY(user_id) REFERENCES users(id), FOREIGN KEY(category_id) REFERENCES categories(id)
);
CREATE TABLE IF NOT EXISTS replies (
 id INTEGER PRIMARY KEY AUTOINCREMENT, topic_id INTEGER NOT NULL,
 user_id INTEGER NOT NULL, body TEXT NOT NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY(topic_id) REFERENCES topics(id), FOREIGN KEY(user_id) REFERENCES users(id)
);
`);
const categories = [
 ['Новини та оголошення','Офіційні новини спільноти, оновлення форуму та важливі повідомлення.','▣',1],
 ['Правила проєкту','Загальні правила спільноти, форуму та порядок подання звернень.','⚖',2],
 ['Інформаційний розділ','Посібники, корисна інформація, інструкції та відповіді на часті питання.','ℹ',3],
 ['Зал слави','Досягнення учасників, подяки, історії та пам’ятні моменти.','★',4],
 ['Технічний розділ','Обговорення технічних питань, помилок та сумісності.','⚙',5],
 ['Технічна підтримка','Допомога з доступом, акаунтом і роботою форуму.','⌁',6],
 ['Пропозиції та ідеї','Пропонуй зміни, нові функції та покращення спільноти.','✦',7],
 ['Соціальні мережі','Офіційні спільноти, медіа та творчість учасників.','◎',8],
 ['Державні організації','Обговорення державних структур, їхніх правил і внутрішніх питань.','♜',9],
 ['Неофіційні організації','Теми про неофіційні об’єднання, їхню діяльність та розвиток.','♟',10],
 ['Скарги та звернення','Звернення щодо порушень правил і дій користувачів.','⚑',11],
 ['Курилка та спілкування','Вільне спілкування, знайомства, обговорення та дозвілля.','☰',12],
 ['Медіа та творчість','Відео, скриншоти, монтажі, творчі роботи та конкурси.','▧',13]
];
const insertCat = db.prepare('INSERT OR IGNORE INTO categories(name,description,icon,sort_order) VALUES(?,?,?,?)');
categories.forEach(c => insertCat.run(...c));

if (process.env.ADMIN_USERNAME && process.env.ADMIN_PASSWORD) {
 const existing = db.prepare('SELECT id FROM users WHERE username=?').get(process.env.ADMIN_USERNAME);
 if (!existing) {
  const hash = bcrypt.hashSync(process.env.ADMIN_PASSWORD, 12);
  db.prepare("INSERT INTO users(username,password_hash,role) VALUES(?,?,'admin')").run(process.env.ADMIN_USERNAME, hash);
 }
}

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.urlencoded({ extended: false, limit: '30kb' }));
app.use(express.json({ limit: '30kb' }));
app.use(session({
 secret: process.env.SESSION_SECRET || 'dev-only-change-this-secret',
 resave: false, saveUninitialized: false,
 store: new SQLiteStore({ db: 'sessions.sqlite', dir: path.dirname(path.resolve(dbPath)) }),
 cookie: { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production', maxAge: 7*24*60*60*1000 }
}));
app.use(express.static(path.join(__dirname, 'public')));
app.use(rateLimit({ windowMs: 15*60*1000, limit: 180, standardHeaders: 'draft-7', legacyHeaders: false }));

const clean = s => String(s || '').trim();
const safeUser = u => u ? ({id:u.id, username:u.username, role:u.role}) : null;
function currentUser(req) {
 if (!req.session.userId) return null;
 return db.prepare('SELECT id,username,role FROM users WHERE id=?').get(req.session.userId) || null;
}
function requireAuth(req,res,next) {
 if (!currentUser(req)) return res.status(401).json({error:'Спочатку увійди в акаунт.'});
 next();
}
function requireAdmin(req,res,next) {
 const u=currentUser(req);
 if (!u || u.role!=='admin') return res.status(403).json({error:'Недостатньо прав.'});
 next();
}
app.get('/api/me',(req,res)=>res.json({user:safeUser(currentUser(req))}));
app.post('/api/register', rateLimit({windowMs:60*60*1000,limit:8}), (req,res)=>{
 const username=clean(req.body.username), password=String(req.body.password||'');
 if (!/^[a-zA-Z0-9_]{3,20}$/.test(username)) return res.status(400).json({error:'Нік: 3–20 символів, латиниця, цифри або _. '});
 if (password.length<8 || password.length>72) return res.status(400).json({error:'Пароль має містити від 8 до 72 символів.'});
 if (db.prepare('SELECT id FROM users WHERE username=? COLLATE NOCASE').get(username)) return res.status(409).json({error:'Такий нік уже зайнятий.'});
 const hash=bcrypt.hashSync(password,12);
 const info=db.prepare('INSERT INTO users(username,password_hash) VALUES(?,?)').run(username,hash);
 req.session.userId=info.lastInsertRowid;
 res.json({user:safeUser(currentUser(req))});
});
app.post('/api/login', rateLimit({windowMs:15*60*1000,limit:10}), (req,res)=>{
 const username=clean(req.body.username), password=String(req.body.password||'');
 const u=db.prepare('SELECT * FROM users WHERE username=? COLLATE NOCASE').get(username);
 if (!u || !bcrypt.compareSync(password,u.password_hash)) return res.status(401).json({error:'Неправильний нік або пароль.'});
 req.session.userId=u.id; res.json({user:safeUser(u)});
});
app.post('/api/logout',(req,res)=>req.session.destroy(()=>res.json({ok:true})));
app.get('/api/categories',(req,res)=>{
 const rows=db.prepare(`SELECT c.*,COUNT(t.id) topic_count FROM categories c LEFT JOIN topics t ON t.category_id=c.id GROUP BY c.id ORDER BY c.sort_order`).all();
 res.json(rows);
});
app.get('/api/topics',(req,res)=>{
 const category=Number(req.query.category)||0, q=clean(req.query.q).slice(0,80);
 let sql=`SELECT t.id,t.title,t.body,t.created_at,u.username,c.name category,c.icon,
 (SELECT COUNT(*) FROM replies r WHERE r.topic_id=t.id) replies
 FROM topics t JOIN users u ON u.id=t.user_id JOIN categories c ON c.id=t.category_id`;
 const where=[], args=[];
 if(category){where.push('t.category_id=?');args.push(category);}
 if(q){where.push('(t.title LIKE ? OR t.body LIKE ?)');args.push('%'+q+'%','%'+q+'%');}
 if(where.length) sql+=' WHERE '+where.join(' AND ');
 sql+=' ORDER BY t.id DESC LIMIT 100';
 res.json(db.prepare(sql).all(...args));
});
app.get('/api/topics/:id',(req,res)=>{
 const id=Number(req.params.id);
 const topic=db.prepare(`SELECT t.id,t.title,t.body,t.created_at,t.user_id,u.username,c.name category,c.icon
 FROM topics t JOIN users u ON u.id=t.user_id JOIN categories c ON c.id=t.category_id WHERE t.id=?`).get(id);
 if(!topic)return res.status(404).json({error:'Тему не знайдено.'});
 const replies=db.prepare(`SELECT r.id,r.body,r.created_at,r.user_id,u.username FROM replies r JOIN users u ON u.id=r.user_id WHERE r.topic_id=? ORDER BY r.id`).all(id);
 res.json({topic,replies});
});
app.post('/api/topics',requireAuth,(req,res)=>{
 const title=clean(req.body.title), body=clean(req.body.body), category=Number(req.body.category);
 if(title.length<5||title.length>100)return res.status(400).json({error:'Назва має містити 5–100 символів.'});
 if(body.length<10||body.length>10000)return res.status(400).json({error:'Повідомлення має містити 10–10000 символів.'});
 if(!db.prepare('SELECT id FROM categories WHERE id=?').get(category))return res.status(400).json({error:'Обери розділ.'});
 const info=db.prepare('INSERT INTO topics(user_id,category_id,title,body) VALUES(?,?,?,?)').run(req.session.userId,category,title,body);
 res.json({id:info.lastInsertRowid});
});
app.post('/api/topics/:id/replies',requireAuth,(req,res)=>{
 const id=Number(req.params.id), body=clean(req.body.body);
 if(!db.prepare('SELECT id FROM topics WHERE id=?').get(id))return res.status(404).json({error:'Тему не знайдено.'});
 if(body.length<2||body.length>5000)return res.status(400).json({error:'Відповідь має містити 2–5000 символів.'});
 const info=db.prepare('INSERT INTO replies(topic_id,user_id,body) VALUES(?,?,?)').run(id,req.session.userId,body);
 res.json({id:info.lastInsertRowid});
});
app.delete('/api/topics/:id',requireAuth,(req,res)=>{
 const topic=db.prepare('SELECT * FROM topics WHERE id=?').get(Number(req.params.id));
 if(!topic)return res.status(404).json({error:'Тему не знайдено.'});
 const u=currentUser(req);
 if(u.role!=='admin' && topic.user_id!==u.id)return res.status(403).json({error:'Можна видалити лише власну тему.'});
 db.prepare('DELETE FROM replies WHERE topic_id=?').run(topic.id);
 db.prepare('DELETE FROM topics WHERE id=?').run(topic.id);
 res.json({ok:true});
});
app.delete('/api/replies/:id',requireAuth,(req,res)=>{
 const r=db.prepare('SELECT * FROM replies WHERE id=?').get(Number(req.params.id));
 if(!r)return res.status(404).json({error:'Відповідь не знайдено.'});
 const u=currentUser(req);
 if(u.role!=='admin'&&r.user_id!==u.id)return res.status(403).json({error:'Можна видалити лише власну відповідь.'});
 db.prepare('DELETE FROM replies WHERE id=?').run(r.id);res.json({ok:true});
});
app.get('/api/stats',(req,res)=>{
 res.json({
 users:db.prepare('SELECT COUNT(*) n FROM users').get().n,
 topics:db.prepare('SELECT COUNT(*) n FROM topics').get().n,
 replies:db.prepare('SELECT COUNT(*) n FROM replies').get().n
 });
});
app.listen(port,()=>console.log(`NEXUS RP forum listening on ${port}`));
