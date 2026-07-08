3<?php
// ============================================================
//  Blog CRUD Application — Single File
//  Stack: PHP + MySQL + Session Auth + bcrypt passwords
// ============================================================

// ── DATABASE CONFIG ──────────────────────────────────────────
define('DB_HOST', 'localhost');
define('DB_USER', 'root');
define('DB_PASS', '');
define('DB_NAME', 'blog');

// ── BOOTSTRAP ────────────────────────────────────────────────
session_start();

function db(): PDO {
    static $pdo;
    if (!$pdo) {
        try {
            $pdo = new PDO(
                'mysql:host=' . DB_HOST . ';dbname=' . DB_NAME . ';charset=utf8mb4',
                DB_USER, DB_PASS,
                [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
                 PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]
            );
        } catch (PDOException $e) {
            die('<div class="fatal">Database connection failed: ' . htmlspecialchars($e->getMessage()) . '</div>');
        }
    }
    return $pdo;
}

function install(): void {
    db()->exec("
        CREATE TABLE IF NOT EXISTS users (
            id       INT AUTO_INCREMENT PRIMARY KEY,
            username VARCHAR(60)  NOT NULL UNIQUE,
            password VARCHAR(255) NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

        CREATE TABLE IF NOT EXISTS posts (
            id         INT AUTO_INCREMENT PRIMARY KEY,
            title      VARCHAR(255) NOT NULL,
            content    TEXT         NOT NULL,
            user_id    INT          NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
    ");
}

function auth(): bool   { return !empty($_SESSION['uid']); }
function uid(): int     { return (int)($_SESSION['uid'] ?? 0); }
function uname(): string{ return htmlspecialchars($_SESSION['uname'] ?? ''); }
function csrf(): string { if (empty($_SESSION['csrf'])) $_SESSION['csrf'] = bin2hex(random_bytes(16)); return $_SESSION['csrf']; }
function verifyCsrf(): void { if (($_POST['csrf'] ?? '') !== csrf()) die('CSRF mismatch'); }
function e(string $s): string { return htmlspecialchars($s, ENT_QUOTES, 'UTF-8'); }

// ── INSTALL DB ON FIRST RUN ──────────────────────────────────
try { install(); } catch (Throwable $t) { /* table already exists */ }

// ── ACTION ROUTER ────────────────────────────────────────────
$action = $_POST['action'] ?? $_GET['action'] ?? '';
$msg    = '';
$error  = '';

switch ($action) {

    // ── AUTH ──────────────────────────────────────────────────
    case 'register':
        verifyCsrf();
        $u = trim($_POST['username'] ?? '');
        $p = $_POST['password'] ?? '';
        if (strlen($u) < 3 || strlen($p) < 6) { $error = 'Username ≥ 3 chars, password ≥ 6 chars.'; break; }
        try {
            $hash = password_hash($p, PASSWORD_BCRYPT);
            db()->prepare('INSERT INTO users (username, password) VALUES (?, ?)')->execute([$u, $hash]);
            $msg = 'Account created! Please sign in.';
        } catch (PDOException) { $error = 'Username already taken.'; }
        break;

    case 'login':
        verifyCsrf();
        $u  = trim($_POST['username'] ?? '');
        $p  = $_POST['password'] ?? '';
        $st = db()->prepare('SELECT * FROM users WHERE username = ?');
        $st->execute([$u]);
        $row = $st->fetch();
        if ($row && password_verify($p, $row['password'])) {
            $_SESSION['uid']   = $row['id'];
            $_SESSION['uname'] = $row['username'];
            $msg = 'Welcome back, ' . e($row['username']) . '!';
        } else { $error = 'Invalid credentials.'; }
        break;

    case 'logout':
        session_destroy();
        header('Location: ' . $_SERVER['PHP_SELF']);
        exit;

    // ── POSTS ─────────────────────────────────────────────────
    case 'create_post':
        verifyCsrf();
        if (!auth()) { $error = 'Login required.'; break; }
        $title   = trim($_POST['title']   ?? '');
        $content = trim($_POST['content'] ?? '');
        if (!$title || !$content) { $error = 'Title and content are required.'; break; }
        db()->prepare('INSERT INTO posts (title, content, user_id) VALUES (?, ?, ?)')->execute([$title, $content, uid()]);
        $msg = 'Post published!';
        break;

    case 'update_post':
        verifyCsrf();
        if (!auth()) { $error = 'Login required.'; break; }
        $id      = (int)($_POST['id'] ?? 0);
        $title   = trim($_POST['title']   ?? '');
        $content = trim($_POST['content'] ?? '');
        if (!$title || !$content || !$id) { $error = 'All fields required.'; break; }
        $st = db()->prepare('SELECT user_id FROM posts WHERE id = ?');
        $st->execute([$id]);
        $post = $st->fetch();
        if (!$post || $post['user_id'] !== uid()) { $error = 'Not authorised.'; break; }
        db()->prepare('UPDATE posts SET title = ?, content = ? WHERE id = ?')->execute([$title, $content, $id]);
        $msg = 'Post updated.';
        break;

    case 'delete_post':
        verifyCsrf();
        if (!auth()) { $error = 'Login required.'; break; }
        $id = (int)($_POST['id'] ?? 0);
        $st = db()->prepare('SELECT user_id FROM posts WHERE id = ?');
        $st->execute([$id]);
        $post = $st->fetch();
        if (!$post || $post['user_id'] !== uid()) { $error = 'Not authorised.'; break; }
        db()->prepare('DELETE FROM posts WHERE id = ?')->execute([$id]);
        $msg = 'Post deleted.';
        break;
}

// ── FETCH ALL POSTS ──────────────────────────────────────────
$posts = db()->query('
    SELECT p.*, u.username
    FROM posts p
    JOIN users u ON u.id = p.user_id
    ORDER BY p.created_at DESC
')->fetchAll();

// ── EDIT TARGET (query-string ?edit=id) ──────────────────────
$editPost = null;
if (auth() && isset($_GET['edit'])) {
    $st = db()->prepare('SELECT * FROM posts WHERE id = ? AND user_id = ?');
    $st->execute([(int)$_GET['edit'], uid()]);
    $editPost = $st->fetch() ?: null;
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1.0"/>
<title>BlogCMS · Dashboard</title>
<link rel="preconnect" href="https://fonts.googleapis.com"/>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet"/>
<style>
/* ── RESET & BASE ──────────────────────────────────── */
*, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
:root {
  --bg:          #0d0f1a;
  --surface:     #141624;
  --surface2:    #1c1f33;
  --border:      #252840;
  --indigo:      #6366f1;
  --indigo-dark: #4f46e5;
  --indigo-glow: rgba(99,102,241,.18);
  --violet:      #8b5cf6;
  --cyan:        #22d3ee;
  --green:       #10b981;
  --red:         #ef4444;
  --amber:       #f59e0b;
  --text:        #e2e4f0;
  --text-muted:  #6b7280;
  --text-dim:    #9ca3af;
  --mono:        'JetBrains Mono', monospace;
  --sans:        'Inter', system-ui, sans-serif;
  --radius:      10px;
  --radius-lg:   16px;
  --shadow:      0 4px 24px rgba(0,0,0,.4);
}
html { scroll-behavior: smooth; }
body {
  font-family: var(--sans);
  background: var(--bg);
  color: var(--text);
  min-height: 100vh;
  display: flex;
  flex-direction: column;
  line-height: 1.6;
}

/* ── TOPBAR ────────────────────────────────────────── */
header {
  position: sticky; top: 0; z-index: 100;
  background: rgba(13,15,26,.85);
  backdrop-filter: blur(16px);
  border-bottom: 1px solid var(--border);
  padding: 0 2rem;
  display: flex; align-items: center; justify-content: space-between;
  height: 60px;
}
.logo {
  display: flex; align-items: center; gap: 10px;
  font-weight: 700; font-size: 1.1rem; color: var(--text);
  text-decoration: none;
}
.logo-dot {
  width: 28px; height: 28px; border-radius: 8px;
  background: linear-gradient(135deg, var(--indigo), var(--violet));
  display: flex; align-items: center; justify-content: center;
  font-size: .75rem; color: #fff; font-weight: 700;
}
.nav-meta { display: flex; align-items: center; gap: 1rem; font-size: .875rem; }
.badge-user {
  background: var(--surface2); border: 1px solid var(--border);
  border-radius: 99px; padding: 4px 12px;
  color: var(--indigo); font-weight: 500;
}
.btn-sm {
  padding: 6px 14px; border-radius: var(--radius);
  border: 1px solid var(--border); background: var(--surface2);
  color: var(--text-dim); font-size: .8rem; cursor: pointer;
  font-family: var(--sans); transition: all .15s;
}
.btn-sm:hover { border-color: var(--indigo); color: var(--text); }

/* ── LAYOUT ────────────────────────────────────────── */
.shell {
  flex: 1; display: flex;
  max-width: 1340px; width: 100%;
  margin: 0 auto; padding: 2rem 1.5rem;
  gap: 2rem;
}

/* ── SIDEBAR ───────────────────────────────────────── */
aside {
  width: 320px; min-width: 280px;
  display: flex; flex-direction: column; gap: 1.25rem;
}
.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius-lg);
  padding: 1.5rem;
  box-shadow: var(--shadow);
}
.card-title {
  font-size: .7rem; font-weight: 600; letter-spacing: .1em;
  text-transform: uppercase; color: var(--text-muted);
  margin-bottom: 1.1rem;
}

/* ── FORMS ─────────────────────────────────────────── */
.field { margin-bottom: .9rem; }
.field label {
  display: block; font-size: .78rem; font-weight: 500;
  color: var(--text-dim); margin-bottom: .35rem;
}
.field input, .field textarea {
  width: 100%; padding: .6rem .85rem;
  background: var(--surface2); border: 1px solid var(--border);
  border-radius: var(--radius); color: var(--text);
  font-family: var(--sans); font-size: .875rem;
  transition: border-color .15s, box-shadow .15s;
  outline: none;
}
.field input:focus, .field textarea:focus {
  border-color: var(--indigo);
  box-shadow: 0 0 0 3px var(--indigo-glow);
}
.field textarea { resize: vertical; min-height: 90px; }
.btn {
  width: 100%; padding: .65rem;
  background: linear-gradient(135deg, var(--indigo), var(--indigo-dark));
  color: #fff; border: none; border-radius: var(--radius);
  font-size: .875rem; font-weight: 600; cursor: pointer;
  font-family: var(--sans); transition: opacity .15s, transform .1s;
}
.btn:hover { opacity: .9; transform: translateY(-1px); }
.btn:active { transform: translateY(0); }
.btn-danger {
  background: transparent; border: 1px solid var(--red);
  color: var(--red);
}
.btn-danger:hover { background: rgba(239,68,68,.12); opacity: 1; }
.btn-outline {
  background: transparent; border: 1px solid var(--indigo);
  color: var(--indigo);
}
.btn-outline:hover { background: var(--indigo-glow); opacity: 1; }

/* ── ALERTS ────────────────────────────────────────── */
.alert {
  padding: .75rem 1rem; border-radius: var(--radius);
  font-size: .84rem; font-weight: 500; margin-bottom: 1rem;
}
.alert-ok  { background: rgba(16,185,129,.12); border: 1px solid rgba(16,185,129,.3); color: var(--green); }
.alert-err { background: rgba(239,68,68,.12);  border: 1px solid rgba(239,68,68,.3);  color: var(--red); }

/* ── TABS ──────────────────────────────────────────── */
.tabs { display: flex; gap: .5rem; margin-bottom: 1.1rem; }
.tab {
  flex: 1; padding: .5rem;
  background: var(--surface2); border: 1px solid var(--border);
  border-radius: var(--radius); color: var(--text-muted);
  font-size: .8rem; font-weight: 500; cursor: pointer;
  font-family: var(--sans); text-align: center; transition: all .15s;
}
.tab.active, .tab:hover {
  background: var(--indigo-glow); border-color: var(--indigo); color: var(--indigo);
}

/* ── MAIN FEED ─────────────────────────────────────── */
main { flex: 1; display: flex; flex-direction: column; gap: 1.25rem; }
.feed-header {
  display: flex; align-items: center; justify-content: space-between;
  margin-bottom: .25rem;
}
.feed-title { font-size: 1.3rem; font-weight: 700; }
.post-count {
  background: var(--indigo-glow); border: 1px solid var(--indigo);
  color: var(--indigo); border-radius: 99px; padding: 2px 10px;
  font-size: .75rem; font-weight: 600;
}
.empty-state {
  text-align: center; padding: 4rem 2rem;
  color: var(--text-muted); font-size: .95rem;
}
.empty-state .emoji { font-size: 3rem; margin-bottom: 1rem; }

/* ── POST CARD ─────────────────────────────────────── */
.post-card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius-lg);
  overflow: hidden;
  box-shadow: var(--shadow);
  transition: border-color .2s, transform .2s;
}
.post-card:hover {
  border-color: rgba(99,102,241,.35);
  transform: translateY(-2px);
}
.post-body { padding: 1.4rem 1.5rem 1rem; }
.post-meta {
  display: flex; align-items: center; gap: .75rem;
  font-size: .75rem; color: var(--text-muted); margin-bottom: .6rem;
}
.author-chip {
  background: var(--surface2); border: 1px solid var(--border);
  border-radius: 99px; padding: 2px 9px;
  color: var(--cyan); font-weight: 500; font-family: var(--mono); font-size: .7rem;
}
.post-title {
  font-size: 1.08rem; font-weight: 600;
  color: var(--text); line-height: 1.4; margin-bottom: .55rem;
}
.post-content {
  font-size: .875rem; color: var(--text-dim); line-height: 1.7;
  display: -webkit-box; -webkit-line-clamp: 4;
  -webkit-box-orient: vertical; overflow: hidden;
}
.post-footer {
  padding: .85rem 1.5rem;
  background: var(--surface2);
  border-top: 1px solid var(--border);
  display: flex; align-items: center; justify-content: space-between;
}
.post-actions { display: flex; gap: .6rem; }
.action-btn {
  padding: 5px 14px; border-radius: 8px;
  font-size: .78rem; font-weight: 500;
  cursor: pointer; border: 1px solid; font-family: var(--sans);
  transition: all .15s;
}
.edit-btn   { background: var(--indigo-glow); border-color: var(--indigo); color: var(--indigo); }
.delete-btn { background: rgba(239,68,68,.08); border-color: var(--red); color: var(--red); }
.edit-btn:hover   { background: rgba(99,102,241,.28); }
.delete-btn:hover { background: rgba(239,68,68,.2); }
.ts {
  font-family: var(--mono); font-size: .7rem; color: var(--text-muted);
}

/* ── EDIT BANNER ───────────────────────────────────── */
.edit-banner {
  background: linear-gradient(135deg, rgba(99,102,241,.15), rgba(139,92,246,.1));
  border: 1px solid var(--indigo); border-radius: var(--radius-lg);
  padding: 1rem 1.25rem; margin-bottom: .5rem;
  display: flex; align-items: center; gap: .75rem; font-size: .84rem;
}
.edit-pulse {
  width: 8px; height: 8px; border-radius: 50%;
  background: var(--indigo); flex-shrink: 0;
  box-shadow: 0 0 8px var(--indigo);
  animation: pulse 1.5s infinite;
}
@keyframes pulse { 0%,100%{opacity:1} 50%{opacity:.4} }

/* ── STATS PILL ROW ────────────────────────────────── */
.stat-row { display: flex; gap: .75rem; margin-bottom: 1rem; }
.stat-pill {
  flex: 1; background: var(--surface2);
  border: 1px solid var(--border); border-radius: var(--radius);
  padding: .6rem .75rem; text-align: center;
}
.stat-pill .num {
  font-family: var(--mono); font-size: 1.25rem; font-weight: 600;
  color: var(--indigo);
}
.stat-pill .lbl { font-size: .65rem; color: var(--text-muted); margin-top: 1px; }

/* ── DIVIDER ───────────────────────────────────────── */
.divider {
  border: none; border-top: 1px solid var(--border); margin: .75rem 0;
}

/* ── FOOTER ────────────────────────────────────────── */
footer {
  border-top: 1px solid var(--border);
  padding: 1rem 2rem;
  text-align: center; font-size: .75rem; color: var(--text-muted);
  font-family: var(--mono);
}

/* ── FATAL ─────────────────────────────────────────── */
.fatal {
  background: rgba(239,68,68,.1); border: 1px solid var(--red);
  border-radius: var(--radius); padding: 1rem; color: var(--red);
  font-family: var(--mono); font-size: .85rem; margin: 2rem;
}

/* ── RESPONSIVE ────────────────────────────────────── */
@media (max-width: 860px) {
  .shell { flex-direction: column; }
  aside { width: 100%; min-width: unset; }
}
</style>
</head>
<body>

<!-- ── TOP BAR ──────────────────────────────────────────────── -->
<header>
  <a class="logo" href="<?= $_SERVER['PHP_SELF'] ?>">
    <span class="logo-dot">B</span>
    BlogCMS
  </a>
  <nav class="nav-meta">
    <?php if (auth()): ?>
      <span class="badge-user">@<?= uname() ?></span>
      <form method="post" style="display:inline">
        <input type="hidden" name="action" value="logout"/>
        <input type="hidden" name="csrf"   value="<?= csrf() ?>"/>
        <button class="btn-sm" type="submit">Sign out</button>
      </form>
    <?php else: ?>
      <span style="font-size:.8rem;color:var(--text-muted)">Not signed in</span>
    <?php endif; ?>
  </nav>
</header>

<!-- ── MAIN SHELL ────────────────────────────────────────────── -->
<div class="shell">

  <!-- ── SIDEBAR ─────────────────────────────────────────────── -->
  <aside>

    <!-- Alerts -->
    <?php if ($msg):  ?><div class="alert alert-ok"><?= e($msg)   ?></div><?php endif; ?>
    <?php if ($error):?><div class="alert alert-err"><?= e($error) ?></div><?php endif; ?>

    <?php if (!auth()): ?>
    <!-- Auth Card -->
    <div class="card">
      <div class="tabs">
        <button class="tab active" id="tab-login"    onclick="showTab('login')">Sign In</button>
        <button class="tab"        id="tab-register" onclick="showTab('register')">Register</button>
      </div>

      <!-- Login -->
      <form id="form-login" method="post">
        <input type="hidden" name="action" value="login"/>
        <input type="hidden" name="csrf"   value="<?= csrf() ?>"/>
        <div class="field">
          <label>Username</label>
          <input type="text" name="username" autocomplete="username" required/>
        </div>
        <div class="field">
          <label>Password</label>
          <input type="password" name="password" autocomplete="current-password" required/>
        </div>
        <button class="btn" type="submit">Sign In</button>
      </form>

      <!-- Register -->
      <form id="form-register" method="post" style="display:none">
        <input type="hidden" name="action" value="register"/>
        <input type="hidden" name="csrf"   value="<?= csrf() ?>"/>
        <div class="field">
          <label>Username <span style="color:var(--text-muted)">(min 3 chars)</span></label>
          <input type="text" name="username" autocomplete="username" required/>
        </div>
        <div class="field">
          <label>Password <span style="color:var(--text-muted)">(min 6 chars)</span></label>
          <input type="password" name="password" autocomplete="new-password" required/>
        </div>
        <button class="btn" type="submit">Create Account</button>
      </form>
    </div>

    <?php else: ?>

    <!-- Stats -->
    <?php
      $myCount   = db()->prepare('SELECT COUNT(*) FROM posts WHERE user_id = ?');
      $myCount->execute([uid()]);
      $totalCount = count($posts);
    ?>
    <div class="card">
      <p class="card-title">Overview</p>
      <div class="stat-row">
        <div class="stat-pill">
          <div class="num"><?= $totalCount ?></div>
          <div class="lbl">Total Posts</div>
        </div>
        <div class="stat-pill">
          <div class="num"><?= $myCount->fetchColumn() ?></div>
          <div class="lbl">My Posts</div>
        </div>
      </div>
    </div>

    <!-- Create / Edit Post -->
    <div class="card">
      <?php if ($editPost): ?>
        <div class="edit-banner">
          <span class="edit-pulse"></span>
          Editing post #<?= $editPost['id'] ?>
        </div>
        <p class="card-title">Edit Post</p>
        <form method="post">
          <input type="hidden" name="action" value="update_post"/>
          <input type="hidden" name="csrf"   value="<?= csrf() ?>"/>
          <input type="hidden" name="id"     value="<?= $editPost['id'] ?>"/>
          <div class="field">
            <label>Title</label>
            <input type="text" name="title" value="<?= e($editPost['title']) ?>" required/>
          </div>
          <div class="field">
            <label>Content</label>
            <textarea name="content" rows="6" required><?= e($editPost['content']) ?></textarea>
          </div>
          <button class="btn" type="submit">Save Changes</button>
          <hr class="divider"/>
          <a href="<?= $_SERVER['PHP_SELF'] ?>" style="display:block;text-align:center;font-size:.8rem;color:var(--text-muted)">Cancel</a>
        </form>
      <?php else: ?>
        <p class="card-title">New Post</p>
        <form method="post">
          <input type="hidden" name="action" value="create_post"/>
          <input type="hidden" name="csrf"   value="<?= csrf() ?>"/>
          <div class="field">
            <label>Title</label>
            <input type="text" name="title" placeholder="Post title…" required/>
          </div>
          <div class="field">
            <label>Content</label>
            <textarea name="content" rows="6" placeholder="Write something…" required></textarea>
          </div>
          <button class="btn" type="submit">Publish Post</button>
        </form>
      <?php endif; ?>
    </div>

    <?php endif; ?>
  </aside>

  <!-- ── FEED ─────────────────────────────────────────────────── -->
  <main>
    <div class="feed-header">
      <h1 class="feed-title">Posts</h1>
      <span class="post-count"><?= $totalCount ?> total</span>
    </div>

    <?php if (empty($posts)): ?>
      <div class="empty-state">
        <div class="emoji">📝</div>
        <p>No posts yet. Be the first to publish something.</p>
      </div>
    <?php else: ?>
      <?php foreach ($posts as $p): ?>
      <article class="post-card">
        <div class="post-body">
          <div class="post-meta">
            <span class="author-chip">@<?= e($p['username']) ?></span>
            <span><?= date('M j, Y · H:i', strtotime($p['created_at'])) ?></span>
            <span style="margin-left:auto;font-family:var(--mono);font-size:.68rem;color:var(--border)">
              #<?= str_pad($p['id'], 4, '0', STR_PAD_LEFT) ?>
            </span>
          </div>
          <h2 class="post-title"><?= e($p['title']) ?></h2>
          <p class="post-content"><?= e($p['content']) ?></p>
        </div>
        <?php if (auth() && $p['user_id'] === uid()): ?>
        <div class="post-footer">
          <span class="ts"><?= date('D, d M Y', strtotime($p['created_at'])) ?></span>
          <div class="post-actions">
            <a href="?edit=<?= $p['id'] ?>" class="action-btn edit-btn">✏ Edit</a>
            <form method="post" onsubmit="return confirm('Delete this post?')">
              <input type="hidden" name="action" value="delete_post"/>
              <input type="hidden" name="csrf"   value="<?= csrf() ?>"/>
              <input type="hidden" name="id"     value="<?= $p['id'] ?>"/>
              <button class="action-btn delete-btn" type="submit">✕ Delete</button>
            </form>
          </div>
        </div>
        <?php else: ?>
        <div class="post-footer">
          <span class="ts"><?= date('D, d M Y', strtotime($p['created_at'])) ?></span>
        </div>
        <?php endif; ?>
      </article>
      <?php endforeach; ?>
    <?php endif; ?>
  </main>
</div>

<!-- ── FOOTER ────────────────────────────────────────────────── -->
<footer>BlogCMS · PHP <?= PHP_MAJOR_VERSION.'.'.PHP_MINOR_VERSION ?> · MySQL · bcrypt · CSRF protected</footer>

<script>
function showTab(t) {
  document.getElementById('form-login').style.display    = t === 'login'    ? '' : 'none';
  document.getElementById('form-register').style.display = t === 'register' ? '' : 'none';
  document.getElementById('tab-login').classList.toggle('active',    t === 'login');
  document.getElementById('tab-register').classList.toggle('active', t === 'register');
}
<?php if ($error && in_array($action, ['register'])): ?>
showTab('register');
<?php endif; ?>
// Auto-scroll to edit card when editing
<?php if ($editPost): ?>
document.querySelector('.edit-banner')?.scrollIntoView({behavior:'smooth',block:'center'});
<?php endif; ?>
</script>
</body>
</html>
