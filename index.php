<?php
/**
 * AXONECT User Satisfaction Form — PHP edition
 *
 *  - Kiosk form (default view)      : index.php
 *  - Live dashboard (admin login)   : index.php#dashboard
 *  - JSON API                       : index.php?api=<action>
 *
 * Storage: SQLite file in ./data (created automatically). Requires PHP 7.4+ with pdo_sqlite.
 */
declare(strict_types=1);

/* ================= configuration ================= */
// Dashboard password. Set the SURVEY_ADMIN_PASSWORD environment variable, or change the fallback below.
define('ADMIN_PASSWORD', getenv('SURVEY_ADMIN_PASSWORD') ?: 'ChangeMe@2026');
define('DATA_DIR', __DIR__ . DIRECTORY_SEPARATOR . 'data');
define('APP_TIMEZONE', 'Asia/Colombo');   // used for CSV dates
define('MAX_LIST', 1000);                 // responses sent to the dashboard

date_default_timezone_set(APP_TIMEZONE);
session_set_cookie_params(['httponly' => true, 'samesite' => 'Lax']);
session_start();

/* ================= helpers ================= */
function db(): PDO
{
    static $pdo = null;
    if ($pdo) return $pdo;
    if (!is_dir(DATA_DIR)) mkdir(DATA_DIR, 0775, true);
    $ht = DATA_DIR . DIRECTORY_SEPARATOR . '.htaccess';
    if (!is_file($ht)) {
        file_put_contents($ht, "<IfModule mod_authz_core.c>\n  Require all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\n  Deny from all\n</IfModule>\n");
    }
    $pdo = new PDO('sqlite:' . DATA_DIR . DIRECTORY_SEPARATOR . 'survey.sqlite', null, null, [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
    ]);
    $pdo->exec('PRAGMA journal_mode=WAL');
    $pdo->exec('PRAGMA busy_timeout=5000');
    $pdo->exec("CREATE TABLE IF NOT EXISTS responses(
        id TEXT PRIMARY KEY, name TEXT NOT NULL, emp_id TEXT NOT NULL, dept TEXT NOT NULL,
        rating INTEGER NOT NULL, remarks TEXT NOT NULL DEFAULT '', loc TEXT NOT NULL, ts INTEGER NOT NULL)");
    $pdo->exec('CREATE INDEX IF NOT EXISTS idx_responses_ts ON responses(ts)');
    $pdo->exec('CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT NOT NULL)');
    return $pdo;
}

function json_out($data, int $code = 200): void
{
    http_response_code($code);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode($data, JSON_UNESCAPED_UNICODE);
    exit;
}

function body(): array
{
    $raw = file_get_contents('php://input', false, null, 0, 65536);
    $d = json_decode($raw ?: '', true);
    return is_array($d) ? $d : [];
}

/** Trim, drop control characters (newlines kept only when allowed) and cut to $max characters. */
function clip($v, int $max, bool $multiline = false): string
{
    $s = is_scalar($v) ? (string)$v : '';
    $s = $multiline ? preg_replace('/[^\P{C}\n]/u', '', $s) : preg_replace('/\p{C}/u', ' ', $s);
    $s = trim((string)$s);
    return function_exists('mb_substr') ? mb_substr($s, 0, $max, 'UTF-8') : substr($s, 0, $max);
}

function is_admin(): bool
{
    return !empty($_SESSION['admin']);
}

function require_admin(bool $write = false): void
{
    if (!is_admin()) json_out(['error' => 'not_signed_in'], 403);
    if ($write && !hash_equals($_SESSION['csrf'] ?? '', $_SERVER['HTTP_X_CSRF'] ?? '')) json_out(['error' => 'bad_token'], 403);
}

function require_method(string $m): void
{
    if ($_SERVER['REQUEST_METHOD'] !== $m) json_out(['error' => 'method_not_allowed'], 405);
}

function get_locations(): array
{
    $v = db()->query("SELECT v FROM settings WHERE k='locations'")->fetchColumn();
    $l = $v ? json_decode($v, true) : [];
    return is_array($l) ? array_values(array_filter($l, 'is_string')) : [];
}

function state(): array
{
    return ['admin' => is_admin(), 'csrf' => is_admin() ? $_SESSION['csrf'] : null, 'locations' => get_locations()];
}

function now_ms(): int
{
    return (int)round(microtime(true) * 1000);
}

/* ================= API ================= */
function handle_api(string $action): void
{
    switch ($action) {
        case 'state':
            json_out(state());

        case 'submit':
            require_method('POST');
            $b = body();
            $id = is_string($b['id'] ?? null) && preg_match('/^[a-z0-9-]{4,40}$/i', $b['id']) ? $b['id'] : bin2hex(random_bytes(8));
            $rec = [
                'id' => $id,
                'name' => clip($b['name'] ?? '', 80),
                'emp_id' => clip($b['empId'] ?? '', 30),
                'dept' => clip($b['dept'] ?? '', 60),
                'rating' => (int)($b['rating'] ?? 0),
                'remarks' => clip($b['remarks'] ?? '', 500, true),
                'loc' => clip($b['loc'] ?? '', 50),
                'ts' => (int)($b['ts'] ?? 0),
            ];
            if ($rec['name'] === '' || $rec['emp_id'] === '' || $rec['dept'] === '' || $rec['loc'] === '' || $rec['rating'] < 1 || $rec['rating'] > 5) {
                json_out(['error' => 'invalid_argument'], 400);
            }
            // Poor (2) and Very Poor (1) ratings must explain why.
            if ($rec['rating'] <= 2 && $rec['remarks'] === '') {
                json_out(['error' => 'remarks_required'], 400);
            }
            // Offline-queued ratings keep their original time; anything implausible gets "now".
            $now = now_ms();
            if ($rec['ts'] < $now - 30 * 86400000 || $rec['ts'] > $now + 300000) $rec['ts'] = $now;
            $st = db()->prepare('INSERT OR IGNORE INTO responses(id,name,emp_id,dept,rating,remarks,loc,ts) VALUES(:id,:name,:emp_id,:dept,:rating,:remarks,:loc,:ts)');
            $st->execute($rec);
            json_out(['ok' => true, 'id' => $id]);

        case 'login':
            require_method('POST');
            $pw = (string)(body()['password'] ?? '');
            if ($pw === '' || !hash_equals(ADMIN_PASSWORD, $pw)) {
                usleep(800000); // slow down guessing
                json_out(['error' => 'wrong_password'], 401);
            }
            session_regenerate_id(true);
            $_SESSION['admin'] = true;
            $_SESSION['csrf'] = bin2hex(random_bytes(16));
            json_out(state());

        case 'logout':
            require_method('POST');
            $_SESSION = [];
            session_destroy();
            json_out(['ok' => true]);

        case 'responses':
            require_admin();
            $pdo = db();
            $rev = $pdo->query('SELECT COUNT(*) || \':\' || IFNULL(MAX(rowid),0) FROM responses')->fetchColumn();
            if (($_GET['rev'] ?? '') === $rev) json_out(['same' => true, 'rev' => $rev]);
            $st = $pdo->prepare('SELECT id,name,emp_id AS empId,dept,rating,remarks,loc,ts FROM responses ORDER BY ts DESC LIMIT :n');
            $st->bindValue(':n', MAX_LIST, PDO::PARAM_INT);
            $st->execute();
            $rows = array_map(function ($r) {
                $r['rating'] = (int)$r['rating'];
                $r['ts'] = (int)$r['ts'];
                return $r;
            }, $st->fetchAll());
            $total = (int)$pdo->query('SELECT COUNT(*) FROM responses')->fetchColumn();
            json_out(['rev' => $rev, 'total' => $total, 'responses' => $rows]);

        case 'locations':
            require_method('POST');
            require_admin(true);
            $in = body()['locations'] ?? [];
            $out = [];
            foreach (is_array($in) ? $in : [] as $l) {
                $l = clip($l, 50);
                if ($l !== '' && !in_array($l, $out, true)) $out[] = $l;
            }
            $out = array_slice($out, 0, 200);
            $st = db()->prepare("INSERT INTO settings(k,v) VALUES('locations',:v) ON CONFLICT(k) DO UPDATE SET v=excluded.v");
            $st->execute([':v' => json_encode($out, JSON_UNESCAPED_UNICODE)]);
            json_out(['locations' => $out]);

        case 'csv':
            require_admin();
            $since = max(0, (int)($_GET['since'] ?? 0));
            $range = preg_replace('/[^a-z0-9]/i', '', (string)($_GET['range'] ?? 'all')) ?: 'all';
            $st = db()->prepare('SELECT * FROM responses WHERE ts >= :s ORDER BY ts DESC');
            $st->bindValue(':s', $since, PDO::PARAM_INT);
            $st->execute();
            $labels = [5 => 'Excellent', 4 => 'Good', 3 => 'Average', 2 => 'Poor', 1 => 'Very Poor'];
            header('Content-Type: text/csv; charset=utf-8');
            header('Content-Disposition: attachment; filename="user-satisfaction-' . $range . '.csv"');
            $fh = fopen('php://output', 'w');
            fwrite($fh, "\xEF\xBB\xBF"); // BOM so Excel reads UTF-8
            fputcsv($fh, ['Date', 'Time', 'Location', 'Employee name', 'Employee ID', 'Department', 'Rating', 'Score', 'Remarks']);
            while ($r = $st->fetch()) {
                $t = (int)floor($r['ts'] / 1000);
                $cells = [date('Y-m-d', $t), date('H:i:s', $t), $r['loc'], $r['name'], $r['emp_id'], $r['dept'], $labels[(int)$r['rating']] ?? '', (int)$r['rating'], $r['remarks']];
                // Neutralise spreadsheet formulas in user-entered text
                $cells = array_map(fn($c) => is_string($c) && preg_match('/^[=+\-@]/', $c) ? "'" . $c : $c, $cells);
                fputcsv($fh, $cells);
            }
            fclose($fh);
            exit;

        default:
            json_out(['error' => 'unknown_action'], 404);
    }
}

if (isset($_GET['api'])) {
    header('Cache-Control: no-store');
    header('X-Content-Type-Options: nosniff');
    try {
        handle_api((string)$_GET['api']);
    } catch (Throwable $e) {
        error_log('[survey] ' . $e->getMessage());
        json_out(['error' => 'server_error'], 500);
    }
    exit;
}

/* ================= page ================= */
try {
    $boot = state();
    $bootOk = true;
} catch (Throwable $e) {
    error_log('[survey] ' . $e->getMessage());
    $boot = ['admin' => false, 'csrf' => null, 'locations' => []];
    $bootOk = false;
}
$boot['ok'] = $bootOk;
$boot['maxList'] = MAX_LIST;
header('Content-Type: text/html; charset=utf-8');
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>AXONECT User Satisfaction Form</title>
<link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&display=swap" rel="stylesheet">
<style>
/* Modern glass kiosk: Axonect blue accent, Plus Jakarta Sans, numbered steps */
:root{color-scheme:dark;--ink:#f3f6fb;--mute:#97a3b6;--line:rgba(255,255,255,.12);--glass:rgba(255,255,255,.06);--accent:#1ea7e4;--accent2:#5b8cff;
--r1:#22b573;--r2:#8cc63f;--r3:#f5b800;--r4:#f2762e;--r5:#e5383b}
*{box-sizing:border-box;min-width:0}
html,body{height:100%}
body{margin:0;background:#000 linear-gradient(135deg,#414345 0%,#152331 50%,#000000 100%) fixed no-repeat;min-height:100vh;color:var(--ink);font:16px/1.5 "Plus Jakarta Sans",system-ui,sans-serif;overflow-x:clip;-webkit-font-smoothing:antialiased}
h1,h2,h3{font-family:"Plus Jakarta Sans",system-ui,sans-serif;margin:0;line-height:1.1;text-wrap:balance}
button,input,select,textarea{font:inherit;color:inherit}
button{cursor:pointer}
:focus-visible{outline:2px solid var(--accent);outline-offset:3px}
.top{display:flex;align-items:center;gap:12px;padding:14px max(4vw,16px);flex-wrap:wrap}
.brand{font:800 18px "Plus Jakarta Sans",sans-serif;margin-right:auto}
.tab{background:transparent;border:1px solid var(--line);border-radius:999px;padding:9px 16px;min-height:44px;color:var(--mute)}
.tab[aria-current=true]{background:var(--ink);color:#0b1520;border-color:var(--ink);font-weight:600}
.pill{display:inline-flex;align-items:center;gap:8px;background:var(--glass);border:1px solid var(--line);border-radius:999px;padding:8px 14px;min-height:44px;font-size:14px;color:var(--mute)}
.pill b{color:var(--ink);font-weight:600}
.dot{width:9px;height:9px;border-radius:50%;background:var(--mute)}
.dot.on{background:var(--r1);box-shadow:0 0 0 4px rgba(34,181,115,.2)}
body::before{content:"";position:fixed;inset:0;z-index:-1;pointer-events:none;background:radial-gradient(40vmax 40vmax at 12% 18%,rgba(30,167,228,.22),transparent 60%),radial-gradient(34vmax 34vmax at 88% 85%,rgba(91,140,255,.18),transparent 60%),radial-gradient(28vmax 28vmax at 80% 12%,rgba(255,255,255,.06),transparent 60%)}
.card{background:linear-gradient(160deg,rgba(255,255,255,.11),rgba(255,255,255,.03));border:1px solid rgba(255,255,255,.14);border-top-color:rgba(255,255,255,.28);border-radius:28px;-webkit-backdrop-filter:blur(24px) saturate(160%);backdrop-filter:blur(24px) saturate(160%);box-shadow:0 40px 100px rgba(0,0,0,.5),inset 0 1px 0 rgba(255,255,255,.12)}
dialog{background:rgba(20,30,45,.7)!important;-webkit-backdrop-filter:blur(24px) saturate(160%);backdrop-filter:blur(24px) saturate(160%)}
/* kiosk */
#kiosk{min-height:100vh;display:grid;justify-items:center;align-content:center;gap:22px;padding:32px max(4vw,16px) 40px}
.logo{display:flex;justify-content:center;background:#fff;border-radius:20px;padding:14px 26px;width:fit-content;max-width:100%;box-shadow:0 18px 50px rgba(0,0,0,.4)}
.logo img{display:block;width:min(260px,60vw);height:auto}
.k{width:min(780px,100%);padding:clamp(24px,4.5vw,48px)}
.khead{text-align:center;margin-bottom:26px}
.eyebrow{display:inline-flex;align-items:center;gap:8px;font-size:12px;font-weight:700;letter-spacing:.14em;text-transform:uppercase;color:#8fd6f5;background:rgba(30,167,228,.12);border:1px solid rgba(30,167,228,.35);padding:6px 14px;border-radius:999px}
.eyebrow::before{content:"";width:7px;height:7px;border-radius:50%;background:var(--accent);box-shadow:0 0 0 4px rgba(30,167,228,.25)}
.ftitle{font-size:clamp(26px,4.2vw,40px);font-weight:800;letter-spacing:-.025em;margin-top:16px}
.ftitle b{background:linear-gradient(90deg,var(--accent),var(--accent2));-webkit-background-clip:text;background-clip:text;color:transparent}
.sub{color:var(--mute);margin:10px 0 0;font-size:16px}
.step{padding:24px 0 6px;border-top:1px solid var(--line)}
.step+.step{margin-top:18px}
.sh{display:flex;align-items:center;gap:12px;margin-bottom:16px}
.num{flex:none;width:30px;height:30px;border-radius:10px;display:grid;place-items:center;background:linear-gradient(135deg,var(--accent),var(--accent2));color:#fff;font-weight:800;font-size:14px;box-shadow:0 6px 16px rgba(30,167,228,.35)}
.sh h2{font-size:17px;font-weight:700;letter-spacing:-.01em}
.sh .opt{margin-left:auto;font-size:12px;color:var(--mute);border:1px solid var(--line);border-radius:999px;padding:3px 10px}
.sh .opt.req{color:#ffb4a6;border-color:rgba(242,118,46,.6);background:rgba(242,118,46,.12);font-weight:600}
textarea.need{border-color:rgba(242,118,46,.7);box-shadow:0 0 0 4px rgba(242,118,46,.15)}
.fields{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:16px}
label{display:block;font-weight:600;font-size:13px;color:var(--mute);margin-bottom:8px}
label i{color:var(--accent);font-style:normal}
.inp{position:relative}
.inp svg{position:absolute;left:16px;top:50%;transform:translateY(-50%);width:20px;height:20px;color:#7d8799;pointer-events:none;transition:color .15s}
.inp input{padding-left:48px}
.inp:focus-within svg{color:var(--accent)}
input,select,textarea{width:100%;min-height:54px;border-radius:14px;border:1px solid var(--line);background:rgba(255,255,255,.05);padding:12px 16px;font-size:17px;transition:border-color .15s,background .15s,box-shadow .15s}
input:hover,textarea:hover{border-color:rgba(255,255,255,.22)}
input:focus,textarea:focus,select:focus{outline:none;border-color:var(--accent);background:rgba(255,255,255,.08);box-shadow:0 0 0 4px rgba(30,167,228,.18)}
textarea{resize:vertical;min-height:110px;line-height:1.5}
input::placeholder,textarea::placeholder{color:#6b7688}
.faces{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:12px}
.face{border:1px solid var(--line);background:rgba(255,255,255,.04);border-radius:20px;padding:16px 6px 12px;display:grid;justify-items:center;gap:10px;min-height:44px;transition:transform .18s,background .18s,border-color .18s,box-shadow .18s}
.face svg{width:min(62px,100%);height:auto;transition:transform .2s,opacity .2s,filter .2s}
.face span{font-size:13px;font-weight:600;color:var(--mute)}
.face:hover{background:rgba(255,255,255,.08);transform:translateY(-2px)}
.face:hover svg{transform:scale(1.06)}
.faces:has([aria-pressed=true]) .face:not([aria-pressed=true]) svg{opacity:.45;filter:grayscale(.6)}
.face[aria-pressed=true]{border-color:var(--c);background:color-mix(in srgb,var(--c) 16%,transparent);box-shadow:0 0 0 3px color-mix(in srgb,var(--c) 28%,transparent),0 14px 32px color-mix(in srgb,var(--c) 22%,transparent);transform:translateY(-3px)}
.face[aria-pressed=true] svg{transform:scale(1.12)}
.face[aria-pressed=true] span{color:var(--ink)}
.go{margin-top:28px;width:100%;min-height:60px;border:0;border-radius:16px;background:linear-gradient(135deg,var(--accent),var(--accent2));color:#fff;font:700 18px "Plus Jakarta Sans",sans-serif;display:flex;align-items:center;justify-content:center;gap:10px;box-shadow:0 14px 34px rgba(30,167,228,.35);transition:transform .15s,box-shadow .15s,background .15s}
.go svg{width:20px;height:20px;transition:transform .15s}
.go:hover:not(:disabled){transform:translateY(-1px);box-shadow:0 18px 40px rgba(30,167,228,.45)}
.go:hover:not(:disabled) svg{transform:translateX(3px)}
.go:disabled{background:rgba(255,255,255,.08);box-shadow:none;color:#7d8799;cursor:not-allowed}
.err{color:#ff9b8a;min-height:22px;margin-top:10px;font-size:14px;text-align:center}
.thanks{text-align:center;padding:48px 20px}
/* starter page */
.start{text-align:center;padding:clamp(36px,6vw,64px) clamp(24px,5vw,56px)}
.start .ftitle{font-size:clamp(30px,5vw,48px)}
.start .sub{font-size:18px;max-width:520px;margin:14px auto 0}
.smile{display:flex;justify-content:center;gap:clamp(6px,2vw,14px);margin:30px 0 6px}
.smile svg{width:clamp(38px,8vw,56px);height:auto;filter:drop-shadow(0 8px 18px rgba(0,0,0,.35));animation:bob 3.2s ease-in-out infinite}
.smile svg:nth-child(2){animation-delay:.15s}.smile svg:nth-child(3){animation-delay:.3s}.smile svg:nth-child(4){animation-delay:.45s}.smile svg:nth-child(5){animation-delay:.6s}
@keyframes bob{0%,100%{transform:translateY(0)}50%{transform:translateY(-6px)}}
.startbtn{margin:30px auto 0;width:min(360px,100%);min-height:72px;font-size:22px;border-radius:20px;animation:pulse 2.4s ease-in-out infinite}
@keyframes pulse{0%,100%{box-shadow:0 14px 34px rgba(30,167,228,.35),0 0 0 0 rgba(30,167,228,.45)}50%{box-shadow:0 14px 34px rgba(30,167,228,.35),0 0 0 14px rgba(30,167,228,0)}}
.startmeta{display:flex;justify-content:center;gap:18px;flex-wrap:wrap;margin-top:22px;font-size:14px;color:var(--mute)}
.startmeta span{display:inline-flex;align-items:center;gap:6px}
.startmeta svg{width:16px;height:16px;color:var(--accent)}
.back{background:none;border:0;color:var(--mute);font-size:14px;padding:8px 4px;min-height:44px;display:inline-flex;align-items:center;gap:6px;margin:-8px 0 8px}
.back:hover{color:var(--ink)}
.back svg{width:16px;height:16px}
.thanks svg{width:110px;height:110px;filter:drop-shadow(0 14px 30px rgba(0,0,0,.4))}
.thanks h1{margin-top:18px;font-size:clamp(30px,4.5vw,42px);font-weight:800;letter-spacing:-.02em}
.thanks .sub{margin-top:8px}
.bar{height:5px;border-radius:5px;background:var(--line);overflow:hidden;margin:28px auto 0;max-width:280px}
.bar i{display:block;height:100%;width:100%;background:linear-gradient(90deg,var(--accent),var(--accent2));transform-origin:left;animation:shrink 5s linear forwards}
@keyframes shrink{to{transform:scaleX(0)}}
/* dashboard */
#dash{padding:8px max(4vw,16px) 48px;max-width:1240px;margin:0 auto}
.dh{display:flex;align-items:end;gap:14px;flex-wrap:wrap;margin:10px 0 20px}
.dh h1{font-size:clamp(30px,4vw,44px);font-weight:800;margin-right:auto}
.seg{display:flex;gap:6px;flex-wrap:wrap}
.kpis{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:14px}
.kpi{padding:18px 20px}
.kpi small{color:var(--mute);font-size:14px}
.kpi b{display:block;font:800 clamp(30px,4vw,44px)/1.1 "Plus Jakarta Sans",sans-serif;margin-top:4px;white-space:nowrap}
.kpi em{font-style:normal;font-size:13px;color:var(--mute)}
.grid2{display:grid;grid-template-columns:minmax(0,1.5fr) minmax(0,1fr);gap:14px;margin-top:14px}
.pane{padding:20px}
.pane h2{font-size:20px;margin-bottom:14px}
.dist{display:flex;height:14px;border-radius:7px;overflow:hidden;background:var(--line)}
.dist i{display:block;height:100%}
.legend{display:flex;gap:14px;flex-wrap:wrap;font-size:13px;color:var(--mute);margin-bottom:14px}
.legend span::before{content:"";display:inline-block;width:10px;height:10px;border-radius:3px;background:var(--c);margin-right:6px}
table{width:100%;border-collapse:collapse;font-size:15px}
th{text-align:left;color:var(--mute);font-weight:500;font-size:13px;padding:6px 8px;border-bottom:1px solid var(--line)}
td{padding:12px 8px;border-bottom:1px solid var(--line);vertical-align:middle}
td.n,th.n{text-align:right;white-space:nowrap}
.feed{list-style:none;margin:0;padding:0;max-height:520px;overflow:auto}
.feed li{display:grid;grid-template-columns:36px minmax(0,1fr) auto;gap:12px;align-items:center;padding:10px 0;border-bottom:1px solid var(--line)}
.feed svg{width:36px;height:36px}
.feed .who{font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.feed .meta{font-size:13px;color:var(--mute)}
.feed time{font-size:13px;color:var(--mute);white-space:nowrap}
.feed li.new{animation:flash 1.6s ease-out}
@keyframes flash{from{background:rgba(242,118,46,.25)}to{background:transparent}}
.empty{color:var(--mute);padding:18px 0}
.feed .rem{font-size:14px;color:var(--ink);opacity:.85;margin-top:2px;overflow-wrap:anywhere}
.recs{margin-top:14px;padding:20px}
.rhead{display:flex;gap:12px;align-items:center;flex-wrap:wrap;margin-bottom:12px}
.rhead h2{margin:0 auto 0 0;font-size:20px}
.rhead input{min-height:46px;font-size:16px;width:min(320px,100%)}
.rtable td.rm{overflow-wrap:anywhere;max-width:340px}
.rtable .fc{display:inline-flex;align-items:center;gap:8px;white-space:nowrap}.rtable .fc svg{width:24px;height:24px}
.more{margin-top:12px}
.scroll{overflow-x:auto}
.tools{display:flex;gap:10px;flex-wrap:wrap;margin-top:14px}
.btn{border:1px solid var(--line);background:rgba(255,255,255,.06);border-radius:12px;padding:10px 16px;min-height:44px}
.btn.pri{background:var(--accent);border-color:var(--accent);color:#fff;font-weight:600}
.locs{display:flex;gap:8px;flex-wrap:wrap;margin:10px 0}
.chip{display:inline-flex;align-items:center;gap:6px;border:1px solid var(--line);border-radius:999px;padding:6px 6px 6px 14px;font-size:14px}
.chip button{border:0;background:rgba(255,255,255,.1);border-radius:50%;width:30px;height:30px}
.addrow{display:flex;gap:8px}
.addrow input{min-height:46px;font-size:16px}
.note{font-size:13px;color:var(--mute);margin-top:10px}
.login{width:min(440px,100%);margin:8vh auto 0;padding:clamp(24px,4vw,36px)}
.login h1{font-size:28px;font-weight:800;margin-bottom:6px}
.login .go{margin-top:16px}
dialog{border:1px solid var(--line);border-radius:20px;background:#0a1430;color:var(--ink);padding:24px;width:min(460px,92vw)}
dialog::backdrop{background:rgba(0,0,0,.6)}
.status{position:fixed;left:50%;bottom:18px;transform:translateX(-50%);background:#0a1430;border:1px solid var(--line);border-radius:12px;padding:10px 16px;font-size:14px;display:none;z-index:9}
.status.show{display:block}
[hidden]{display:none!important}
@media(max-width:900px){.kpis{grid-template-columns:repeat(2,minmax(0,1fr))}.grid2{grid-template-columns:minmax(0,1fr)}}
@media(max-width:600px){.rtable thead{display:none}.rtable tr{display:grid;padding:10px 0;border-bottom:1px solid var(--line)}.rtable td{border:0;padding:3px 0;padding-inline-start:7.5em;text-align:start}.rtable td::before{content:attr(data-l);float:inline-start;width:7em;margin-inline-start:-7.5em;color:var(--mute);font-size:12px}.rtable td.rm{max-width:none}.fields{grid-template-columns:minmax(0,1fr)}.faces{gap:6px}.face{padding:10px 2px;border-radius:14px}.face span{font-size:12px}table{font-size:13px}.hide-s{display:none}}
@media(prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}
</style>
</head>
<body>
<header class="top" hidden>
  <div class="brand">User <span>Satisfaction</span></div>
  <span class="pill" id="locPill" title="Location of this device"><span class="dot" id="liveDot"></span><span>Location:</span> <b id="locName">Not set</b></span>
  <button class="tab" id="tabK" data-v="kiosk">Rate</button>
  <button class="tab" id="tabD" data-v="dashboard">Dashboard</button>
</header>

<main id="kiosk">
  <div class="logo"><img src="logo.png" alt="Axonect, an Axiata company"></div>
  <section class="card k start" id="startCard">
    <span class="eyebrow">Employee Feedback</span>
    <h1 class="ftitle"><b>AXONECT</b> User Satisfaction</h1>
    <p class="sub">How was your experience today? Share quick feedback to help us improve.</p>
    <div class="smile" id="startFaces" aria-hidden="true"></div>
    <button class="go startbtn" id="startBtn" type="button"><span>Start</span><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12h14M13 6l6 6-6 6"/></svg></button>
    <div class="startmeta">
      <span><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg>Under 1 minute</span>
      <span><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9 11l3 3 8-8"/><path d="M20 12v7a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h9"/></svg>3 quick steps</span>
    </div>
  </section>
  <section class="card k" id="formCard" hidden>
    <button class="back" id="backBtn" type="button"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M19 12H5M11 6l-6 6 6 6"/></svg>Back</button>
    <header class="khead">
      <span class="eyebrow">Employee Feedback</span>
      <h1 class="ftitle"><b>AXONECT</b> User Satisfaction Form</h1>
      <p class="sub">Takes less than a minute and helps us improve.</p>
    </header>
    <form id="f" novalidate>
      <div class="step">
        <div class="sh"><span class="num">1</span><h2>Your details</h2></div>
        <div class="fields">
          <div><label for="nm">Name of the Employee <i>*</i></label><div class="inp"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="8" r="4"/><path d="M4 21c0-4 4-6 8-6s8 2 8 6"/></svg><input id="nm" autocomplete="off" maxlength="80" placeholder="e.g. Nimal Perera"></div></div>
          <div><label for="eid">Employee ID <i>*</i></label><div class="inp"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="5" width="18" height="14" rx="3"/><circle cx="9" cy="12" r="2.2"/><path d="M14 10h4M14 14h3"/></svg><input id="eid" autocomplete="off" maxlength="30" placeholder="e.g. EMP-1042"></div></div>
          <div style="grid-column:1/-1"><label for="dep">Department Name <i>*</i></label><div class="inp"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 21V5a2 2 0 0 1 2-2h8a2 2 0 0 1 2 2v16M16 9h2a2 2 0 0 1 2 2v10M3 21h18M8 7h4M8 11h4M8 15h4"/></svg><input id="dep" autocomplete="off" maxlength="60" placeholder="e.g. Finance"></div></div>
        </div>
      </div>
      <div class="step">
        <div class="sh"><span class="num">2</span><h2>Your rating <i style="color:var(--accent);font-style:normal">*</i></h2></div>
        <div class="faces" id="faces" role="group" aria-label="Rating"></div>
      </div>
      <div class="step">
        <div class="sh"><span class="num">3</span><h2><label for="rem" style="all:unset">Remarks</label></h2><span class="opt" id="remTag">Optional</span></div>
        <textarea id="rem" maxlength="500" placeholder="Tell us more about your experience…"></textarea>
      </div>
      <button class="go" id="go" type="submit" disabled><span>Submit feedback</span><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12h14M13 6l6 6-6 6"/></svg></button>
      <div class="err" id="err" role="alert"></div>
    </form>
  </section>
  <section class="card k thanks" id="thanks" hidden>
    <div id="tFace"></div>
    <h1>Thank you!</h1>
    <p class="sub">Your feedback has been recorded.</p>
    <div class="bar"><i></i></div>
  </section>
</main>

<main id="dash" hidden>
  <section class="card login" id="loginPane" hidden>
    <h1>Dashboard sign-in</h1>
    <p class="note" style="margin:0 0 18px">Enter the admin password to view responses and manage locations.</p>
    <form id="loginForm">
      <label for="pw">Password</label>
      <input id="pw" type="password" autocomplete="current-password" required>
      <button class="go" type="submit">Sign in</button>
      <div class="err" id="loginErr" role="alert"></div>
    </form>
  </section>

  <div id="dashBody" hidden>
    <div class="dh">
      <h1 id="dTitle">Live satisfaction</h1>
      <div class="seg" id="range">
        <button class="tab" data-r="today">Today</button>
        <button class="tab" data-r="7">7 days</button>
        <button class="tab" data-r="30">30 days</button>
        <button class="tab" data-r="all">All time</button>
      </div>
      <button class="btn" id="logout">Sign out</button>
    </div>
    <div class="kpis">
      <div class="card kpi"><small>Responses</small><b id="kN">0</b><em id="kNsub">in this period</em></div>
      <div class="card kpi"><small>Satisfaction (CSAT)</small><b id="kC">–</b><em>Excellent + Good share</em></div>
      <div class="card kpi"><small>Average score</small><b id="kA">–</b><em>out of 5</em></div>
      <div class="card kpi"><small>Unhappy</small><b id="kU">0</b><em>Poor or Very Poor</em></div>
    </div>
    <div class="grid2">
      <section class="card pane">
        <h2>By location</h2>
        <div class="legend" id="legend"></div>
        <div class="dist" id="allDist" style="margin-bottom:16px"></div>
        <table>
          <thead><tr><th>Location</th><th class="n">Resp.</th><th class="n">CSAT</th><th class="n hide-s">Avg</th><th style="width:34%">Mix</th></tr></thead>
          <tbody id="locBody"></tbody>
        </table>
        <div class="tools">
          <button class="btn pri" id="csv">Download CSV</button>
          <button class="btn" id="copy">Copy as table</button>
        </div>
        <div id="admin">
          <h2 style="margin-top:26px">Locations</h2>
          <div class="locs" id="locList"></div>
          <form class="addrow" id="addLoc"><input id="newLoc" maxlength="50" placeholder="Add a location, e.g. Colombo HQ"><button class="btn pri">Add</button></form>
          <p class="note">Each tablet picks one of these locations once; it is remembered on that device.</p>
        </div>
      </section>
      <section class="card pane">
        <h2>Live responses</h2>
        <ul class="feed" id="feed"></ul>
      </section>
    </div>
    <section class="card recs" id="recsPane">
      <div class="rhead"><h2>Saved records <span class="meta" id="rCount" style="font-size:14px;color:var(--mute);font-weight:500"></span></h2>
        <input id="rq" type="search" placeholder="Search name, ID, department, location or remarks" aria-label="Search records">
        <select id="rf" aria-label="Filter by rating" style="min-height:46px;font-size:16px;width:auto"><option value="">All ratings</option></select></div>
      <div class="scroll"><table class="rtable">
        <thead><tr><th>Date &amp; time</th><th>Location</th><th>Employee</th><th>Employee ID</th><th>Department</th><th>Rating</th><th>Remarks</th></tr></thead>
        <tbody id="rBody"></tbody></table></div>
      <button class="btn more" id="rMore" hidden>Show more</button>
    </section>
  </div>
  <p class="note" id="dNote"></p>
</main>

<dialog id="locDlg">
  <h2 style="font-size:22px;margin-bottom:6px">Set this tablet's location</h2>
  <p class="note" style="margin:0 0 14px">Ratings from this device will be counted under this location.</p>
  <select id="locSel" aria-label="Location"></select>
  <input id="locFree" maxlength="50" placeholder="Type location name" style="margin-top:10px" hidden>
  <div class="tools" style="justify-content:flex-end"><button class="btn" id="locCancel">Cancel</button><button class="btn pri" id="locSave">Save</button></div>
</dialog>
<div class="status" id="status" role="status"></div>

<script>
{
const BOOT=<?= json_encode($boot, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_UNICODE) ?>;
const R=[
 {v:5,t:"Excellent",c:"var(--r1)",h:"#22b573",m:"M30 60 Q50 80 70 60"},
 {v:4,t:"Good",c:"var(--r2)",h:"#8cc63f",m:"M33 62 Q50 72 67 62"},
 {v:3,t:"Average",c:"var(--r3)",h:"#f5b800",m:"M34 64 L66 64"},
 {v:2,t:"Poor",c:"var(--r4)",h:"#f2762e",m:"M33 68 Q50 58 67 68"},
 {v:1,t:"Very Poor",c:"var(--r5)",h:"#e5383b",m:"M30 72 Q50 52 70 72"}];
const byV=v=>R.find(r=>r.v===v);
const face=r=>`<svg viewBox="0 0 100 100" aria-hidden="true"><circle cx="50" cy="50" r="46" fill="${r.h}"/><circle cx="50" cy="50" r="46" fill="url(#gl)" opacity=".35"/><ellipse cx="36" cy="40" rx="5" ry="6.5" fill="#1a1a2e"/><ellipse cx="64" cy="40" rx="5" ry="6.5" fill="#1a1a2e"/><path d="${r.m}" stroke="#1a1a2e" stroke-width="6" fill="none" stroke-linecap="round"/>${r.v===1?'<path d="M26 28 L42 33 M74 28 L58 33" stroke="#1a1a2e" stroke-width="5" stroke-linecap="round"/>':''}</svg>`;
document.body.insertAdjacentHTML('afterbegin','<svg width="0" height="0" style="position:absolute"><defs><radialGradient id="gl" cx=".35" cy=".3" r=".7"><stop offset="0" stop-color="#fff"/><stop offset="1" stop-color="#fff" stop-opacity="0"/></radialGradient></defs></svg>');
const $=id=>document.getElementById(id);
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const store={get(k){try{return localStorage.getItem(k)}catch(e){return null}},set(k,v){try{localStorage.setItem(k,v)}catch(e){}}};
const toast=(m,ms=3500)=>{const s=$('status');s.textContent=m;s.classList.add('show');clearTimeout(toast.t);toast.t=setTimeout(()=>s.classList.remove('show'),ms)};

/* ---------- server API (index.php?api=...) ---------- */
let csrf=BOOT.csrf||null;
async function api(action,{method='GET',body,params}={}){
  const u=new URL(location.pathname,location.href);u.searchParams.set('api',action);
  if(params)for(const k in params)u.searchParams.set(k,params[k]);
  const headers={};if(body!==undefined)headers['Content-Type']='application/json';if(csrf)headers['X-CSRF']=csrf;
  const r=await fetch(u,{method,headers,body:body===undefined?undefined:JSON.stringify(body),credentials:'same-origin',cache:'no-store'});
  let j=null;try{j=await r.json()}catch(e){}
  if(!r.ok){const e=new Error((j&&j.error)||('HTTP '+r.status));e.code=j&&j.error;e.status=r.status;throw e}
  return j;
}

let isAdmin=!!BOOT.admin,locations=Array.isArray(BOOT.locations)?BOOT.locations:[],responses=[],rev='',range='today',rating=0,busy=false,seen=new Set(),firstFeed=true;
let myLoc=store.get('us_loc')||'';
const queue=(()=>{try{const q=JSON.parse(store.get('us_queue')||'[]');return Array.isArray(q)?q:[]}catch(e){return[]}})();

/* ---------- kiosk ---------- */
$('faces').innerHTML=R.map(r=>`<button type="button" class="face" style="--c:${r.c}" data-v="${r.v}" aria-pressed="false">${face(r)}<span>${r.t}</span></button>`).join('');
const REM_PH=$('rem').placeholder;
const remNeeded=()=>rating>0&&rating<=2;              // Poor or Very Poor
const remMissing=()=>remNeeded()&&!$('rem').value.trim();
const valid=()=>$('nm').value.trim()&&$('eid').value.trim()&&$('dep').value.trim()&&rating&&!remMissing();
const upd=()=>{
  $('go').disabled=!valid()||busy;
  const need=remNeeded(),miss=remMissing();
  $('remTag').textContent=need?'Required':'Optional';$('remTag').classList.toggle('req',need);
  $('rem').required=need;$('rem').setAttribute('aria-required',need);
  $('rem').placeholder=need?'Please tell us what went wrong so we can fix it…':REM_PH;
  $('rem').classList.toggle('need',miss);
  if(miss)$('err').textContent='Please add a remark explaining your '+byV(rating).t+' rating.';
  else if($('err').textContent.startsWith('Please add a remark'))$('err').textContent='';
};
$('faces').addEventListener('click',e=>{const b=e.target.closest('.face');if(!b)return;rating=+b.dataset.v;for(const x of $('faces').children)x.setAttribute('aria-pressed',x===b);$('err').textContent='';upd();if(remMissing())$('rem').focus({preventScroll:false})});
$('nm').addEventListener('input',upd);$('eid').addEventListener('input',upd);$('dep').addEventListener('input',upd);$('rem').addEventListener('input',upd);
function showLoc(){$('locName').textContent=myLoc||'Not set'}
showLoc();

const sendOne=rec=>api('submit',{method:'POST',body:{id:rec.id,...rec.data}});
let flushing=false;
async function flush(){
  if(flushing||!queue.length)return;flushing=true;
  try{
    while(queue.length){
      try{await sendOne(queue[0])}catch(e){if(e.status===400){/* permanently invalid, drop it */}else break}
      queue.shift();store.set('us_queue',JSON.stringify(queue));
    }
  }finally{flushing=false}
}
$('f').addEventListener('submit',async e=>{
  e.preventDefault();
  if(remMissing()){upd();$('rem').focus();return}
  if(!valid()){$('err').textContent='Please fill in your name, employee ID, department and choose a face.';return}
  if(!myLoc){openLoc();$('err').textContent='Please set this tablet\'s location first.';return}
  busy=true;upd();
  const id=Date.now().toString(36)+'-'+Math.random().toString(36).slice(2,8);
  const rec={id,data:{name:$('nm').value.trim().slice(0,80),empId:$('eid').value.trim().slice(0,30),dept:$('dep').value.trim().slice(0,60),rating,remarks:$('rem').value.trim().slice(0,500),loc:myLoc,ts:Date.now()}};
  let ok=false;
  try{await sendOne(rec);ok=true;setLive(true)}catch(err){
    if(err.status===400){busy=false;upd();$('err').textContent='Some details were not accepted. Please check the form and try again.';return}
    setLive(false);
  }
  if(!ok){queue.push(rec);store.set('us_queue',JSON.stringify(queue));toast('Saved on this tablet — it will upload when the connection is back.')}
  thank(rating);busy=false;
});
function thank(v){
  $('tFace').innerHTML=face(byV(v));$('formCard').hidden=true;$('thanks').hidden=false;
  const bar=$('thanks').querySelector('.bar i');bar.style.animation='none';void bar.offsetWidth;bar.style.animation='';
  clearTimeout(thank.t);thank.t=setTimeout(reset,5000);
}
function reset(){$('f').reset();rating=0;for(const x of $('faces').children)x.setAttribute('aria-pressed','false');$('err').textContent='';$('thanks').hidden=true;showStart();upd()}
$('thanks').addEventListener('click',reset);

/* starter page */
$('startFaces').innerHTML=R.slice().reverse().map(face).join('');
const IDLE_MS=120000; // return to the starter page after 2 minutes without input
function showStart(){clearTimeout(idleT);$('formCard').hidden=true;$('startCard').hidden=false}
function startForm(){
  if(!myLoc){pendingStart=true;openLoc();return}
  pendingStart=false;$('startCard').hidden=true;$('formCard').hidden=false;bumpIdle();
  scrollTo({top:0});setTimeout(()=>$('nm').focus(),50);
}
let idleT=0,pendingStart=false;
function bumpIdle(){clearTimeout(idleT);if(!$('formCard').hidden)idleT=setTimeout(()=>{$('f').reset();rating=0;for(const x of $('faces').children)x.setAttribute('aria-pressed','false');$('err').textContent='';upd();showStart()},IDLE_MS)}
$('startBtn').addEventListener('click',startForm);
$('backBtn').addEventListener('click',()=>{$('f').reset();rating=0;for(const x of $('faces').children)x.setAttribute('aria-pressed','false');$('err').textContent='';upd();showStart()});
for(const ev of ['input','click','keydown','touchstart'])$('formCard').addEventListener(ev,bumpIdle,{passive:true});

/* location dialog */
function openLoc(){
  const opts=locations.slice();if(myLoc&&!opts.includes(myLoc))opts.unshift(myLoc);
  $('locSel').innerHTML=opts.map(l=>`<option${l===myLoc?' selected':''}>${esc(l)}</option>`).join('')+'<option value="__new">+ Other location…</option>';
  $('locFree').hidden=opts.length>0;if(!opts.length)$('locSel').value='__new';
  try{$('locDlg').showModal()}catch(e){$('locDlg').setAttribute('open','')}
}
$('locSel').addEventListener('change',()=>{$('locFree').hidden=$('locSel').value!=='__new'});
$('locPill').addEventListener('click',openLoc);$('locPill').style.cursor='pointer';
$('locCancel').addEventListener('click',()=>{pendingStart=false;$('locDlg').close()});
$('locSave').addEventListener('click',()=>{
  const v=$('locSel').value==='__new'?$('locFree').value.trim():$('locSel').value;
  if(!v)return;myLoc=v.slice(0,50);store.set('us_loc',myLoc);showLoc();$('locDlg').close();$('err').textContent='';
  if(pendingStart)startForm();
});

/* ---------- views ---------- */
const onDash=()=>location.hash==='#dashboard';
function view(){
  const d=onDash();
  $('kiosk').hidden=d;$('dash').hidden=!d;
  $('tabK').setAttribute('aria-current',!d);$('tabD').setAttribute('aria-current',d);
  $('loginPane').hidden=!d||isAdmin;$('dashBody').hidden=!d||!isAdmin;
  if(d&&!isAdmin)setTimeout(()=>$('pw').focus(),0);
  if(d&&isAdmin)pollResponses();
}
$('tabK').addEventListener('click',()=>{location.hash='kiosk'});
$('tabD').addEventListener('click',()=>{location.hash='dashboard'});
addEventListener('hashchange',view);

/* ---------- dashboard ---------- */
$('legend').innerHTML=R.map(r=>`<span style="--c:${r.c}">${r.t}</span>`).join('');
const mixHtml=c=>{const n=c.reduce((a,b)=>a+b,0);return n?R.map(r=>`<i style="width:${c[r.v]/n*100}%;background:${r.c}" title="${r.t}: ${c[r.v]}"></i>`).join(''):''};
function stats(list){const c=[0,0,0,0,0,0];let s=0;for(const x of list){c[x.rating]++;s+=x.rating}const n=list.length;
  return{n,c,csat:n?Math.round((c[5]+c[4])/n*100):null,avg:n?(s/n).toFixed(2):null,unhappy:c[1]+c[2]}}
function since(){const d=new Date();if(range==='today'){d.setHours(0,0,0,0);return+d}if(range==='all')return 0;return Date.now()-(+range)*864e5}
function inRange(){const t=since();return responses.filter(r=>r.ts>=t)}
const fmtT=ts=>{const d=new Date(ts),t=new Date();return d.toDateString()===t.toDateString()?d.toLocaleTimeString([], {hour:'2-digit',minute:'2-digit'}):d.toLocaleDateString([], {day:'numeric',month:'short'})+' '+d.toLocaleTimeString([], {hour:'2-digit',minute:'2-digit'})};
function render(){
  for(const b of $('range').children)b.setAttribute('aria-current',b.dataset.r===range);
  const list=inRange(),s=stats(list);
  $('kN').textContent=s.n;$('kC').textContent=s.csat==null?'–':s.csat+'%';$('kA').textContent=s.avg??'–';$('kU').textContent=s.unhappy;
  $('allDist').innerHTML=mixHtml(s.c);
  const names=[...new Set([...locations,...list.map(r=>r.loc)])];
  const rows=names.map(l=>({l,s:stats(list.filter(r=>r.loc===l))})).sort((a,b)=>b.s.n-a.s.n);
  $('locBody').innerHTML=rows.length?rows.map(({l,s})=>`<tr><td>${esc(l)}</td><td class="n">${s.n}</td><td class="n">${s.csat==null?'–':s.csat+'%'}</td><td class="n hide-s">${s.avg??'–'}</td><td><div class="dist">${mixHtml(s.c)}</div></td></tr>`).join(''):`<tr><td colspan="5" class="empty">No locations yet.</td></tr>`;
  const recent=list.slice(0,60);
  $('feed').innerHTML=recent.length?recent.map(r=>{const f=byV(r.rating)||R[2];const isNew=!firstFeed&&!seen.has(r.id);return`<li class="${isNew?'new':''}">${face(f)}<div><div class="who">${esc(r.name)} <span class="meta">· ${esc(r.empId)}</span></div><div class="meta">${f.t} · ${r.dept?esc(r.dept)+' · ':''}${esc(r.loc)}</div>${r.remarks?`<div class="rem">“${esc(r.remarks)}”</div>`:''}</div><time>${fmtT(r.ts)}</time></li>`}).join(''):'<li class="empty" style="display:block">No responses in this period yet. They appear here the moment someone taps Submit.</li>';
  for(const r of responses)seen.add(r.id);if(responses.length)firstFeed=false;
  renderRecs(list);
  $('locList').innerHTML=locations.length?locations.map((l,i)=>`<span class="chip">${esc(l)}<button type="button" data-i="${i}" aria-label="Remove ${esc(l)}">×</button></span>`).join(''):'<span class="note">No locations yet — add your sites below.</span>';
}
/* records */
$('rf').innerHTML+=R.map(r=>`<option value="${r.v}">${r.t}</option>`).join('');
let rLimit=100;
function renderRecs(list){
  const q=$('rq').value.trim().toLowerCase(),fv=+$('rf').value||0;
  const rows=list.filter(r=>(!fv||r.rating===fv)&&(!q||[r.name,r.empId,r.dept,r.loc,r.remarks].join(' ').toLowerCase().includes(q)));
  $('rCount').textContent=`· ${rows.length} record${rows.length===1?'':'s'}`;
  const show=rows.slice(0,rLimit);
  $('rBody').innerHTML=show.length?show.map(r=>{const f=byV(r.rating)||R[2];const d=new Date(r.ts);return`<tr><td data-l="Date & time" class="n" style="text-align:left">${esc(d.toLocaleDateString([], {day:'numeric',month:'short',year:'numeric'}))} ${esc(d.toLocaleTimeString([], {hour:'2-digit',minute:'2-digit'}))}</td><td data-l="Location">${esc(r.loc)}</td><td data-l="Employee">${esc(r.name)}</td><td data-l="Employee ID">${esc(r.empId)}</td><td data-l="Department">${r.dept?esc(r.dept):'<span style="color:var(--mute)">—</span>'}</td><td data-l="Rating"><span class="fc">${face(f)}${f.t}</span></td><td data-l="Remarks" class="rm">${r.remarks?esc(r.remarks):'<span style="color:var(--mute)">—</span>'}</td></tr>`}).join(''):'<tr><td colspan="7" class="empty">No records match.</td></tr>';
  $('rMore').hidden=rows.length<=rLimit;
}
$('rq').addEventListener('input',()=>{rLimit=100;renderRecs(inRange())});
$('rf').addEventListener('change',()=>{rLimit=100;renderRecs(inRange())});
$('rMore').addEventListener('click',()=>{rLimit+=100;renderRecs(inRange())});
$('range').addEventListener('click',e=>{const b=e.target.closest('[data-r]');if(b){range=b.dataset.r;render()}});

function csvText(sep){const head=['Date','Time','Location','Employee name','Employee ID','Department','Rating','Score','Remarks'];
  const q=v=>{v=String(v);return sep===','&&/[",\n]/.test(v)?'"'+v.replace(/"/g,'""')+'"':v.replace(/[\t\n]/g,' ')};
  return[head,...inRange().map(r=>{const d=new Date(r.ts);return[d.toLocaleDateString('en-CA'),d.toLocaleTimeString('en-GB'),r.loc,r.name,r.empId,r.dept,(byV(r.rating)||{}).t,r.rating,r.remarks]})].map(a=>a.map(q).join(sep)).join('\n')}
$('csv').addEventListener('click',()=>{
  // Server-side export: includes every record in the period, not just the latest loaded ones.
  const u=new URL(location.pathname,location.href);u.searchParams.set('api','csv');u.searchParams.set('since',since());u.searchParams.set('range',range);
  location.href=u.toString();
});
$('copy').addEventListener('click',async()=>{try{await navigator.clipboard.writeText(csvText('\t'));toast('Copied — paste into Excel.')}catch(e){toast('Copy was blocked by the browser.')}});

async function saveLocs(next){
  try{const j=await api('locations',{method:'POST',body:{locations:next}});locations=j.locations;render()}
  catch(e){if(e.status===403)return signedOut();toast('Could not save locations.')}
}
$('addLoc').addEventListener('submit',e=>{e.preventDefault();const v=$('newLoc').value.trim().slice(0,50);if(!v||locations.includes(v))return;$('newLoc').value='';saveLocs([...locations,v])});
$('locList').addEventListener('click',e=>{const b=e.target.closest('button[data-i]');if(!b)return;const next=locations.slice();next.splice(+b.dataset.i,1);saveLocs(next)});

/* ---------- sign in / out ---------- */
$('loginForm').addEventListener('submit',async e=>{
  e.preventDefault();$('loginErr').textContent='';
  try{
    const s=await api('login',{method:'POST',body:{password:$('pw').value}});
    $('pw').value='';isAdmin=true;csrf=s.csrf;locations=s.locations||locations;view();
  }catch(err){$('loginErr').textContent=err.status===401?'Incorrect password.':'Could not reach the server.'}
});
$('logout').addEventListener('click',async()=>{try{await api('logout',{method:'POST'})}catch(e){}signedOut()});
function signedOut(){isAdmin=false;csrf=null;responses=[];rev='';seen.clear();firstFeed=true;view()}

/* ---------- live updates (polling) ---------- */
function setLive(on){$('liveDot').classList.toggle('on',on)}
async function pollState(){
  try{
    const s=await api('state');setLive(true);
    const changed=JSON.stringify(s.locations)!==JSON.stringify(locations);locations=s.locations||[];
    if(isAdmin&&!s.admin)signedOut();
    if(changed&&isAdmin)render();
    flush();
  }catch(e){setLive(false)}
}
let polling=false;
async function pollResponses(){
  if(!isAdmin||polling||document.hidden)return;polling=true;
  try{
    const j=await api('responses',{params:{rev}});
    if(!j.same){
      responses=(j.responses||[]).map(x=>({id:String(x.id),name:String(x.name||''),empId:String(x.empId||''),dept:String(x.dept||''),remarks:String(x.remarks||''),rating:Math.min(5,Math.max(1,+x.rating||3)),loc:String(x.loc||'Unknown'),ts:+x.ts||0}));
      rev=j.rev;render();
      $('dNote').textContent=j.total>BOOT.maxList?`Showing the latest ${BOOT.maxList.toLocaleString()} responses (CSV download includes all).`:'';
    }
    setLive(true);
  }catch(e){
    if(e.status===403)signedOut();
    else{setLive(false);$('dNote').textContent='Live updates paused — trying to reconnect…'}
  }finally{polling=false}
}

/* ---------- start ---------- */
if(!BOOT.ok){$('dNote').textContent='The server could not open its database. Check that PHP has pdo_sqlite enabled and the data folder is writable.';toast('Server storage unavailable — ratings will be kept on this tablet.',6000)}
setLive(!!BOOT.ok);
view();render();
if(!myLoc&&!onDash())openLoc();
flush();
setInterval(pollState,30000);
setInterval(()=>{if(onDash())pollResponses()},5000);
addEventListener('online',()=>{flush();pollState()});
document.addEventListener('visibilitychange',()=>{if(!document.hidden&&onDash())pollResponses()});
}
</script>
</body>
</html>
