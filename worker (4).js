/**
 * REIGN_OS v4.1 - Cloudflare Workers Backend (D1 Cloud Sync + Role-Based Guard)
 *
 * 必要な環境変数（Cloudflare Workers Settings -> Variables and Secrets）:
 *   - OWNER_PASSCODE : オーナー用合言葉（全権限）
 *   - STAFF_PASSCODE : 運営スタッフ用合言葉（財務・報酬は閲覧のみ / メンバー削除・退団移動・JSON復元は不可）
 * 必要なD1バインディング:
 *   - DB : D1データベース（schema.sql を適用済み）
 * 必要なAssetsバインディング:
 *   - ASSETS : ./public ディレクトリ（public/index.html）
 */

const ALLOWED_KEYS = [
  'members',
  'archivedMembers',
  'activities',
  'applicants',
  'formFields',
  'notes',
  'apexSquads',
  'fnTeams',
  'giveaways',
  'customTourney',
  'finances',
  'sponsors',
  'calendarEvents',
  'academyMissions',
  'promoHistory',
  'payoutChecks',
  'poolBudget',
  'syncUrl',
  'lastSync',
  'lastBackupAt',
  'skillTrees',
  'bizLogs',
  'deletedApplicantKeys',
  'monthlyArchives'
];

// 運営スタッフ（staff）は閲覧のみ（変更不可）の保護対象キー
const OWNER_ONLY_KEYS = new Set([
  'finances',
  'sponsors',
  'bizLogs',
  'poolBudget',
  'payoutChecks',
  'monthlyArchives',
  'archivedMembers'
]);

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store'
    }
  });
}

function timingSafeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const enc = new TextEncoder();
  const ab = enc.encode(a);
  const bb = enc.encode(b);
  if (ab.length !== bb.length) return false;
  let diff = 0;
  for (let i = 0; i < ab.length; i++) {
    diff |= ab[i] ^ bb[i];
  }
  return diff === 0;
}

function authenticate(passcode, env) {
  const code = String(passcode || '').trim();
  if (!code) return null;
  const ownerCode = String(env.OWNER_PASSCODE || '').trim();
  const staffCode = String(env.STAFF_PASSCODE || '').trim();
  if (ownerCode && timingSafeEqual(code, ownerCode)) return 'owner';
  if (staffCode && timingSafeEqual(code, staffCode)) return 'staff';
  return null;
}

async function ensureSchema(db) {
  await db.batch([
    db.prepare(`CREATE TABLE IF NOT EXISTS reign_store (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      updated_by TEXT NOT NULL
    )`),
    db.prepare(`CREATE TABLE IF NOT EXISTS reign_meta (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      version INTEGER NOT NULL DEFAULT 1,
      updated_at TEXT NOT NULL,
      updated_by TEXT NOT NULL
    )`),
    db.prepare(`INSERT OR IGNORE INTO reign_meta (id, version, updated_at, updated_by)
      VALUES (1, 1, datetime('now'), 'system')`)
  ]);
}

async function loadCloudState(db) {
  const metaRow = await db.prepare('SELECT version, updated_at, updated_by FROM reign_meta WHERE id = 1').first();
  const rows = await db.prepare('SELECT key, value FROM reign_store').all();
  const data = {};
  for (const r of (rows.results || [])) {
    try {
      data[r.key] = JSON.parse(r.value);
    } catch (_) {
      data[r.key] = r.value;
    }
  }
  return {
    version: metaRow ? Number(metaRow.version || 1) : 1,
    updatedAt: metaRow?.updated_at || '',
    updatedBy: metaRow?.updated_by || '',
    hasData: (rows.results || []).length > 0,
    data
  };
}

function stableStringify(val) {
  if (val === undefined) return 'null';
  return JSON.stringify(val);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // 1. API Routes
    if (url.pathname.startsWith('/api/')) {
      if (!env.DB) {
        return jsonResponse({ ok: false, error: 'D1データベース(DB)が未接続です。CloudflareのBindings設定を確認してください。' }, 503);
      }

      try {
        // Health check
        if (url.pathname === '/api/health' && request.method === 'GET') {
          return jsonResponse({
            ok: true,
            mode: 'cloud',
            hasDb: true,
            configured: Boolean(env.OWNER_PASSCODE || env.STAFF_PASSCODE)
          });
        }

        // Auth check
        if (url.pathname === '/api/auth' && request.method === 'POST') {
          const body = await request.json().catch(() => ({}));
          const role = authenticate(body.passcode, env);
          if (!role) {
            return jsonResponse({ ok: false, error: '合言葉（パスコード）が正しくありません' }, 401);
          }
          await ensureSchema(env.DB);
          const current = await loadCloudState(env.DB);
          return jsonResponse({
            ok: true,
            role,
            version: current.version,
            hasData: current.hasData,
            updatedAt: current.updatedAt,
            updatedBy: current.updatedBy
          });
        }

        // Authenticated endpoints
        const passcode = request.headers.get('X-Reign-Passcode') || '';
        const role = authenticate(passcode, env);
        if (!role) {
          return jsonResponse({ ok: false, error: '認証エラー：再ログインしてください' }, 401);
        }

        await ensureSchema(env.DB);

        // GET /api/state
        if (url.pathname === '/api/state' && request.method === 'GET') {
          const current = await loadCloudState(env.DB);
          return jsonResponse({
            ok: true,
            role,
            version: current.version,
            hasData: current.hasData,
            updatedAt: current.updatedAt,
            updatedBy: current.updatedBy,
            data: current.data
          });
        }

        // POST /api/save
        if (url.pathname === '/api/save' && request.method === 'POST') {
          const body = await request.json().catch(() => null);
          if (!body || typeof body.data !== 'object' || body.data === null) {
            return jsonResponse({ ok: false, error: '不正な保存データです' }, 400);
          }

          const force = Boolean(body.force);
          if (force && role !== 'owner') {
            return jsonResponse({ ok: false, error: '強制上書き・JSON復元はオーナー権限のみ実行できます' }, 403);
          }

          const current = await loadCloudState(env.DB);
          const clientVersion = Number(body.version || 0);
          if (!force && current.hasData && clientVersion !== current.version) {
            return jsonResponse({
              ok: false,
              code: 'CONFLICT',
              error: '他の運営メンバーが先にデータを更新しました。最新データを読み込んでください。',
              serverVersion: current.version,
              updatedBy: current.updatedBy
            }, 409);
          }

          const incoming = body.data;
          const actor = String(body.updatedBy || (role === 'owner' ? 'OWNER' : 'STAFF')).slice(0, 40);

          // 運営スタッフ権限のサーバー側二重ガード
          if (role === 'staff') {
            // 1. 既存メンバー削除・退団アーカイブ移動のブロック & 給与査定(eval)変更のブロック
            const prevMembers = Array.isArray(current.data.members) ? current.data.members : [];
            const nextMembers = Array.isArray(incoming.members) ? incoming.members : [];
            const nextMap = new Map(nextMembers.map(m => [String(m?.id), m]));

            for (const pm of prevMembers) {
              const nm = nextMap.get(String(pm?.id));
              if (!nm) {
                return jsonResponse({ ok: false, code: 'FORBIDDEN_DELETE', error: 'メンバーの削除・退団移動はオーナー限定です' }, 403);
              }
              if (stableStringify(pm?.eval || {}) !== stableStringify(nm?.eval || {})) {
                return jsonResponse({ ok: false, code: 'FORBIDDEN_EVAL', error: '給与査定・報酬額の変更はオーナー限定です' }, 403);
              }
            }
          }

          const nowIso = new Date().toISOString();
          const stmts = [];
          for (const key of ALLOWED_KEYS) {
            if (!(key in incoming)) continue;
            // スタッフは財務・報酬・月次アーカイブ・退団アーカイブの保護対象キーを書き換え不可
            if (role === 'staff' && OWNER_ONLY_KEYS.has(key)) {
              continue;
            }
            stmts.push(
              env.DB.prepare(
                `INSERT INTO reign_store (key, value, updated_at, updated_by)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(key) DO UPDATE SET
                   value = excluded.value,
                   updated_at = excluded.updated_at,
                   updated_by = excluded.updated_by`
              ).bind(key, stableStringify(incoming[key]), nowIso, actor)
            );
          }

          const nextVersion = current.version + 1;
          stmts.push(
            env.DB.prepare(
              `UPDATE reign_meta SET version = ?1, updated_at = ?2, updated_by = ?3 WHERE id = 1`
            ).bind(nextVersion, nowIso, actor)
          );

          await env.DB.batch(stmts);
          return jsonResponse({
            ok: true,
            role,
            version: nextVersion,
            updatedAt: nowIso,
            updatedBy: actor
          });
        }

        return jsonResponse({ ok: false, error: 'Not Found' }, 404);
      } catch (err) {
        return jsonResponse({ ok: false, error: `Server Error: ${err?.message || 'unknown'}` }, 500);
      }
    }

    // 2. Static Assets (public/index.html)
    if (env.ASSETS) {
      return env.ASSETS.fetch(request);
    }
    return new Response('REIGN_OS Static Assets binding (ASSETS) is not configured.', { status: 500 });
  }
};
