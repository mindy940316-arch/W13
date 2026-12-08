const {
  getSql,
  ensureTables,
  hashPassword,
  verifyPassword,
  getSessionUser,
  setSessionCookie,
  clearSessionCookie,
} = require('./_db');

module.exports = async function handler(req, res) {
  const action = req.query.action || '';

  if (req.method === 'GET' && action === 'me') {
    const user = getSessionUser(req);
    if (!user) return res.status(200).json({ user: null });
    return res.status(200).json({ user: { id: user.id, username: user.username } });
  }

  if (req.method === 'POST' && action === 'logout') {
    clearSessionCookie(res);
    return res.status(200).json({ ok: true });
  }

  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  try {
    const sql = getSql();
    await ensureTables(sql);

    const { username, password } = req.body || {};
    const cleanUser = typeof username === 'string' ? username.trim() : '';

    if (!cleanUser || !password || typeof password !== 'string') {
      return res.status(400).json({ error: '請輸入帳號與密碼' });
    }

    if (action === 'register') {
      if (cleanUser.length < 2 || password.length < 4) {
        return res.status(400).json({ error: '帳號至少 2 字、密碼至少 4 字' });
      }
      const existing = await sql`SELECT id FROM users WHERE username = ${cleanUser}`;
      if (existing.length > 0) {
        return res.status(409).json({ error: '此帳號已被註冊' });
      }
      const pwHash = hashPassword(password);
      const inserted = await sql`
        INSERT INTO users (username, password_hash)
        VALUES (${cleanUser}, ${pwHash})
        RETURNING id, username
      `;
      setSessionCookie(res, inserted[0]);
      return res.status(201).json({ user: inserted[0] });
    }

    if (action === 'login') {
      const rows = await sql`SELECT id, username, password_hash FROM users WHERE username = ${cleanUser}`;
      if (rows.length === 0 || !verifyPassword(password, rows[0].password_hash)) {
        return res.status(401).json({ error: '帳號或密碼錯誤' });
      }
      const user = { id: rows[0].id, username: rows[0].username };
      setSessionCookie(res, user);
      return res.status(200).json({ user });
    }

    return res.status(400).json({ error: '未知的操作' });
  } catch (err) {
    return res.status(500).json({ error: err.message || '伺服器錯誤' });
  }
};
