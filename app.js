const express = require('express');
const pool = require('./config/database');
const session = require('express-session');
const bcrypt = require('bcryptjs');

const app = express();
const port = 3000;

app.set('view engine', 'ejs');

app.use(express.static('public'));
app.use(express.urlencoded({ extended: true }));

app.use(
	session({
		secret: process.env.SESSION_SECRET,
		resave: false,
		saveUninitialized: false,
		cookie: {
			secure: false,
			maxAge: 1000 * 60 * 60 * 24,
		},
	})
);

app.use('/', (req, res, next) => {
  res.locals.user = req.session.user || null;
	next();
});

app.get('/', (req, res) => {
  res.render('index');
});

app.get('/auth/register', (req, res) => {
  res.render('auth/register', { error: null, success: null });
});

app.post('/auth/register', async (req, res) => {
  const { name, email, password, confirm_password } = req.body;

  // Validasi 1: semua field harus diisi
  if (!name || !email || !password || !confirm_password) {
    return res.render('auth/register', {
      error: 'Semua field harus diisi.',
      success: null,
    });
  }

  // Validasi 2: password minimal 6 karakter
  if (password.length < 6) {
    return res.render('auth/register', {
      error: 'Password minimal 6 karakter.',
      success: null,
    });
  }

  // Validasi 3: password dan konfirmasi harus sama
  if (password !== confirm_password) {
    return res.render('auth/register', {
      error: 'Password dan konfirmasi password tidak cocok.',
      success: null,
    });
  }

  try {
    // Cek apakah email sudah terdaftar
    const [existing] = await pool.execute(
      'SELECT id FROM users WHERE email = ?',
      [email]
    );

    if (existing.length > 0) {
      return res.render('auth/register', {
        error: 'Email sudah terdaftar.',
        success: null,
      });
    }

    // Hash password
    const hashedPassword = await bcrypt.hash(password, 10);

    // Simpan ke database
    await pool.execute(
      'INSERT INTO users (name, email, password) VALUES (?, ?, ?)',
      [name, email, hashedPassword]
    );

    // Tampilkan pesan sukses
    res.render('auth/register', {
      error: null,
      success: 'Akun berhasil dibuat! Silakan login.',
    });
  } catch (err) {
    console.error(err);
    res.render('auth/register', {
      error: 'Terjadi kesalahan server. Silakan coba lagi.',
      success: null,
    });
  }
});

app.get('/auth/login', (req, res) => {
  res.render('auth/login', { error: null });
});

app.post('/auth/login', async (req, res) => {
  const { email, password } = req.body;

  const [users] = await pool.execute(
    'SELECT id, name, password FROM users WHERE email = ?',
    [email]
  );

  if (users.length === 0) {
    return res.status(401).render('login', {
      error: 'Email atau password salah.',
    });
  }

  const isPasswordValid = await bcrypt.compare(password, users[0].password);

  if (!isPasswordValid) {
    return res.status(401).render('login', {
      error: 'Email atau password salah.',
    });
  }

  req.session.user = {
    id: users[0].id,
    name: users[0].name,
  };

  res.redirect('/');
});

app.post('/logout', (req, res) => {
  req.session.destroy(() => {
    res.redirect('/');
  });
});

app.listen(port, () => {
  console.log(`Server berjalan di http://localhost:${port}`);
});