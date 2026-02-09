const express = require('express');
const bcrypt = require('bcrypt');
const mysql = require('mysql2/promise');
const jwt = require('jsonwebtoken');

const app = express();
app.use(express.json());

// =====================
// MySQL connection pool
// =====================
const db = mysql.createPool({
  host: 'localhost',
  user: 'root',
  password: '',
  database: 'user',
  waitForConnections: true,
  connectionLimit: 10,
  queueLimit: 0
});

// Test database connection
(async () => {
  try {
    const connection = await db.getConnection();
    console.log('✅ Database connected');
    connection.release();
  } catch (err) {
    console.error('❌ Database connection failed:', err.message);
  }
})();

// =====================
// TEST ROUTE
// =====================
app.get('/test', (req, res) => {
  res.send('API is working');
});

// =====================
// REGISTER
// =====================
app.post('/register', async (req, res) => {
  try {
    const { username, password, role, department } = req.body;

    if (!username || !password || !role) {
      return res.status(400).json({
        message: 'username, password, and role are required'
      });
    }

    // Check if user exists
    const [rows] = await db.query(
      'SELECT id FROM users WHERE username = ?',
      [username]
    );

    if (rows.length > 0) {
      return res.status(409).json({
        message: 'Username already exists'
      });
    }

    // Hash password
    const hashedPassword = await bcrypt.hash(password, 10);

    // Insert user
    await db.query(
      'INSERT INTO users (username, password, role, department) VALUES (?, ?, ?, ?)',
      [username, hashedPassword, role, department || null]
    );

    res.status(201).json({
      message: 'User registered successfully'
    });

  } catch (err) {
    console.error('Registration error:', err.message);
    res.status(500).json({
      message: 'Server error',
      error: err.message
    });
  }
});

// =====================
// LOGIN (POST for API)
// =====================
app.post('/login', async (req, res) => {
  try {
    const { username, password } = req.body;

    if (!username || !password) {
      return res.status(400).json({
        message: 'Username and password are required'
      });
    }

    // Find user
    const [rows] = await db.query(
      'SELECT * FROM users WHERE username = ?',
      [username]
    );

    if (rows.length === 0) {
      return res.status(401).json({
        message: 'Invalid username or password'
      });
    }

    const user = rows[0];

    // Compare password
    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) {
      return res.status(401).json({
        message: 'Invalid username or password'
      });
    }

    // Create JWT token
    const token = jwt.sign(
      {
        id: user.id,
        username: user.username,
        role: user.role
      },
      'secret123', // move to .env later
      { expiresIn: '1h' }
    );

    res.status(200).json({
      message: 'Login successful',
      token,
      user: {
        id: user.id,
        username: user.username,
        role: user.role,
        department: user.department
      }
    });

  } catch (err) {
    console.error('Login error:', err.message);
    res.status(500).json({
      message: 'Server error',
      error: err.message
    });
  }
});

// =====================
// LOGIN GET (browser-friendly)
// =====================
app.get('/login', (req, res) => {
  res.send('Login POST route is active. Use Postman to send POST request.');
});

// =====================
// START SERVER
// =====================
app.listen(3000, () => {
  console.log('🚀 Server running on http://localhost:3000');
});
