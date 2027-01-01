// ==========================================
let express = require('express');
const cors = require('cors');
const bcrypt = require('bcrypt');
const { Pool } = require('pg');
require('dotenv').config();
const jwt = require('jsonwebtoken');
//============================================
let app = express();

const pool = new Pool({
    connectionString: process.env.DATABASE_URL
});

app.use(cors());
app.use(express.json());

console.log('DB URL loaded?', !!process.env.DATABASE_URL);
// =============================================
// Routes ======================================
// =============================================
app.post('/signup', async (req, res) => {
    const { username, password } = req.body;
    try {

        const hash = await bcrypt.hash(password, 12);
        const result = await pool.query(
            'INSERT INTO abc_users (username, password) VALUES ($1, $2) RETURNING id, username',
            [username, hash]
        );
        res.status(201).json(result.rows[0]);
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Something went wrong' });
    }
});

app.post('/login', async (req, res) => {
    const { username, password } = req.body;
    try {
         const result = await pool.query(
        "SELECT id, username, password FROM abc_users WHERE username = $1",
        [username],
        );

        if (result.rows.length === 0) { // Here we check the user name put talk about the password to make the user confuse?!
            return res.status(401).json({ error: "Invalid username or password" });
        }

        const user = result.rows[0];
        const valid = await bcrypt.compare(password, user.password); // The second argument is a properity in first object in rows array it is hashed already, this compare method will return boolean, the method will hash the password and it will add salt to it before comparing 

        if (!valid) {
            return res.status(401).json({ error: "Invalid username or password" }); // Here we comare the password and we tell the user about his username Hahahaha 
        }

        const token = jwt.sign(   // JSON web token is waiting 15 min without asking for relogin, sign has three arguments (object, string, object)
            { userId: user.id, username: user.username },
            process.env.JWT_SECRET, 
            { expiresIn: "15m" }
            );

        res.json({ token });

    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Something went wrong' });
    }
});

app.get('/abc_posts', async (req, res) => {
    try {
        const result = await pool.query(
            `SELECT abc_posts.id, abc_posts.title, abc_posts.content, abc_posts.created_at, abc_users.username AS author
       FROM abc_posts JOIN abc_users ON abc_posts.user_id = abc_users.id
       ORDER BY abc_posts.created_at DESC`
        );
        res.json(result.rows);
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Something went wrong' });
    }
});

app.post('/abc_posts', async (req, res) => {
    const { title, content, user_id } = req.body;
    try {
        const result = await pool.query(
            'INSERT INTO abc_posts (title, content, user_id) VALUES ($1, $2, $3) RETURNING *',
            [title, content, user_id]
        );
        res.status(201).json(result.rows[0]);
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Something went wrong' });
    }
});

app.patch('/abc_posts/:id', async (req, res) => {
  const { title, content } = req.body;
  try {
    const result = await pool.query(
      `UPDATE abc_posts SET title = COALESCE($1, title), content = COALESCE($2, content)
       WHERE id = $3 AND user_id = $4 RETURNING *`,
      [title, content, req.params.id, req.user.userId]
    );
    if (result.rows.length === 0) {
      return res.status(404).json({ error: 'Post not found, or not yours to edit' });
    }
    res.json(result.rows[0]);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

app.delete('/abc_posts/:id', async (req, res) => {
  try {
    const result = await pool.query(
      'DELETE FROM abc_posts WHERE id = $1 AND user_id = $2 RETURNING *',
      [req.params.id, req.user.userId]
    );
    if (result.rows.length === 0) {
      return res.status(404).json({ error: 'Post not found, or not yours to delete' });
    }
    res.json({ deleted: result.rows[0] });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

app.use((req, res) => {
    res.status(404).json({ error: 'Route not found' });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
    console.log(`Mini Blog API listening on port ${PORT}`);
});