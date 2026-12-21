
const express = require("express");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const path = require("path");

const app = express();

app.use(helmet({
  contentSecurityPolicy: false
}));
app.use(express.json({ limit: "20kb" }));

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL
    ? { rejectUnauthorized: false }
    : false
});

const PORT = process.env.PORT || 3000;
const SECRET = process.env.JWT_SECRET;

if (!SECRET || !process.env.DATABASE_URL) {
  throw new Error("Missing server environment variables");
}

app.use("/api", rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 100
}));

// Database setup
async function setup() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      name TEXT NOT NULL,
      email TEXT UNIQUE NOT NULL,
      password TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'user',
      created_at TIMESTAMP DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS packages (
      id SERIAL PRIMARY KEY,
      name TEXT NOT NULL,
      price NUMERIC(10,2) NOT NULL CHECK(price >= 0),
      active BOOLEAN DEFAULT TRUE
    );

    CREATE TABLE IF NOT EXISTS orders (
      id SERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id),
      package_id INTEGER REFERENCES packages(id),
      player_uid TEXT NOT NULL,
      status TEXT DEFAULT 'pending',
      created_at TIMESTAMP DEFAULT NOW()
    );
  `);

  const count = await pool.query(
    "SELECT COUNT(*) FROM packages"
  );

  if (Number(count.rows[0].count) === 0) {
    await pool.query(`
      INSERT INTO packages (name, price) VALUES
      ('100 Diamonds', 80),
      ('210 Diamonds', 160),
      ('530 Diamonds', 390),
      ('1080 Diamonds', 770)
    `);
  }

  // Create the first admin only from private environment variables.
  if (process.env.ADMIN_EMAIL && process.env.ADMIN_PASSWORD) {
    const email = process.env.ADMIN_EMAIL.toLowerCase();
    const exists = await pool.query(
      "SELECT id FROM users WHERE email = $1",
      [email]
    );

    if (exists.rowCount === 0) {
      const hash = await bcrypt.hash(
        process.env.ADMIN_PASSWORD, 12
      );

      await pool.query(
        `INSERT INTO users(name,email,password,role)
         VALUES($1,$2,$3,'admin')`,
        ["Shop Admin", email, hash]
      );
    }
  }
}

// Authentication
function auth(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ")
    ? header.slice(7)
    : "";

  try {
    if (!token) throw new Error();
    req.user = jwt.verify(token, SECRET);
    next();
  } catch {
    res.status(401).json({ error: "Please login" });
  }
}

function adminOnly(req, res, next) {
  if (req.user.role !== "admin") {
    return res.status(403).json({
      error: "Admin access required"
    });
  }
  next();
}

// Register
app.post("/api/register", async (req, res) => {
  try {
    const { name, email, password } = req.body;

    if (!name || !email || !password ||
        password.length < 10) {
      return res.status(400).json({
        error: "Name, email and password (10+ characters) required"
      });
    }

    const cleanEmail = String(email).trim().toLowerCase();
    const hash = await bcrypt.hash(password, 12);

    const result = await pool.query(
      `INSERT INTO users(name,email,password)
       VALUES($1,$2,$3)
       RETURNING id,name,email,role`,
      [String(name).trim(), cleanEmail, hash]
    );

    res.status(201).json({
      message: "Registration successful",
      user: result.rows[0]
    });
  } catch (error) {
    res.status(400).json({
      error: "Email may already be registered"
    });
  }
});

// Login
app.post("/api/login", async (req, res) => {
  const { email, password } = req.body;

  const result = await pool.query(
    "SELECT * FROM users WHERE email=$1",
    [String(email || "").trim().toLowerCase()]
  );

  const user = result.rows[0];

  if (!user || !await bcrypt.compare(
    password || "", user.password
  )) {
    return res.status(401).json({
      error: "Invalid email or password"
    });
  }

  const token = jwt.sign({
    id: user.id,
    role: user.role
  }, SECRET, { expiresIn: "2h" });

  res.json({
    token,
    user: {
      id: user.id,
      name: user.name,
      email: user.email,
      role: user.role
    }
  });
});

// Get packages
app.get("/api/packages", async (req, res) => {
  const result = await pool.query(
    "SELECT id,name,price FROM packages WHERE active=TRUE ORDER BY price"
  );
  res.json(result.rows);
});

// Create order
app.post("/api/orders", auth, async (req, res) => {
  const { packageId, playerUid } = req.body;

  if (!/^[0-9]{5,20}$/.test(String(playerUid || ""))) {
    return res.status(400).json({
      error: "Invalid Player UID"
    });
  }

  const pkg = await pool.query(
    "SELECT id FROM packages WHERE id=$1 AND active=TRUE",
    [packageId]
  );

  if (!pkg.rowCount) {
    return res.status(404).json({
      error: "Package not found"
    });
  }

  const result = await pool.query(
    `INSERT INTO orders(user_id,package_id,player_uid)
     VALUES($1,$2,$3)
     RETURNING *`,
    [req.user.id, packageId, String(playerUid)]
  );

  res.status(201).json({
    message: "Order created. Awaiting payment verification.",
    order: result.rows[0]
  });
});

// Customer order history
app.get("/api/orders", auth, async (req, res) => {
  const result = await pool.query(`
    SELECT o.id,o.player_uid,o.status,o.created_at,
           p.name AS package,p.price
    FROM orders o
    JOIN packages p ON p.id=o.package_id
    WHERE o.user_id=$1
    ORDER BY o.id DESC
  `, [req.user.id]);

  res.json(result.rows);
});

// Admin: all orders
app.get("/api/admin/orders", auth, adminOnly,
async (req, res) => {
  const result = await pool.query(`
    SELECT o.id,o.player_uid,o.status,o.created_at,
           u.name,u.email,p.name AS package,p.price
    FROM orders o
    JOIN users u ON u.id=o.user_id
    JOIN packages p ON p.id=o.package_id
    ORDER BY o.id DESC
  `);

  res.json(result.rows);
});

// Admin: update order
app.patch("/api/admin/orders/:id", auth, adminOnly,
async (req, res) => {
  const allowed = ["processing", "completed", "cancelled"];
  const { status } = req.body;

  if (!allowed.includes(status)) {
    return res.status(400).json({
      error: "Invalid status"
    });
  }

  const result = await pool.query(
    `UPDATE orders SET status=$1
     WHERE id=$2 RETURNING *`,
    [status, req.params.id]
  );

  if (!result.rowCount) {
    return res.status(404).json({
      error: "Order not found"
    });
  }

  res.json(result.rows[0]);
});

// Admin: package management
app.post("/api/admin/packages", auth, adminOnly,
async (req, res) => {
  const { name, price } = req.body;

  if (!name || !Number.isFinite(Number(price)) ||
      Number(price) < 0) {
    return res.status(400).json({
      error: "Invalid package details"
    });
  }

  const result = await pool.query(
    `INSERT INTO packages(name,price)
     VALUES($1,$2) RETURNING *`,
    [name, price]
  );

  res.status(201).json(result.rows[0]);
});

app.patch("/api/admin/packages/:id", auth, adminOnly,
async (req, res) => {
  const { name, price, active } = req.body;

  const result = await pool.query(
    `UPDATE packages
     SET name=COALESCE($1,name),
         price=COALESCE($2,price),
         active=COALESCE($3,active)
     WHERE id=$4 RETURNING *`,
    [
      name || null,
      price === undefined ? null : price,
      active === undefined ? null : active,
      req.params.id
    ]
  );

  res.json(result.rows[0] || null);
});

// Serve website files
app.use(express.static(path.join(__dirname, "public")));

app.get("/api/health", (req, res) => {
  res.json({ status: "Diamond Shop API running" });
});

app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).json({ error: "Server error" });
});

setup().then(() => {
  app.listen(PORT, "0.0.0.0", () => {
    console.log("Diamond Shop backend running");
  });
}).catch(error => {
  console.error("Database setup failed:", error);
  process.exit(1);
});
