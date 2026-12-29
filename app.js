const express = require("express");
const session = require("express-session");
const bcrypt = require("bcryptjs");
const crypto = require("node:crypto");
const OTPAuth = require("otpauth");
const QRCode = require("qrcode");
const { DatabaseSync } = require("node:sqlite");
const helmet = require("helmet");

const app = express();
// same simple design on every page
const style = `<style>
  body { font-family: Segoe UI, Arial; background: #e6f4f1; text-align: center; margin-top: 80px; }
  input, button { display: block; width: 260px; margin: 10px auto; padding: 10px; border-radius: 6px; border: 1px solid #aaa; }
  button { background: #0f766e; color: white; border: none; cursor: pointer; }
  a { color: #0f766e; }
</style>`;

app.use((req, res, next) => {
  const send = res.send.bind(res);
  res.send = (html) => send(style + "<h2>SecureLogin</h2>" + html);
  next();
});
app.use(helmet());
app.use(express.urlencoded({ extended: false }));
app.use(session({
  secret: process.env.SESSION_SECRET || crypto.randomBytes(32).toString("hex"),
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: "strict", maxAge: 15 * 60 * 1000 },
}));

const db = new DatabaseSync("users.db");
db.exec("CREATE TABLE IF NOT EXISTS users (username TEXT UNIQUE, password TEXT, secret TEXT)");

// failed attempts for each username
const attempts = new Map();

function isLocked(username) {
  const record = attempts.get(username);
  return Boolean(record) && Date.now() < record.until;
}

function addFailure(username) {
  const record = attempts.get(username) || { count: 0, until: 0 };
  record.count++;
  if (record.count >= 5) {
    record.until = Date.now() + 5 * 60 * 1000;
    record.count = 0;
  }
  attempts.set(username, record);
}

function findUser(username) {
  return db.prepare("SELECT * FROM users WHERE username = ?").get(username);
}

function createTotp(username, secret) {
  return new OTPAuth.TOTP({
    issuer: "SecureLogin",
    label: username,
    secret: OTPAuth.Secret.fromBase32(secret),
  });
}

function loginForm(action) {
  return `
    <form method="POST" action="${action}">
      <input name="username" placeholder="Username">
      <input name="password" type="password" placeholder="Password">
      <button>Submit</button>
    </form>`;
}

app.get("/", (req, res) => {
  res.send('Secure Login App <br><a href="/register">Register</a> <br><a href="/login">Login</a>');
});

app.get("/register", (req, res) => {
  res.send("<h3>Register</h3>" + loginForm("/register"));
});

app.post("/register", async (req, res) => {
  const username = String(req.body.username || "");
  const password = String(req.body.password || "");

  if (!/^[a-zA-Z0-9_]{3,20}$/.test(username)) {
    return res.send("Username: 3-20 letters, numbers or _");
  }
  if (password.length < 8 || Buffer.byteLength(password) > 72) {
    return res.send("Password must be 8 to 72 characters");
  }

  const hash = await bcrypt.hash(password, 12);
  const secret = new OTPAuth.Secret({ size: 20 }).base32;

  try {
    db.prepare("INSERT INTO users VALUES (?, ?, ?)").run(username, hash, secret);
  } catch (error) {
     console.log(error.message);
    return res.send("Username already taken");
  }

  const qr = await QRCode.toDataURL(createTotp(username, secret).toString());
  res.send(`Scan this in Google Authenticator:<br><img src="${qr}"><br><a href="/login">Login</a>`);
});

app.get("/login", (req, res) => {
  res.send("<h3>Login</h3>" + loginForm("/login"));
});

app.post("/login", async (req, res) => {
  const username = String(req.body.username || "");
  const password = String(req.body.password || "");

  if (isLocked(username)) {
    return res.send("Too many attempts. Try again later.");
  }

  const user = findUser(username);
  if (!user || !(await bcrypt.compare(password, user.password))) {
    addFailure(username);
    return res.send("Invalid username or password");
  }

  // password is correct, but the user is not logged in until the code is checked
  req.session.regenerate(() => {
    req.session.pending = user.username;
    res.redirect("/verify");
  });
});

app.get("/verify", (req, res) => {
  if (!req.session.pending) {
    return res.redirect("/login");
  }
  res.send(`
    <form method="POST" action="/verify">
      <input name="code" placeholder="6-digit code">
      <button>Verify</button>
    </form>`);
});

app.post("/verify", (req, res) => {
  const username = req.session.pending;
  if (!username) {
    return res.redirect("/login");
  }
  if (isLocked(username)) {
    return res.send("Too many attempts. Try again later.");
  }

  const user = findUser(username);
  const code = String(req.body.code || "").trim();

  if (createTotp(username, user.secret).validate({ token: code, window: 1 }) === null) {
    addFailure(username);
    return res.send('Wrong code. <a href="/verify">Try again</a>');
  }

  attempts.delete(username);
  req.session.regenerate(() => {
    req.session.user = username;
    res.redirect("/dashboard");
  });
});

app.get("/dashboard", (req, res) => {
  if (!req.session.user) {
    return res.redirect("/login");
  }
  res.send(`Welcome ${req.session.user} <br><a href="/logout">Logout</a>`);
});

app.get("/logout", (req, res) => {
  req.session.destroy(() => res.redirect("/"));
});

app.listen(3000, "127.0.0.1", () => {
  console.log("Server running on http://127.0.0.1:3000");
});