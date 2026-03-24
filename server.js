const express = require("express");
const path = require("path");
const geoip = require("geoip-lite");

const app = express();

app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(express.static("public"));

const logs = [];
const blockedIPs = {};
const requestCounts = {};

// ⚙️ SETTINGS
const BLOCK_THRESHOLD = 3;

// ✅ WHITELIST (IMPORTANT)
const WHITELIST = ["::1", "127.0.0.1"];

// 🌐 GET REAL IP
function getClientIP(req) {
    return (
        req.headers["x-forwarded-for"]?.split(",")[0].trim() ||
        req.socket.remoteAddress ||
        req.ip
    );
}

// 🧠 BOT DETECTION
function detectBot(req) {
    const ua = (req.headers["user-agent"] || "").toLowerCase();

    if (req.body.honeypot) return "BOT (Honeypot)";
    if (ua.includes("curl") || ua.includes("bot") || ua.includes("python") || ua.includes("wget"))
        return "BOT (UA)";
    if (!req.headers["accept-language"]) return "BOT (Headers)";

    return "HUMAN";
}

// 🚫 BLOCK MIDDLEWARE (UPDATED)
app.use((req, res, next) => {
    const ip = getClientIP(req);

    // ✅ Allow whitelist
    if (WHITELIST.includes(ip)) {
        return next();
    }

    // ✅ Always allow dashboard + APIs
    if (
        req.path === "/dashboard" ||
        req.path === "/logs" ||
        req.path === "/stats" ||
        req.path === "/blocked"
    ) {
        return next();
    }

    // 🚫 Block attackers
    if (blockedIPs[ip]) {
        return res.status(403).send("🚫 You are blocked");
    }

    next();
});

// 🐝 HONEYPOT LOGIN
app.post("/admin-login", (req, res) => {
    const ip = getClientIP(req);
    const type = detectBot(req);

    requestCounts[ip] = (requestCounts[ip] || 0) + 1;

    // 🚫 Auto block only bots
    if (type.startsWith("BOT") && requestCounts[ip] >= BLOCK_THRESHOLD) {
        blockedIPs[ip] = true;
    }

    const geo = geoip.lookup(ip) || {};

    const log = {
        ip,
        city: geo.city || "Unknown",
        country: geo.country || "Unknown",
        time: new Date().toLocaleTimeString(),
        type,
        count: requestCounts[ip]
    };

    logs.push(log);

    console.log("🚨", log);

    res.send("<h2>❌ Invalid Credentials</h2>");
});

// 📊 STATS
app.get("/stats", (req, res) => {
    const humans = logs.filter(l => l.type === "HUMAN").length;
    const bots = logs.filter(l => l.type.startsWith("BOT")).length;

    res.json({
        total: logs.length,
        humans,
        bots,
        blocked: Object.keys(blockedIPs).length
    });
});

// 🧾 LOGS
app.get("/logs", (req, res) => {
    res.json(logs.slice(-20).reverse());
});

// 🚫 BLOCKED IPS
app.get("/blocked", (req, res) => {
    res.json(Object.keys(blockedIPs));
});

// 🌐 ROUTES
app.get("/", (req, res) => {
    res.sendFile(path.join(__dirname, "public/index.html"));
});

app.get("/dashboard", (req, res) => {
    res.sendFile(path.join(__dirname, "public/dashboard.html"));
});

// 🚀 START
app.listen(3001, () => {
    console.log("🐝 Honeypot running at http://localhost:3001");
});