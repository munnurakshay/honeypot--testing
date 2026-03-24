const axios = require("axios");

const TARGET = "http://localhost:3001/admin-login"; 
// 👉 replace with ngrok URL if needed

const userAgents = [
  "curl/7.68.0",
  "python-requests/2.28",
  "Mozilla/5.0 (compatible; Googlebot/2.1)",
  "Wget/1.20.3"
];

function randomUA() {
  return userAgents[Math.floor(Math.random() * userAgents.length)];
}

async function attack() {
  try {
    await axios.post(
      TARGET,
      `username=admin&password=123&honeypot=bot`,
      {
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          "User-Agent": randomUA()
        }
      }
    );

    console.log("⚡ Bot request sent");
  } catch (err) {
    console.log("🚫 Blocked or error");
  }
}

// 🔁 Continuous attack simulation
setInterval(attack, 1000); // every 1 second