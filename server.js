
const express = require("express");
const https = require("https");
const dns = require("dns").promises;

const app = express();
app.use(express.static(__dirname));

app.post("/api/scan", async (req, res) => {
  try {
    const { url } = req.body;
    const target = new URL(url);

    if (target.protocol !== "https:") {
      return res.status(400).json({
        error: "শুধু HTTPS ওয়েবসাইট পরীক্ষা করা যাবে"
      });
    }

    const addresses = await dns.lookup(target.hostname);

    const request = https.request({
      hostname: target.hostname,
      port: 443,
      path: "/",
      method: "HEAD",
      timeout: 10000
    }, response => {
      const headers = response.headers;

      res.json({
        website: target.hostname,
        https: true,
        dns: addresses.address,
        securityHeaders: {
          hsts: !!headers["strict-transport-security"],
          contentSecurityPolicy:
            !!headers["content-security-policy"],
          frameOptions:
            !!headers["x-frame-options"],
          contentTypeOptions:
            !!headers["x-content-type-options"]
        }
      });
    });

    request.on("error", () => {
      res.status(502).json({
        error: "Website পরীক্ষা করা যায়নি"
      });
    });

    request.end();

  } catch (error) {
    res.status(400).json({
      error: "Invalid URL অথবা DNS সমস্যা"
    });
  }
});

app.listen(process.env.PORT || 3000);
