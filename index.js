import express from "express";
import crypto from "crypto";
import bodyParser from "body-parser";
import dotenv from "dotenv";
dotenv.config();

const app = express();
const PORT = process.env.PORT || 3000;
const WEBHOOK_SECRET = process.env.WEBHOOK_SECRET;

// WICHTIG: rohen Body puffern (für HMAC)
app.use(
  bodyParser.raw({ type: "*/*" }) // Shopify schickt application/json
);

function verifyShopifyHmac(req) {
  const hmacHeader = req.get("X-Shopify-Hmac-SHA256") || "";
  const digest = crypto
    .createHmac("sha256", WEBHOOK_SECRET)
    .update(req.body, "utf8")
    .digest("base64");
  return crypto.timingSafeEqual(Buffer.from(digest), Buffer.from(hmacHeader));
}

// Beispiel: orders/create
app.post("/webhooks/orders-create", (req, res) => {
  try {
    if (!verifyShopifyHmac(req)) {
      return res.status(401).send("Invalid HMAC");
    }
    // Ab hier ist der Body sicher – jetzt erst parsen
    const payload = JSON.parse(req.body.toString("utf8"));

    // ---- Dein Handling ----
    console.log("orders/create:", {
      id: payload.id,
      name: payload.name,
      total_price: payload.total_price,
      line_items: payload.line_items?.length,
    });

    // IMMER schnell antworten (<=5s)
    res.status(200).send("OK");
  } catch (e) {
    console.error(e);
    res.status(500).send("Error");
  }
});

app.get("/", (_req, res) => res.send("Webhook server running"));

app.listen(PORT, () => {
  console.log(`Listening on http://localhost:${PORT}`);
});
