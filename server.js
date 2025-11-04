/*
 server.js - DropSwift India
 Serves a static frontend template and provides Razorpay-backed endpoints.
*/
require('dotenv').config();
const express = require('express');
const Razorpay = require('razorpay');
const fs = require('fs');
const path = require('path');
const bodyParser = require('body-parser');
const crypto = require('crypto');
const cors = require('cors');

const app = express();
app.use(cors());

// capture raw body for webhook verification
app.use(bodyParser.json({
  verify: function (req, res, buf) {
    req.rawBody = buf;
  }
}));

const DATA_DIR = path.join(__dirname, 'data');
const ORDERS_FILE = path.join(DATA_DIR, 'orders.json');
const PRODUCTS_FILE = path.join(DATA_DIR, 'products.json');
const PUBLIC_DIR = path.join(__dirname, 'public');
const TEMPLATE_FILE = path.join(PUBLIC_DIR, 'index.template.html');

if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR);
if (!fs.existsSync(ORDERS_FILE)) fs.writeFileSync(ORDERS_FILE, '[]', 'utf8');
if (!fs.existsSync(PRODUCTS_FILE)) {
  const sample = [
    {"id":"p001","title":"Wireless Earbuds","collection":"Electronics","price":1499,"description":"Bluetooth earbuds with mic","images":[],"tags":["audio"]},
    {"id":"p002","title":"Yoga Mat Eco","collection":"Fitness","price":799,"description":"Eco-friendly yoga mat","images":[],"tags":["fitness"]},
    {"id":"p003","title":"Minimalist Watch","collection":"Accessories","price":1199,"description":"Elegant watch","images":[],"tags":["fashion"]}
  ];
  fs.writeFileSync(PRODUCTS_FILE, JSON.stringify(sample, null, 2), 'utf8');
}

const RAZORPAY_KEY_ID = process.env.RAZORPAY_KEY_ID || '';
const RAZORPAY_KEY_SECRET = process.env.RAZORPAY_KEY_SECRET || '';
const RAZORPAY_WEBHOOK_SECRET = process.env.RAZORPAY_WEBHOOK_SECRET || '';

const razorpay = new Razorpay({
  key_id: RAZORPAY_KEY_ID,
  key_secret: RAZORPAY_KEY_SECRET
});

// serve static assets
app.use('/assets', express.static(path.join(PUBLIC_DIR, 'assets')));
app.use('/static', express.static(PUBLIC_DIR));

// Serve template with injected key
app.get(['/', '/index.html'], (req, res) => {
  try {
    let html = fs.readFileSync(TEMPLATE_FILE, 'utf8');
    html = html.replace(/@@RAZORPAY_KEY_ID@@/g, RAZORPAY_KEY_ID);
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.send(html);
  } catch (err) {
    console.error('Error reading template', err);
    res.status(500).send('Server error');
  }
});

/* Helpers */
function readJSON(file) { return JSON.parse(fs.readFileSync(file, 'utf8') || '[]'); }
function writeJSON(file, data) { fs.writeFileSync(file, JSON.stringify(data, null, 2), 'utf8'); }

/* API: products */
app.get('/api/products', (req, res) => {
  res.json(readJSON(PRODUCTS_FILE));
});

/* Create Razorpay order and local draft order */
app.post('/api/create-order', async (req, res) => {
  try {
    const { amount, receipt, items, customer, shipping } = req.body;
    if (!amount || amount <= 0) return res.status(400).json({ error: 'Invalid amount' });

    const options = {
      amount: Math.round(amount * 100),
      currency: 'INR',
      receipt: receipt || `rcpt_${Date.now()}`,
      payment_capture: 1
    };

    const order = await razorpay.orders.create(options);

    const orders = readJSON(ORDERS_FILE);
    const local = {
      id: `ORD-${Date.now()}`,
      razorpay_order_id: order.id,
      receipt: options.receipt,
      createdAt: new Date().toISOString(),
      amount: amount,
      currency: 'INR',
      status: 'created',
      items: items || [],
      customer: customer || {},
      shipping: shipping || {}
    };
    orders.push(local);
    writeJSON(ORDERS_FILE, orders);

    res.json({ order_id: order.id, amount: order.amount, currency: order.currency, receipt: options.receipt, local_order_id: local.id });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: err.message || 'Server error' });
  }
});

/* Verify payment */
app.post('/api/verify-payment', (req, res) => {
  try {
    const { razorpay_order_id, razorpay_payment_id, razorpay_signature } = req.body;
    if (!razorpay_order_id || !razorpay_payment_id || !razorpay_signature) {
      return res.status(400).json({ error: 'Missing parameters' });
    }
    const generated_signature = crypto.createHmac('sha256', RAZORPAY_KEY_SECRET)
      .update(`${razorpay_order_id}|${razorpay_payment_id}`)
      .digest('hex');

    if (generated_signature === razorpay_signature) {
      const orders = readJSON(ORDERS_FILE);
      const idx = orders.findIndex(o => o.razorpay_order_id === razorpay_order_id);
      if (idx >= 0) {
        orders[idx].status = 'paid';
        orders[idx].razorpay_payment_id = razorpay_payment_id;
        orders[idx].paidAt = new Date().toISOString();
        writeJSON(ORDERS_FILE, orders);
      }
      return res.json({ status: 'success', message: 'Payment verified', razorpay_payment_id });
    } else {
      return res.status(400).json({ status: 'failure', message: 'Invalid signature' });
    }
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: err.message || 'Server error' });
  }
});

/* Webhook (optional) */
app.post('/webhook', (req, res) => {
  try {
    const signature = req.headers['x-razorpay-signature'];
    const body = req.rawBody;
    if (!RAZORPAY_WEBHOOK_SECRET) {
      console.warn('No webhook secret configured; rejecting webhook');
      return res.status(400).send('Webhook secret not configured');
    }
    const expected = crypto.createHmac('sha256', RAZORPAY_WEBHOOK_SECRET).update(body).digest('hex');
    if (expected !== signature) {
      console.warn('webhook signature mismatch');
      return res.status(400).send('invalid signature');
    }
    const payload = req.body;
    if (payload && payload.event === 'payment.captured') {
      const rPayment = payload.payload.payment.entity;
      const orders = readJSON(ORDERS_FILE);
      const idx = orders.findIndex(o => o.razorpay_order_id === rPayment.order_id);
      if (idx >= 0) {
        orders[idx].status = 'paid';
        orders[idx].razorpay_payment_id = rPayment.id;
        orders[idx].paidAt = new Date().toISOString();
        writeJSON(ORDERS_FILE, orders);
      }
    }
    res.json({ ok: true });
  } catch (err) {
    console.error('webhook error', err);
    res.status(500).send('server error');
  }
});

/* Admin endpoint */
app.get('/api/orders', (req, res) => {
  res.json(readJSON(ORDERS_FILE));
});

app.use(express.static(PUBLIC_DIR));

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`Server listening on port ${PORT}`));
