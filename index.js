import express from 'express';
import cors from 'cors';
import dotenv from 'dotenv';
import mongoose from 'mongoose';
import crypto from 'crypto';
import Stripe from 'stripe';

dotenv.config();

const app = express();
const port = process.env.PORT || 5000;
const clientUrl = process.env.CLIENT_URL || 'http://localhost:3000';

app.use(cors({
  origin: [clientUrl],
  credentials: true,
}));
app.use(express.json());

/* ============================================================
   Equipment model
   ============================================================ */

// Same lists as the client form (types/dashboard.ts)
const CATEGORIES = ['Construction', 'Photography', 'Vehicles & Transportation', 'Agriculture', 'Electronics', 'Event'];
const CONDITIONS = ['New', 'Like New', 'Good', 'Fair'];
const RENTAL_TYPES = ['Daily', 'Weekly', 'Monthly'];
const STATUSES = ['Pending', 'Approved', 'Rejected'];

const equipmentSchema = new mongoose.Schema(
  {
    name: { type: String, required: [true, 'Name is required'], trim: true, minlength: [3, 'Name must be at least 3 characters'], maxlength: 80 },
    description: { type: String, required: [true, 'Description is required'], trim: true, minlength: [20, 'Description must be at least 20 characters'], maxlength: 1500 },
    category: { type: String, required: [true, 'Category is required'], enum: { values: CATEGORIES, message: 'Choose a valid category' } },
    location: { type: String, required: [true, 'Location is required'], trim: true, maxlength: 80 },
    price: { type: Number, required: [true, 'Price is required'], min: [0.01, 'Price must be more than 0'], max: 1000000 },
    rentalType: { type: String, required: [true, 'Rental type is required'], enum: { values: RENTAL_TYPES, message: 'Choose a valid rental type' } },
    quantity: {
      type: Number,
      required: [true, 'Quantity is required'],
      min: [1, 'Quantity must be at least 1'],
      max: 1000,
      validate: { validator: Number.isInteger, message: 'Quantity must be a whole number' },
    },
    condition: { type: String, required: [true, 'Condition is required'], enum: { values: CONDITIONS, message: 'Choose a valid condition' } },
    brand: { type: String, required: [true, 'Brand is required'], trim: true, maxlength: 60 },
    model: { type: String, required: [true, 'Model is required'], trim: true, maxlength: 60 },
    image: { type: String, required: [true, 'Image is required'], match: [/^https?:\/\/\S+$/, 'Image must be a valid link'] },
    terms: { type: String, required: [true, 'Terms are required'], trim: true, minlength: [10, 'Terms must be at least 10 characters'], maxlength: 1500 },
    status: { type: String, enum: STATUSES, default: 'Pending' },
    owner: {
      id: { type: String, required: true },
      name: { type: String, required: true },
      email: { type: String, required: true },
      image: { type: String, default: '' },
    },
  },
  // createdAt / updatedAt are added automatically
  { timestamps: true, collection: 'equipment' }
);

const Equipment = mongoose.model('Equipment', equipmentSchema);

/* ============================================================
   Favorite model
   ============================================================ */

// One row per saved item. Equipment details are read live from the equipment
// collection, so a favorite always shows the current name/price.
const favoriteSchema = new mongoose.Schema(
  {
    customerId: { type: String, required: true },
    equipmentId: { type: mongoose.Schema.Types.ObjectId, ref: 'Equipment', required: true },
  },
  { timestamps: { createdAt: true, updatedAt: false }, collection: 'favorites' }
);

// The same customer can save the same item only once
favoriteSchema.index({ customerId: 1, equipmentId: 1 }, { unique: true });
// "My favorites" list, newest first
favoriteSchema.index({ customerId: 1, createdAt: -1 });

const Favorite = mongoose.model('Favorite', favoriteSchema);

/* ============================================================
   Auth middlewares
   ============================================================ */

let cachedKeys = [];

// The client (BetterAuth) signs a short-lived JWT and publishes its public keys here
const JWKS_URL = `${clientUrl}/api/auth/jwks`;

// Find the public key that signed the token (reload the list once if it is new)
const getPublicKey = async (kid) => {
  let jwk = cachedKeys.find((key) => key.kid === kid);

  if (!jwk) {
    const res = await fetch(JWKS_URL);
    if (!res.ok) throw new Error('could not load auth keys');
    cachedKeys = (await res.json()).keys || [];
    jwk = cachedKeys.find((key) => key.kid === kid);
  }

  if (!jwk) throw new Error('unknown token key');
  return crypto.createPublicKey({ key: jwk, format: 'jwk' });
};

const decodePart = (part) => JSON.parse(Buffer.from(part, 'base64url').toString());

// Checks "Authorization: Bearer <token>" and puts { id, email, name, role } on req.user
const verifyToken = async (req, res, next) => {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) {
    return res.status(401).json({ message: 'Unauthorized: please log in' });
  }

  try {
    const [headerPart, payloadPart, signaturePart] = token.split('.');
    const header = decodePart(headerPart);
    if (header.alg !== 'EdDSA') throw new Error('unsupported token');

    const publicKey = await getPublicKey(header.kid);
    const isValid = crypto.verify(
      null,
      Buffer.from(`${headerPart}.${payloadPart}`),
      publicKey,
      Buffer.from(signaturePart, 'base64url')
    );
    if (!isValid) throw new Error('invalid token');

    const payload = decodePart(payloadPart);
    if (!payload.exp || payload.exp * 1000 < Date.now()) throw new Error('token expired');

    req.user = payload;
    next();
  } catch {
    res.status(401).json({ message: 'Unauthorized: invalid or expired token, please log in again' });
  }
};

// Use after verifyToken
const verifyOwner = (req, res, next) => {
  if (req.user?.role !== 'owner') {
    return res.status(403).json({ message: 'Forbidden: only owners can do this' });
  }
  next();
};

// Use after verifyToken. Renters are "customer" accounts.
const verifyRenter = (req, res, next) => {
  if (req.user?.role !== 'customer') {
    return res.status(403).json({ message: 'Forbidden: only customer accounts can do this' });
  }
  next();
};

// Reads the role from the database, so a demoted admin loses access right away
// even if their token still says "admin".
const isAdminUser = async (userId) => {
  if (!mongoose.isObjectIdOrHexString(userId)) return false;
  const user = await mongoose.connection.db
    .collection('user')
    .findOne({ _id: new mongoose.Types.ObjectId(userId) }, { projection: { role: 1 } });
  return user?.role === 'admin';
};

// Use after verifyToken
const verifyAdmin = async (req, res, next) => {
  try {
    if (!(await isAdminUser(req.user?.id))) {
      return res.status(403).json({ message: 'Forbidden: only admins can do this' });
    }
    next();
  } catch (error) {
    console.error('Admin check failed:', error.message);
    res.status(500).json({ message: 'Could not check your access. Please try again.' });
  }
};

/* ============================================================
   Helpers
   ============================================================ */

// Fields an owner is allowed to send. status and owner are never taken from the body.
const EDITABLE_FIELDS = ['name', 'description', 'category', 'location', 'price', 'rentalType', 'quantity', 'condition', 'brand', 'model', 'image', 'terms'];

const pickEquipmentFields = (body = {}) => {
  const data = {};
  EDITABLE_FIELDS.forEach((field) => {
    if (body[field] !== undefined) data[field] = body[field];
  });
  return data;
};

// First readable message from a mongoose validation error
const getValidationMessage = (error) => Object.values(error.errors)[0]?.message || 'Please check the form';

// Public listing: only what a card needs (no owner email, terms etc.)
const PUBLIC_CARD_FIELDS = 'name category image price rentalType location quantity createdAt';
const PUBLIC_SORTS = {
  newest: { createdAt: -1 },
  price_asc: { price: 1, createdAt: -1 },
  price_desc: { price: -1, createdAt: -1 },
};
const DEFAULT_LIMIT = 9;
const MAX_LIMIT = 50;

// Text from the URL is used inside a regex, so escape characters like ( . *
const escapeRegex = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

const toPositiveInt = (value, fallback) => {
  const number = Number.parseInt(value, 10);
  return Number.isInteger(number) && number > 0 ? number : fallback;
};

// Turns ?search=&location=&category=... into a mongo filter.
// Returns { error } for values that are clearly wrong, so the client gets a 400.
const buildPublicFilter = (query) => {
  const filter = { status: 'Approved' };
  const search = typeof query.search === 'string' ? query.search.trim() : '';
  const location = typeof query.location === 'string' ? query.location.trim() : '';

  if (search) {
    const pattern = new RegExp(escapeRegex(search.slice(0, 80)), 'i');
    filter.$or = [{ name: pattern }, { location: pattern }];
  }
  if (location) filter.location = new RegExp(escapeRegex(location.slice(0, 80)), 'i');

  if (query.category) {
    if (!CATEGORIES.includes(query.category)) return { error: 'Choose a valid category' };
    filter.category = query.category;
  }
  if (query.rentalType) {
    if (!RENTAL_TYPES.includes(query.rentalType)) return { error: 'Choose a valid rental type' };
    filter.rentalType = query.rentalType;
  }

  const minPrice = query.minPrice ? Number(query.minPrice) : undefined;
  const maxPrice = query.maxPrice ? Number(query.maxPrice) : undefined;
  if ([minPrice, maxPrice].some((price) => price !== undefined && (!Number.isFinite(price) || price < 0))) {
    return { error: 'Price must be a positive number' };
  }
  if (minPrice !== undefined && maxPrice !== undefined && minPrice > maxPrice) {
    return { error: 'Min price cannot be more than max price' };
  }
  if (minPrice !== undefined || maxPrice !== undefined) {
    filter.price = {};
    if (minPrice !== undefined) filter.price.$gte = minPrice;
    if (maxPrice !== undefined) filter.price.$lte = maxPrice;
  }

  if (query.available === 'true') filter.quantity = { $gt: 0 };

  return { filter };
};

// Details page: everything the renter needs, plus status for the owner/admin banner
const DETAIL_FIELDS = 'name description category price rentalType location quantity image terms condition brand model status owner.name owner.email owner.image createdAt';

/* ---------- Booking helpers ---------- */

const DAY_MS = 24 * 60 * 60 * 1000;
const MAX_RENTAL_DAYS = 365;
const DATE_PATTERN = /^\d{4}-\d{2}-\d{2}$/;

// "2026-12-10" -> Date at 00:00 UTC, or null if it is not a real date
const parseDay = (value) => {
  if (typeof value !== 'string' || !DATE_PATTERN.test(value)) return null;
  const date = new Date(`${value}T00:00:00.000Z`);
  return Number.isNaN(date.getTime()) || date.toISOString().slice(0, 10) !== value ? null : date;
};

// Same rule as the client: whole days between the dates, at least 1
const countRentalDays = (start, end) => Math.max(1, Math.ceil((end - start) / DAY_MS));

// Daily = days, Weekly = started weeks, Monthly = started 30-day months
const countRentalUnits = (rentalType, days) => {
  if (rentalType === 'Weekly') return Math.ceil(days / 7);
  if (rentalType === 'Monthly') return Math.ceil(days / 30);
  return days;
};

// Checks the booking form body. Returns { error } or the parsed values.
const parseBookingRequest = (body = {}) => {
  const { equipmentId, quantity } = body;
  if (!mongoose.isObjectIdOrHexString(equipmentId)) return { error: 'Invalid equipment id' };

  const start = parseDay(body.startDate);
  const end = parseDay(body.endDate);
  if (!start || !end) return { error: 'Choose valid start and end dates' };

  // One day of slack so a renter in a timezone ahead of UTC can still pick "today"
  const yesterday = new Date(`${new Date().toISOString().slice(0, 10)}T00:00:00.000Z`).getTime() - DAY_MS;
  if (start.getTime() < yesterday) return { error: 'Start date cannot be in the past' };
  if (end < start) return { error: 'End date cannot be before the start date' };
  if (countRentalDays(start, end) > MAX_RENTAL_DAYS) return { error: 'A rental can be at most 365 days' };

  if (!Number.isInteger(quantity) || quantity < 1) return { error: 'Quantity must be a whole number of at least 1' };

  return { equipmentId, start, end, quantity };
};

// Units already taken in the date range by paid or confirmed bookings.
// The bookings collection may not exist yet: then nothing is booked.
const countBookedUnits = async (equipmentId, start, end) => {
  const [result] = await mongoose.connection.db
    .collection('bookings')
    .aggregate([
      {
        $match: {
          'equipment._id': { $in: [equipmentId, new mongoose.Types.ObjectId(equipmentId)] },
          bookingStatus: { $ne: 'Cancelled' },
          $or: [{ paymentStatus: 'Paid' }, { bookingStatus: 'Confirmed' }],
          // Overlaps when it starts before our end and ends after our start
          startDate: { $lte: end },
          endDate: { $gte: start },
        },
      },
      { $group: { _id: null, booked: { $sum: '$quantity' } } },
    ])
    .toArray();

  return result?.booked || 0;
};

/* ---------- Payment helpers ---------- */

// Created on first use, so the server still starts if the key is missing
let stripeClient = null;
const getStripe = () => {
  if (!process.env.STRIPE_SECRET_KEY) throw new Error('STRIPE_SECRET_KEY is missing');
  stripeClient ??= new Stripe(process.env.STRIPE_SECRET_KEY);
  return stripeClient;
};

const bookingsCollection = () => mongoose.connection.db.collection('bookings');
const paymentsCollection = () => mongoose.connection.db.collection('payments');

// One booking and one payment per Stripe Checkout session, so refreshing the
// success page (or two requests at once) can never save the same payment twice
// The other two make the "my rentals" / "owner rentals" lists fast.
const createPaymentIndexes = () =>
  Promise.all([
    bookingsCollection().createIndex({ stripeSessionId: 1 }, { unique: true, sparse: true }),
    paymentsCollection().createIndex({ stripeSessionId: 1 }, { unique: true }),
    bookingsCollection().createIndex({ 'customer.id': 1, createdAt: -1 }),
    bookingsCollection().createIndex({ 'owner.id': 1, createdAt: -1 }),
  ]);

// Rental tables show the newest bookings; this cap keeps one request small
const MAX_BOOKINGS_LIST = 500;

// Newest first, without internal ids. filter = {} lists every booking (admin).
const listBookings = async (filter) => {
  const bookings = await bookingsCollection()
    .find(filter)
    .sort({ createdAt: -1 })
    .limit(MAX_BOOKINGS_LIST)
    .toArray();
  return bookings.map(toPublicBooking);
};

const isDuplicateKeyError = (error) => error?.code === 11000;
const STRIPE_SESSION_PATTERN = /^cs_[A-Za-z0-9_]+$/;

// What the client gets back: internal user ids stay on the server
const toPublicBooking = ({ customer: { id: customerId, ...customer }, owner: { id: ownerId, ...owner }, ...booking }) => ({
  ...booking,
  customer,
  owner,
});

// Builds the booking from the paid Checkout session. The form values were put in
// the session metadata by the client's /api/checkout_sessions route.
const buildBooking = async (session, user) => {
  const meta = session.metadata || {};
  const start = parseDay(meta.startDate);
  const end = parseDay(meta.endDate);
  const quantity = Number.parseInt(meta.quantity, 10);
  if (!mongoose.isObjectIdOrHexString(meta.equipmentId) || !start || !end || !(quantity > 0)) {
    return { error: 'Payment details are incomplete', status: 400 };
  }

  const equipment = await Equipment.findById(meta.equipmentId).select('name image category owner').lean();
  if (!equipment) {
    return { error: 'This equipment no longer exists. Please contact us with your payment reference.', status: 404 };
  }

  const account = mongoose.isObjectIdOrHexString(user.id)
    ? await mongoose.connection.db
        .collection('user')
        .findOne({ _id: new mongoose.Types.ObjectId(user.id) }, { projection: { image: 1 } })
    : null;

  const now = new Date();
  return {
    booking: {
      equipment: { _id: equipment._id, name: equipment.name, image: equipment.image, category: equipment.category },
      customer: { id: user.id, name: user.name, email: user.email, image: account?.image || '', phone: meta.phone || '' },
      owner: { ...equipment.owner },
      startDate: start,
      endDate: end,
      quantity,
      // What Stripe actually charged, in taka (Stripe counts in poisha)
      totalAmount: session.amount_total / 100,
      deliveryAddress: meta.address || '',
      notes: meta.notes || '',
      paymentStatus: 'Paid',
      bookingStatus: 'Confirmed',
      stripeSessionId: session.id,
      createdAt: now,
      updatedAt: now,
    },
  };
};

// Saves the transaction in the payments collection (once per session)
const savePayment = (session, booking) =>
  paymentsCollection().updateOne(
    { stripeSessionId: session.id },
    {
      $setOnInsert: {
        bookingId: booking._id,
        stripeSessionId: session.id,
        paymentIntentId: typeof session.payment_intent === 'string' ? session.payment_intent : session.payment_intent?.id ?? null,
        amount: booking.totalAmount,
        currency: session.currency,
        status: 'Paid',
        equipmentId: booking.equipment._id,
        customer: { id: booking.customer.id, name: booking.customer.name, email: booking.customer.email },
        owner: { id: booking.owner.id, name: booking.owner.name, email: booking.owner.email },
        createdAt: new Date(),
      },
    },
    { upsert: true }
  );

/* ============================================================
   Routes
   ============================================================ */

app.get('/', (req, res) => {
  res.send('Rentora server is running');
});

// GET /equipment -> public All Equipment page (approved items only)
// ?search&location&category&rentalType&minPrice&maxPrice&available=true&sort=newest|price_asc|price_desc&page&limit
app.get('/equipment', async (req, res) => {
  const { filter, error } = buildPublicFilter(req.query);
  if (error) return res.status(400).json({ message: error });

  const sort = Object.hasOwn(PUBLIC_SORTS, req.query.sort) ? PUBLIC_SORTS[req.query.sort] : PUBLIC_SORTS.newest;
  const limit = Math.min(toPositiveInt(req.query.limit, DEFAULT_LIMIT), MAX_LIMIT);
  const page = toPositiveInt(req.query.page, 1);

  try {
    const [items, total] = await Promise.all([
      Equipment.find(filter).select(PUBLIC_CARD_FIELDS).sort(sort).skip((page - 1) * limit).limit(limit).lean(),
      Equipment.countDocuments(filter),
    ]);

    res.json({ items, total, page, totalPages: Math.ceil(total / limit) });
  } catch (err) {
    console.error('Public equipment list failed:', err.message);
    res.status(500).json({ message: 'Could not load equipment. Please try again.' });
  }
});

// GET /equipment/featured -> home page: 6 newest approved items (card fields only)
// Declared before /equipment/:id so "featured" is not read as an id
app.get('/equipment/featured', async (req, res) => {
  try {
    const items = await Equipment.find({ status: 'Approved' })
      .select(PUBLIC_CARD_FIELDS)
      .sort({ createdAt: -1 })
      .limit(6)
      .lean();

    res.json(items);
  } catch (error) {
    console.error('Featured equipment failed:', error.message);
    res.status(500).json({ message: 'Could not load featured equipment.' });
  }
});

// GET /equipment/:id -> details page (logged-in users only).
// Approved items: everyone. Pending/Rejected: only the item's owner or an admin;
// for anyone else it looks like it does not exist (404).
app.get('/equipment/:id', verifyToken, async (req, res) => {
  const { id } = req.params;
  if (!mongoose.isObjectIdOrHexString(id)) {
    return res.status(400).json({ message: 'Invalid equipment id' });
  }

  try {
    const equipment = await Equipment.findById(id).select(`${DETAIL_FIELDS} owner.id`).lean();
    if (!equipment) {
      return res.status(404).json({ message: 'Equipment not found' });
    }

    if (equipment.status !== 'Approved') {
      const isOwner = equipment.owner.id === req.user.id;
      if (!isOwner && !(await isAdminUser(req.user.id))) {
        return res.status(404).json({ message: 'Equipment not found' });
      }
    }

    // The owner's internal id stays on the server
    const { id: ownerId, ...owner } = equipment.owner;
    res.json({ ...equipment, owner });
  } catch (error) {
    console.error('Equipment details failed:', error.message);
    res.status(500).json({ message: 'Could not load this equipment. Please try again.' });
  }
});

// POST /bookings/check-availability  body { equipmentId, startDate, endDate, quantity }
// The total is always worked out here from the stored price, never taken from the client.
app.post('/bookings/check-availability', verifyToken, verifyRenter, async (req, res) => {
  const { error, equipmentId, start, end, quantity } = parseBookingRequest(req.body);
  if (error) return res.status(400).json({ message: error });

  try {
    const equipment = await Equipment.findOne({ _id: equipmentId, status: 'Approved' })
      .select('price rentalType quantity')
      .lean();
    if (!equipment) {
      return res.status(404).json({ message: 'Equipment not found' });
    }

    const booked = await countBookedUnits(equipmentId, start, end);
    const availableQuantity = Math.max(0, equipment.quantity - booked);
    const rentalUnits = countRentalUnits(equipment.rentalType, countRentalDays(start, end));

    res.json({
      available: booked + quantity <= equipment.quantity,
      availableQuantity,
      rentalUnits,
      totalAmount: rentalUnits * equipment.price * quantity,
    });
  } catch (err) {
    console.error('Check availability failed:', err.message);
    res.status(500).json({ message: 'Could not check availability. Please try again.' });
  }
});

// POST /payments/confirm  body { sessionId }
// Called by the payment success page after Stripe Checkout. Asks Stripe whether the
// session is really paid (never trusts the browser), then saves the booking and the
// payment. Safe to call again: a session that is already saved returns its booking.
app.post('/payments/confirm', verifyToken, verifyRenter, async (req, res) => {
  const sessionId = typeof req.body?.sessionId === 'string' ? req.body.sessionId : '';
  if (!STRIPE_SESSION_PATTERN.test(sessionId)) {
    return res.status(400).json({ message: 'Invalid payment session' });
  }

  try {
    const existing = await bookingsCollection().findOne({ stripeSessionId: sessionId });
    if (existing) {
      if (existing.customer.id !== req.user.id) {
        return res.status(403).json({ message: 'This payment belongs to another account' });
      }
      return res.json(toPublicBooking(existing));
    }

    const session = await getStripe().checkout.sessions.retrieve(sessionId);
    if (session.payment_status !== 'paid') {
      return res.status(400).json({ message: 'This payment is not completed yet' });
    }
    if (session.metadata?.customerId !== req.user.id) {
      return res.status(403).json({ message: 'This payment belongs to another account' });
    }

    const { booking, error, status } = await buildBooking(session, req.user);
    if (error) return res.status(status).json({ message: error });

    let saved;
    try {
      const { insertedId } = await bookingsCollection().insertOne(booking);
      saved = { ...booking, _id: insertedId };
    } catch (insertError) {
      // Another request for the same session saved it a moment earlier
      if (!isDuplicateKeyError(insertError)) throw insertError;
      return res.json(toPublicBooking(await bookingsCollection().findOne({ stripeSessionId: sessionId })));
    }

    await savePayment(session, saved);
    res.status(201).json(toPublicBooking(saved));
  } catch (error) {
    if (error.type === 'StripeInvalidRequestError') {
      return res.status(404).json({ message: 'Payment session not found' });
    }
    console.error('Confirm payment failed:', error.message);
    res.status(500).json({ message: 'Could not confirm your payment. Please refresh this page.' });
  }
});

// GET /bookings/me -> customer dashboard "My Rentals": only this customer's bookings
app.get('/bookings/me', verifyToken, verifyRenter, async (req, res) => {
  try {
    res.json(await listBookings({ 'customer.id': req.user.id }));
  } catch (error) {
    console.error('My bookings failed:', error.message);
    res.status(500).json({ message: 'Could not load your rentals. Please try again.' });
  }
});

// GET /owner/rentals -> owner dashboard: bookings of this owner's equipment
app.get('/owner/rentals', verifyToken, verifyOwner, async (req, res) => {
  try {
    res.json(await listBookings({ 'owner.id': req.user.id }));
  } catch (error) {
    console.error('Owner rentals failed:', error.message);
    res.status(500).json({ message: 'Could not load rentals of your equipment. Please try again.' });
  }
});

// GET /admin/rentals -> admin dashboard: every booking on the platform
app.get('/admin/rentals', verifyToken, verifyAdmin, async (req, res) => {
  try {
    res.json(await listBookings({}));
  } catch (error) {
    console.error('Admin rentals failed:', error.message);
    res.status(500).json({ message: 'Could not load rentals. Please try again.' });
  }
});

/* ---------- Analytics (dashboard overview pages) ---------- */

const MONTH_NAMES = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const CHART_MONTHS = 12;
const ROLES = ['customer', 'owner', 'admin'];

const startOfTodayUtc = () => new Date(`${new Date().toISOString().slice(0, 10)}T00:00:00.000Z`);

// Paid and not cancelled: money that really came in
const PAID_BOOKING = { paymentStatus: 'Paid', bookingStatus: { $ne: 'Cancelled' } };

// THE "completed rental" rule, used by every stat: a paid, not cancelled booking
// whose last rental day is over (endDate is stored as that day at 00:00 UTC).
const completedBookingMatch = () => ({ ...PAID_BOOKING, endDate: { $lt: startOfTodayUtc() } });

// The last 12 calendar months (UTC), oldest first: [{ key: "2026-01", month: "Jan", year: 2026 }, ...]
const lastMonths = () => {
  const now = new Date();
  return Array.from({ length: CHART_MONTHS }, (_, index) => {
    const date = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - (CHART_MONTHS - 1 - index), 1));
    const month = date.getUTCMonth();
    return { key: `${date.getUTCFullYear()}-${String(month + 1).padStart(2, '0')}`, month: MONTH_NAMES[month], year: date.getUTCFullYear(), start: date };
  });
};

// Groups bookings by the month they were made. valueExpr: { $sum: 1 } counts, { $sum: '$totalAmount' } adds money.
// Months with no bookings come back as 0, so the chart always has 12 bars.
const monthlyBookingSeries = async (match, valueExpr) => {
  const months = lastMonths();
  const groups = await bookingsCollection()
    .aggregate([
      { $match: { ...match, createdAt: { $gte: months[0].start } } },
      { $group: { _id: { $dateToString: { format: '%Y-%m', date: '$createdAt' } }, value: valueExpr } },
    ])
    .toArray();

  const valueByKey = Object.fromEntries(groups.map(({ _id, value }) => [_id, value]));
  return months.map(({ key, month, year }) => ({ month, year, value: valueByKey[key] || 0 }));
};

// Sum of one field over the matching documents (0 when there are none)
const sumField = async (collection, match, field) => {
  const [result] = await collection.aggregate([{ $match: match }, { $group: { _id: null, total: { $sum: `$${field}` } } }]).toArray();
  return result?.total || 0;
};

// [{ _id: "Pending", count: 2 }, ...] -> { Pending: 2, Approved: 0, Rejected: 0 }
const toCounts = (groups, keys, fallbackKey) => {
  const counts = Object.fromEntries(keys.map((key) => [key, 0]));
  groups.forEach(({ _id, count }) => {
    const key = keys.includes(_id) ? _id : fallbackKey;
    counts[key] += count;
  });
  return counts;
};

// GET /admin/stats -> platform totals for the admin overview
app.get('/admin/stats', verifyToken, verifyAdmin, async (req, res) => {
  try {
    const [roleGroups, totalEquipment, pendingApprovals, totalBookings, completedRentals, totalRevenue, monthlyBookings] =
      await Promise.all([
        mongoose.connection.db.collection('user').aggregate([{ $group: { _id: '$role', count: { $sum: 1 } } }]).toArray(),
        Equipment.countDocuments(),
        Equipment.countDocuments({ status: 'Pending' }),
        bookingsCollection().countDocuments(),
        bookingsCollection().countDocuments(completedBookingMatch()),
        sumField(paymentsCollection(), { status: 'Paid' }, 'amount'),
        monthlyBookingSeries({}, { $sum: 1 }),
      ]);

    // Accounts without a valid role are customers (same rule as sign-up)
    const usersByRole = toCounts(roleGroups, ROLES, 'customer');

    res.json({
      totalUsers: usersByRole.customer + usersByRole.owner + usersByRole.admin,
      usersByRole,
      totalEquipment,
      totalBookings,
      pendingApprovals,
      completedRentals,
      totalRevenue,
      monthlyBookings,
    });
  } catch (error) {
    console.error('Admin stats failed:', error.message);
    res.status(500).json({ message: 'Could not load platform stats. Please try again.' });
  }
});

// GET /owner/stats -> the logged-in owner's listings, rentals and earnings
app.get('/owner/stats', verifyToken, verifyOwner, async (req, res) => {
  const ownerId = req.user.id;
  const ownBookings = { 'owner.id': ownerId };

  try {
    const [statusGroups, completedRentals, totalEarnings, monthlyEarnings] = await Promise.all([
      Equipment.aggregate([{ $match: { 'owner.id': ownerId } }, { $group: { _id: '$status', count: { $sum: 1 } } }]),
      bookingsCollection().countDocuments({ ...ownBookings, ...completedBookingMatch() }),
      sumField(bookingsCollection(), { ...ownBookings, ...PAID_BOOKING }, 'totalAmount'),
      monthlyBookingSeries({ ...ownBookings, ...PAID_BOOKING }, { $sum: '$totalAmount' }),
    ]);

    const equipmentByStatus = toCounts(statusGroups, STATUSES, 'Pending');

    res.json({
      listedEquipment: equipmentByStatus.Pending + equipmentByStatus.Approved + equipmentByStatus.Rejected,
      equipmentByStatus,
      completedRentals,
      totalEarnings,
      monthlyEarnings,
    });
  } catch (error) {
    console.error('Owner stats failed:', error.message);
    res.status(500).json({ message: 'Could not load your stats. Please try again.' });
  }
});

/* ---------- Favorites (customers only) ---------- */

// Card fields shown in the Favorites table
const FAVORITE_EQUIPMENT_FIELDS = { _id: 1, name: 1, image: 1, category: 1, price: 1, rentalType: 1, location: 1 };

// POST /favorites  body { equipmentId } -> saves an approved item.
// Saving the same item again returns the existing favorite instead of an error.
app.post('/favorites', verifyToken, verifyRenter, async (req, res) => {
  const equipmentId = req.body?.equipmentId;
  if (!mongoose.isObjectIdOrHexString(equipmentId)) {
    return res.status(400).json({ message: 'Invalid equipment id' });
  }

  const owned = { customerId: req.user.id, equipmentId };

  try {
    const isApproved = await Equipment.exists({ _id: equipmentId, status: 'Approved' });
    if (!isApproved) {
      return res.status(404).json({ message: 'Equipment not found' });
    }

    const existing = await Favorite.findOne(owned).lean();
    if (existing) return res.json(existing);

    try {
      const favorite = await Favorite.create(owned);
      res.status(201).json(favorite);
    } catch (createError) {
      // Two clicks at once: the other request saved it a moment earlier
      if (!isDuplicateKeyError(createError)) throw createError;
      res.json(await Favorite.findOne(owned).lean());
    }
  } catch (error) {
    console.error('Add favorite failed:', error.message);
    res.status(500).json({ message: 'Could not save this equipment. Please try again.' });
  }
});

// GET /favorites/me -> this customer's favorites with equipment info, newest first.
// Items that were deleted (or are no longer approved) are left out.
app.get('/favorites/me', verifyToken, verifyRenter, async (req, res) => {
  try {
    const favorites = await Favorite.aggregate([
      { $match: { customerId: req.user.id } },
      { $sort: { createdAt: -1 } },
      { $limit: MAX_BOOKINGS_LIST },
      {
        $lookup: {
          from: 'equipment',
          localField: 'equipmentId',
          foreignField: '_id',
          pipeline: [{ $match: { status: 'Approved' } }, { $project: FAVORITE_EQUIPMENT_FIELDS }],
          as: 'equipment',
        },
      },
      // No match -> empty array -> the row is dropped
      { $unwind: '$equipment' },
      { $project: { _id: 1, createdAt: 1, equipment: 1 } },
    ]);

    res.json(favorites);
  } catch (error) {
    console.error('My favorites failed:', error.message);
    res.status(500).json({ message: 'Could not load your favorites. Please try again.' });
  }
});

// GET /favorites/check/:equipmentId -> { saved } for the details page button
app.get('/favorites/check/:equipmentId', verifyToken, verifyRenter, async (req, res) => {
  const { equipmentId } = req.params;
  if (!mongoose.isObjectIdOrHexString(equipmentId)) {
    return res.status(400).json({ message: 'Invalid equipment id' });
  }

  try {
    const saved = await Favorite.exists({ customerId: req.user.id, equipmentId });
    res.json({ saved: Boolean(saved) });
  } catch (error) {
    console.error('Check favorite failed:', error.message);
    res.status(500).json({ message: 'Could not check your favorites.' });
  }
});

// DELETE /favorites/:equipmentId -> removes the item from this customer's favorites only
app.delete('/favorites/:equipmentId', verifyToken, verifyRenter, async (req, res) => {
  const { equipmentId } = req.params;
  if (!mongoose.isObjectIdOrHexString(equipmentId)) {
    return res.status(400).json({ message: 'Invalid equipment id' });
  }

  try {
    const { deletedCount } = await Favorite.deleteOne({ customerId: req.user.id, equipmentId });
    if (deletedCount === 0) {
      return res.status(404).json({ message: 'This item is not in your favorites' });
    }
    res.json({ message: 'Removed from favorites', equipmentId });
  } catch (error) {
    console.error('Remove favorite failed:', error.message);
    res.status(500).json({ message: 'Could not remove this favorite. Please try again.' });
  }
});

// POST /equipment -> owner adds a listing; it waits as "Pending" until an admin approves it
app.post('/equipment', verifyToken, verifyOwner, async (req, res) => {
  try {
    const equipment = await Equipment.create({
      ...pickEquipmentFields(req.body),
      status: 'Pending',
      owner: {
        id: req.user.id,
        name: req.user.name,
        email: req.user.email,
        image: typeof req.body.owner?.image === 'string' ? req.body.owner.image : '',
      },
    });

    res.status(201).json(equipment);
  } catch (error) {
    if (error.name === 'ValidationError') {
      return res.status(400).json({ message: getValidationMessage(error) });
    }
    console.error('Add equipment failed:', error.message);
    res.status(500).json({ message: 'Could not add equipment. Please try again.' });
  }
});

// GET /owner/equipment -> owner dashboard: only this owner's listings, every status, newest first.
// POST /equipment saves owner.id = req.user.id, so the same token id finds them here.
app.get('/owner/equipment', verifyToken, verifyOwner, async (req, res) => {
  try {
    const items = await Equipment.find({ 'owner.id': req.user.id }).sort({ createdAt: -1 }).lean();
    res.json(items);
  } catch (error) {
    console.error('Owner equipment failed:', error.message);
    res.status(500).json({ message: 'Could not load your equipment. Please try again.' });
  }
});

// PATCH /equipment/:id -> owner edits their own listing. Same field rules as POST /equipment;
// status and owner are never taken from the body, and the item goes back to "Pending"
// so an admin approves the new details.
app.patch('/equipment/:id', verifyToken, verifyOwner, async (req, res) => {
  const { id } = req.params;
  if (!mongoose.isObjectIdOrHexString(id)) {
    return res.status(400).json({ message: 'Invalid equipment id' });
  }

  const updates = pickEquipmentFields(req.body);
  if (Object.keys(updates).length === 0) {
    return res.status(400).json({ message: 'Nothing to update' });
  }

  try {
    const equipment = await Equipment.findById(id);
    if (!equipment) {
      return res.status(404).json({ message: 'Equipment not found' });
    }
    if (equipment.owner.id !== req.user.id) {
      return res.status(403).json({ message: 'Forbidden: you can only edit your own equipment' });
    }

    equipment.set({ ...updates, status: 'Pending' });
    // save() runs the full schema validation, same as when the item was created
    const saved = await equipment.save();
    res.json(saved);
  } catch (error) {
    if (error.name === 'ValidationError') {
      return res.status(400).json({ message: getValidationMessage(error) });
    }
    console.error('Update equipment failed:', error.message);
    res.status(500).json({ message: 'Could not update equipment. Please try again.' });
  }
});

// DELETE /equipment/:id -> the item's owner deletes their listing, or an admin deletes any listing
app.delete('/equipment/:id', verifyToken, async (req, res) => {
  const { id } = req.params;
  if (!mongoose.isObjectIdOrHexString(id)) {
    return res.status(400).json({ message: 'Invalid equipment id' });
  }

  try {
    const equipment = await Equipment.findById(id).select('owner.id').lean();
    if (!equipment) {
      return res.status(404).json({ message: 'Equipment not found' });
    }

    const isOwner = req.user.role === 'owner' && equipment.owner.id === req.user.id;
    if (!isOwner && !(await isAdminUser(req.user.id))) {
      return res.status(403).json({ message: 'Forbidden: you can only delete your own equipment' });
    }

    await Equipment.deleteOne({ _id: id });
    // Nobody can rent a deleted item, so drop it from every favorites list too
    await Favorite.deleteMany({ equipmentId: id });
    res.json({ message: 'Equipment deleted', deletedId: id });
  } catch (error) {
    console.error('Delete equipment failed:', error.message);
    res.status(500).json({ message: 'Could not delete equipment. Please try again.' });
  }
});

// Query/body values ("pending") -> stored status ("Pending")
const STATUS_BY_KEY = { pending: 'Pending', approved: 'Approved', rejected: 'Rejected' };
const REVIEW_STATUSES = ['approved', 'rejected'];
const STATUS_ORDER = { Pending: 0, Approved: 1, Rejected: 2 };

// GET /admin/equipment?status=pending|approved|rejected -> Pending first, then newest
app.get('/admin/equipment', verifyToken, verifyAdmin, async (req, res) => {
  try {
    const { status } = req.query;
    const filter = {};

    if (status !== undefined) {
      const key = String(status).toLowerCase();
      if (!STATUS_BY_KEY[key]) {
        return res.status(400).json({ message: 'Status must be pending, approved or rejected' });
      }
      filter.status = STATUS_BY_KEY[key];
    }

    const items = await Equipment.find(filter).sort({ createdAt: -1 }).lean();
    // Stable sort keeps "newest first" inside each status group
    const sorted = [...items].sort((a, b) => STATUS_ORDER[a.status] - STATUS_ORDER[b.status]);

    res.json(sorted);
  } catch (error) {
    console.error('List equipment failed:', error.message);
    res.status(500).json({ message: 'Could not load equipment. Please try again.' });
  }
});

// PATCH /admin/equipment/:id -> admin edits any listing. Same field rules as the owner's
// PATCH /equipment/:id, but the status stays as it is (no re-approval needed) and
// status / owner are never taken from the body.
app.patch('/admin/equipment/:id', verifyToken, verifyAdmin, async (req, res) => {
  const { id } = req.params;
  if (!mongoose.isObjectIdOrHexString(id)) {
    return res.status(400).json({ message: 'Invalid equipment id' });
  }

  const updates = pickEquipmentFields(req.body);
  if (Object.keys(updates).length === 0) {
    return res.status(400).json({ message: 'Nothing to update' });
  }

  try {
    const equipment = await Equipment.findById(id);
    if (!equipment) {
      return res.status(404).json({ message: 'Equipment not found' });
    }

    equipment.set(updates);
    // save() runs the full schema validation, same as when the item was created
    const saved = await equipment.save();
    res.json(saved);
  } catch (error) {
    if (error.name === 'ValidationError') {
      return res.status(400).json({ message: getValidationMessage(error) });
    }
    console.error('Admin update equipment failed:', error.message);
    res.status(500).json({ message: 'Could not update equipment. Please try again.' });
  }
});

// PATCH /admin/equipment/:id/status  body { status: "approved" | "rejected" }
app.patch('/admin/equipment/:id/status', verifyToken, verifyAdmin, async (req, res) => {
  const { id } = req.params;
  if (!mongoose.isObjectIdOrHexString(id)) {
    return res.status(400).json({ message: 'Invalid equipment id' });
  }

  const key = typeof req.body?.status === 'string' ? req.body.status.toLowerCase() : '';
  if (!REVIEW_STATUSES.includes(key)) {
    return res.status(400).json({ message: 'Status must be approved or rejected' });
  }

  try {
    const equipment = await Equipment.findByIdAndUpdate(
      id,
      { status: STATUS_BY_KEY[key] },
      { returnDocument: 'after', runValidators: true }
    );

    if (!equipment) {
      return res.status(404).json({ message: 'Equipment not found' });
    }
    res.json(equipment);
  } catch (error) {
    console.error('Update equipment status failed:', error.message);
    res.status(500).json({ message: 'Could not update the status. Please try again.' });
  }
});

/* ============================================================
   Start server
   ============================================================ */

const startServer = async () => {
  try {
    // Same database as the client (BetterAuth users + equipment live in rentoradb)
    await mongoose.connect(process.env.MONGODB_URI, { dbName: 'rentoradb' });
    console.log('MongoDB connected');
    await Promise.all([createPaymentIndexes(), Favorite.init()]);

    app.listen(port, () => {
      console.log(`Rentora server running on port ${port}`);
    });
  } catch (error) {
    console.error('MongoDB connection failed:', error.message);
    process.exit(1);
  }
};

startServer();

export default app;