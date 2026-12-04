import express from 'express';
import cors from 'cors';
import dotenv from 'dotenv';
import mongoose from 'mongoose';
import crypto from 'crypto';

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

// Use after verifyToken. Reads the role from the database, so a demoted admin
// loses access right away even if their token still says "admin".
const verifyAdmin = async (req, res, next) => {
  try {
    const userId = req.user?.id;
    if (!mongoose.isObjectIdOrHexString(userId)) {
      return res.status(403).json({ message: 'Forbidden: only admins can do this' });
    }

    const user = await mongoose.connection.db
      .collection('user')
      .findOne({ _id: new mongoose.Types.ObjectId(userId) }, { projection: { role: 1 } });

    if (user?.role !== 'admin') {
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

/* ============================================================
   Routes
   ============================================================ */

app.get('/', (req, res) => {
  res.send('Rentora server is running');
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

    app.listen(port, () => {
      console.log(`Rentora server running on port ${port}`);
    });
  } catch (error) {
    console.error('MongoDB connection failed:', error.message);
    process.exit(1);
  }
};

startServer();
