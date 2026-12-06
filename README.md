# Rentora Server — Equipment Rental API

REST API for Rentora, an equipment rental marketplace: listings, search and filters, bookings, Stripe payments, favorites and role-based dashboards.

## Live Links


| Live API | https://rentora-server-ten.vercel.app/ |
| Server repo | https://github.com/Afrid25/rentora-server |
| Client repo | https://github.com/Afrid25/rentora-client |
| Live site | https://rentora-client-one.vercel.app |

## Project Goal

Rentora replaces scattered, untrusted equipment rental deals with one transparent marketplace. This API holds the business rules: only approved listings are public, prices and totals are calculated on the server, availability is checked against existing bookings, and a booking is saved only after Stripe confirms the payment.

## Tech Stack

| Technology | Purpose |
|---|---|
| Node.js | JavaScript runtime (ES modules) |
| Express 5 | REST API |
| MongoDB + Mongoose | Database, models and schema validation |
| JWT verification (JWKS) | Verifies EdDSA tokens signed by the client's BetterAuth with Node's `crypto`, using the client's public keys |
| Stripe | Retrieves and confirms paid Checkout sessions |
| CORS | Allows requests only from the client URL |
| dotenv | Loads environment variables |

## Features

- **Server-side search, filters and sorting** — search by name or location; filter by category, rental type, price range and availability; sort by price or newest; paginated results
- **Role-based access** — `verifyToken`, `verifyRenter`, `verifyOwner` and `verifyAdmin` middlewares; the admin check reads the role from the database, so a demoted admin loses access immediately
- **Listing workflow** — new and owner-edited listings are Pending until an admin approves them; status and owner can never be set from the request body
- **Availability and pricing** — overlapping paid or confirmed bookings are counted for the chosen dates, and the total is calculated from the stored price (daily, weekly or monthly)
- **Payments** — the Stripe session is verified on the server; unique indexes make sure one Checkout session creates exactly one booking and one payment record, even on page reloads
- **Favorites** — customers save approved items once (unique per customer and item); deleted items are removed from favorites
- **Analytics** — admin and owner stats built with MongoDB aggregation: totals, completed rentals, revenue or earnings, and 12-month charts
- **Validation and errors** — invalid ids and data return `400`, missing items `404`, and every error has a readable message

A rental counts as **completed** when it is paid, not cancelled, and its end date has passed.

## API Routes

| Method | Path | Access | Purpose |
|---|---|---|---|
| GET | `/` | Public | Health check |
| GET | `/equipment` | Public | Approved equipment with search, filters, sort and pagination |
| GET | `/equipment/featured` | Public | 6 newest approved items for the home page |
| GET | `/equipment/:id` | `verifyToken` | Equipment details (Pending/Rejected only for its owner or an admin) |
| POST | `/equipment` | `verifyToken`, `verifyOwner` | Add a listing (saved as Pending) |
| PATCH | `/equipment/:id` | `verifyToken`, `verifyOwner` | Owner edits their own listing (goes back to Pending) |
| DELETE | `/equipment/:id` | `verifyToken` (owner of the item or admin) | Delete a listing |
| GET | `/owner/equipment` | `verifyToken`, `verifyOwner` | The owner's listings in every status |
| GET | `/owner/rentals` | `verifyToken`, `verifyOwner` | Rentals of the owner's equipment |
| GET | `/owner/stats` | `verifyToken`, `verifyOwner` | Listed equipment, completed rentals, earnings, monthly earnings |
| POST | `/bookings/check-availability` | `verifyToken`, `verifyRenter` | Check availability and calculate the total |
| POST | `/payments/confirm` | `verifyToken`, `verifyRenter` | Confirm a Stripe session and save the booking and payment |
| GET | `/bookings/me` | `verifyToken`, `verifyRenter` | The customer's rentals |
| POST | `/favorites` | `verifyToken`, `verifyRenter` | Save an item to favorites |
| GET | `/favorites/me` | `verifyToken`, `verifyRenter` | The customer's favorites with equipment details |
| GET | `/favorites/check/:equipmentId` | `verifyToken`, `verifyRenter` | Whether an item is saved |
| DELETE | `/favorites/:equipmentId` | `verifyToken`, `verifyRenter` | Remove an item from favorites |
| GET | `/admin/equipment` | `verifyToken`, `verifyAdmin` | All listings (optional `?status=pending\|approved\|rejected`) |
| PATCH | `/admin/equipment/:id` | `verifyToken`, `verifyAdmin` | Update any listing (keeps its status) |
| PATCH | `/admin/equipment/:id/status` | `verifyToken`, `verifyAdmin` | Approve or reject a listing |
| GET | `/admin/rentals` | `verifyToken`, `verifyAdmin` | All rentals on the platform |
| GET | `/admin/stats` | `verifyToken`, `verifyAdmin` | Platform totals, revenue and monthly bookings |

Protected routes expect `Authorization: Bearer <token>`. Responses: `401` for a missing or invalid token, `403` for the wrong role.

**`GET /equipment` query parameters:** `search`, `location`, `category`, `rentalType`, `minPrice`, `maxPrice`, `available=true`, `sort=newest|price_asc|price_desc`, `page`, `limit` (max 50).

## Run Locally

**Requirements:** Node.js 20+, a MongoDB database and a Stripe test account. The client app must be running for login tokens to be verified.

```bash
git clone https://github.com/Afrid25/rentora-server.git
cd rentora-server
npm install
cp .env.example .env   # then fill in the values
node index.js
```

The API runs on http://localhost:5000. Then start the [client](https://github.com/Afrid25/rentora-client) on http://localhost:3000. Both apps use the same MongoDB database (`rentoradb`).

## Environment Variables

| Variable | Purpose |
|---|---|
| `PORT` | API port (default `5000`) |
| `CLIENT_URL` | Client URL, used for CORS and to load the JWT public keys from `CLIENT_URL/api/auth/jwks` |
| `MONGODB_URI` | MongoDB connection string (same database as the client) |
| `STRIPE_SECRET_KEY` | Stripe secret key for confirming payments |

## Author

**MD Afrid Foisal Opu**
GitHub: [github.com/Afrid25](https://github.com/Afrid25)
