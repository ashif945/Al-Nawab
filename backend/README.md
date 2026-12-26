# AL-NAWAB Backend — Phase 1, Phase 2 & Phase 2.1 Audit

Modular Express 5 + Mongoose backend for **AL-NAWAB Royal Mughlai Restaurant**, supporting the Next.js web application, future React Native / Expo mobile application, admin portal, kitchen dashboard, and staff interfaces through one shared `/api/...` backend (never `/api/v1`).

---

## 1. Backend Architecture

```
backend/
├── src/
│   ├── config/
│   │   ├── cors.js          # Strict origin-checked CORS policy (cookies & CSRF headers)
│   │   ├── db.js            # Reusable Mongoose connection & status helpers
│   │   └── env.js           # Startup Zod environment validation & runtime config
│   ├── constants/
│   │   └── roles.js         # Centralized RBAC roles and permission matrix
│   ├── controllers/
│   │   ├── auth.controller.js
│   │   └── health.controller.js
│   ├── middleware/
│   │   ├── auth.middleware.js       # authenticate, optionalAuthenticate, authorizeRoles, authorizePermissions, requireCsrf
│   │   ├── error.middleware.js      # Centralized error normalization & safe responses
│   │   ├── notFound.middleware.js   # Unmatched API route 404 handler
│   │   ├── rateLimit.middleware.js  # Auth & brute-force rate limiters
│   │   └── validate.middleware.js   # Reusable Zod request validator (body, params, query)
│   ├── models/
│   │   ├── User.js                  # Normalized email/phone, bcrypt hashing, lockout, token version
│   │   ├── Session.js               # Per-client sessions, hashed refresh rotation, TTL index
│   │   └── PasswordResetToken.js    # Single-use hashed reset tokens, TTL index
│   ├── routes/
│   │   ├── index.routes.js          # Central /api router (/health, /auth)
│   │   ├── health.routes.js
│   │   └── auth.routes.js
│   ├── scripts/
│   │   └── provisionSuperAdmin.js   # Explicit one-time CLI for initial SUPER_ADMIN creation
│   ├── services/
│   │   ├── auth.service.js
│   │   ├── cookie.service.js
│   │   ├── notification.service.js
│   │   └── token.service.js
│   ├── utils/
│   │   ├── ApiError.js
│   │   ├── ApiResponse.js
│   │   ├── crypto.js
│   │   └── normalize.js
│   └── validators/
│       ├── auth.validator.js
│       └── common.validator.js
├── tests/
│   └── auth.integration.test.js     # Isolated MongoDB auth & RBAC integration suite
├── .env
├── .env.example
├── .gitignore
└── package.json
```

---

## 2. Environment Variables

Configure `backend/.env` using `backend/.env.example`:

```env
NODE_ENV=development
PORT=5000
CLIENT_URL=http://localhost:3000
MONGODB_URI=mongodb://127.0.0.1:27017/al-nawab

JWT_ACCESS_SECRET=<random-secret-min-32-chars>
JWT_REFRESH_SECRET=<different-random-secret-min-32-chars>
JWT_ACCESS_EXPIRES_IN=15m
JWT_REFRESH_EXPIRES_IN=7d
JWT_ISSUER=al-nawab-api
JWT_AUDIENCE=al-nawab-clients
BCRYPT_SALT_ROUNDS=12

COOKIE_DOMAIN=
COOKIE_SECURE=false
COOKIE_SAME_SITE=lax
```

- `JWT_ACCESS_SECRET` and `JWT_REFRESH_SECRET` must be distinct (minimum 32 characters required in `production`).
- `COOKIE_SECURE=true` is automatically required when `COOKIE_SAME_SITE=none`.
- `CLIENT_URL` restricts browser CORS origins and enables `credentials: true` only for configured origins.

---

## 3. Starting the Backend

```bash
cd backend
npm install

# Development (nodemon)
npm run dev

# Production
npm start
```

---

## 4. Web & Mobile Authentication Lifecycle

### Web Client (`clientType: "web"`, default)
- **Cookies**: `al_nawab_access` (`HttpOnly`, `Path=/api`) and `al_nawab_refresh` (`HttpOnly`, `Path=/api/auth`) are set on registration, login, and refresh. Refresh tokens are **never** returned in web JSON responses.
- **CSRF Protection**: A session-bound CSRF token (`al_nawab_csrf` cookie + `csrfToken` in auth JSON) must be passed in the `X-CSRF-Token` header on cookie-authenticated state-changing requests (`POST`, `PUT`, `PATCH`, `DELETE`, including `/api/auth/refresh`, `/api/auth/logout`, `/api/auth/logout-all`, `/api/auth/change-password`).
- **Next.js Integration**: Use `credentials: "include"` and forward `X-CSRF-Token` on mutations.

### Mobile Client (`clientType: "mobile"` or `X-Client-Type: mobile`)
- **Bearer + Refresh JSON**: Returns `data.tokens` (`accessToken`, `refreshToken`, `tokenType: "Bearer"`). Sets zero browser cookies and skips cookie-based CSRF checks when authenticating via `Authorization: Bearer <token>`.
- **Expo / React Native Storage**: Store `accessToken` and `refreshToken` using `expo-secure-store` (Keychain/Keystore). **Never** store long-lived refresh tokens or credentials in `AsyncStorage`.
- **Session Isolation**: Web sessions (`clientType: "web"`) cannot be refreshed or logged out as mobile sessions, and vice versa (`403`).

### Token Rotation, Atomic Concurrency & `409` Handling
- Every `POST /api/auth/refresh` performs an atomic MongoDB `Session.findOneAndUpdate` compare-and-swap on `refreshTokenHash` (`sha256` digest), immediately rotating the refresh token and storing the prior hash for a **10-second** grace window.
- If two simultaneous refresh calls race with the same token, only one succeeds (`200`) and rotates; the losing call sees the prior hash inside the 10-second grace window and receives **`409 Conflict`** without revoking the session.
- **Expected Client Behavior on `409`**:
  - Both web and mobile API clients should wrap token refresh in a shared in-flight Promise lock (`let refreshPromise = null`) so parallel `401` responses trigger only one `/api/auth/refresh` call.
  - If a `409` ever occurs (e.g., across multiple browser tabs), **web** clients simply retry the failed API request (the browser's `HttpOnly` cookie jar already holds the rotated token from the winning tab), and **mobile** clients serialize refreshes or read the newest token from `expo-secure-store`.
- Replaying an old refresh token **after** the 10-second grace window (or replaying an older superseded token) triggers **reuse detection**, revokes the session in MongoDB (`revokedReason: "refresh_token_reuse_detected"`), and returns **`401`**.

---

## 5. RBAC Matrix (`src/constants/roles.js`)

| Role | Access Scope |
| --- | --- |
| `CUSTOMER` | Own profile, menu read, own reservations & orders (only role assigned by public `/api/auth/register`) |
| `SUPER_ADMIN` | Complete platform & administrative permissions (`ROLES_ASSIGN`, `USERS_CREATE_STAFF`, `USERS_MANAGE`, `SETTINGS_MANAGE`, plus all operations) |
| `MANAGER` | Operational management (menu, tables, reservations, orders, kitchen queue, analytics, staff read) |
| `KITCHEN_STAFF` | Own profile, menu read, kitchen queue read, kitchen order updates |
| `WAITER` | Own profile, menu read, table read/assignment, reservation & order management |
| `DELIVERY_STAFF` | Own profile, assigned delivery read, delivery status updates |

---

## 6. Initial `SUPER_ADMIN` Provisioning

Public registration cannot create privileged roles. To provision the **initial** `SUPER_ADMIN` (only when zero `SUPER_ADMIN` users exist):

```bash
cd backend
# Option A: Interactive terminal prompt (hidden password input)
npm run provision:admin

# Option B: One-time environment variables (clear shell history afterward)
ADMIN_FULL_NAME="Restaurant Owner" \
ADMIN_EMAIL="owner@example.com" \
ADMIN_PHONE="+919876543210" \
ADMIN_PASSWORD="Strong@Password123!" \
npm run provision:admin
```

Security controls:
- Never runs automatically during server startup and exposes no HTTP endpoint.
- Aborts immediately if any `SUPER_ADMIN` already exists.
- Validates password complexity (12+ chars, upper, lower, digit, special char) and hashes via the `User` model `bcryptjs` hook.
- Outputs only safe audit JSON (`event`, `userId`, `role`, `timestamp`) — never logs passwords, credentials, or `MONGODB_URI`.

---

## 7. API Endpoints (`/api/...`)

- `GET /api/health` — Server status + MongoDB readiness (`200` connected / `503` disconnected)
- `POST /api/auth/register` — Public `CUSTOMER` registration (`201`)
- `POST /api/auth/login` — Email/password login (`200`; 5-attempt lockout `429`)
- `POST /api/auth/refresh` — Atomic refresh token rotation & reuse detection (`200` / `409` / `401`)
- `POST /api/auth/logout` — Revoke current session (`200`)
- `POST /api/auth/logout-all` — Revoke all sessions for current user (`200`)
- `POST /api/auth/forgot-password` — Non-enumerating single-use reset token creation (`200`)
- `POST /api/auth/reset-password` — Consume single-use reset token & revoke sessions (`200`)
- `POST /api/auth/change-password` — Authenticated password change & session revocation (`200`)
- `GET /api/auth/me` — Sanitized current user & permissions (`200`)

---

## 8. Integration Testing (Isolated MongoDB)

Tests **never** connect to the real restaurant `MONGODB_URI` in `.env`:

```bash
cd backend
npm run test:auth
```

By default, `tests/auth.integration.test.js` boots an isolated `mongodb-memory-server` instance. To run against a dedicated external test database instead:

```bash
# PowerShell
$env:MONGODB_TEST_URI="mongodb://127.0.0.1:27017/al-nawab-test"
npm run test:auth
```

---

## 9. Known Limitations & Pending External Integrations
- Email/SMS verification and password-reset link delivery in `src/services/notification.service.js` return `deliveryConfigured: false` until an external provider (SMTP/Resend/Twilio) is integrated.
- Protected admin endpoints to create/manage employee accounts (`MANAGER`, `KITCHEN_STAFF`, `WAITER`, `DELIVERY_STAFF`) and Next.js auth UI pages belong to upcoming phases.
