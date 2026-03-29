# Security Code Review Report
**Repository:** next-express-ecommerce
**Branch:** main
**Reviewed:** March 23, 2026
**Files Analyzed:** 48
**Findings:** 3

---

## Finding #1: SQL Injection via Order ID Parameter

**Severity:** CRITICAL
**Confidence:** HIGH
**CWE:** CWE-89 (SQL Injection)
**File:** `src/api/routes/orders.ts`
**Line:** 42-48

### Data Flow
```
HTTP Request (GET /api/orders/{id})
  ↓
orderId parameter (unsanitized)
  ↓
SQL query concatenation
  ↓
PostgreSQL execution
  ↓
Unauthorized data exposure
```

### Vulnerable Code
```typescript
// ❌ VULNERABLE
app.get('/api/orders/:id', async (req, res) => {
  const orderId = req.params.id;
  const query = `SELECT * FROM orders WHERE id = ${orderId}`;
  const result = await db.query(query);
  res.json(result.rows);
});
```

### Exploit Scenario
An attacker could craft a malicious request:
```
GET /api/orders/1; DROP TABLE orders;--
```

This would execute:
```sql
SELECT * FROM orders WHERE id = 1; DROP TABLE orders;--
```

The attacker gains ability to:
- Extract sensitive customer data (PII, payment info)
- Modify order records
- Drop entire database tables
- Execute arbitrary SQL commands

**Impact:** Complete database compromise, customer data breach, service disruption

### Remediation
```typescript
// ✅ SECURE
app.get('/api/orders/:id', async (req, res) => {
  const orderId = req.params.id;
  const query = 'SELECT * FROM orders WHERE id = $1';
  const result = await db.query(query, [orderId]);
  res.json(result.rows);
});
```

**Remediation Effort:** 15 minutes
**Implementation:** Replace string concatenation with parameterized queries (prepared statements). Use `$1`, `$2` placeholders with values passed as separate array parameter to `db.query()`.

---

## Finding #2: Hardcoded API Key in Environment Configuration

**Severity:** HIGH
**Confidence:** HIGH
**CWE:** CWE-798 (Use of Hard-coded Credentials)
**File:** `src/config/stripe.ts`
**Line:** 3-7

### Data Flow
```
Source code (stripe.ts)
  ↓
Hardcoded secret key value
  ↓
Git repository (public/private)
  ↓
Potential exposure via GitHub history
  ↓
Unauthorized access to Stripe account
```

### Vulnerable Code
```typescript
// ❌ VULNERABLE
export const stripeConfig = {
  secretKey: 'sk_live_REDACTED',       // ← hardcoded secret (CWE-798)
  publishableKey: 'pk_live_REDACTED',
  webhookSecret: 'whsec_REDACTED'
};
```

### Exploit Scenario
- Attacker finds credentials in GitHub history using `git log -S "sk_live"`
- Attacker uses Stripe API key to:
  - Create refunds to attacker's account
  - Modify customer payment methods
  - Access payment records of all customers
  - Revoke active subscriptions

**Impact:** Financial fraud, unauthorized transactions, customer payment data compromise

### Remediation
```typescript
// ✅ SECURE
export const stripeConfig = {
  secretKey: process.env.STRIPE_SECRET_KEY,
  publishableKey: process.env.STRIPE_PUBLISHABLE_KEY,
  webhookSecret: process.env.STRIPE_WEBHOOK_SECRET
};
```

**Environment File (.env.local)**
```
STRIPE_SECRET_KEY=sk_live_xxxxx
STRIPE_PUBLISHABLE_KEY=pk_live_xxxxx
STRIPE_WEBHOOK_SECRET=whsec_xxxxx
```

**Remediation Effort:** 20 minutes
**Implementation:**
1. Move all secrets to `.env.local` (add to `.gitignore`)
2. Update code to read from `process.env`
3. Rotate all exposed keys in Stripe dashboard
4. Scrub git history using `git filter-branch` or `git filter-repo`
5. Force push to all branches

---

## Finding #3: Missing CSRF Protection on State-Changing Operations

**Severity:** MEDIUM
**Confidence:** MEDIUM
**CWE:** CWE-352 (Cross-Site Request Forgery)
**File:** `src/api/routes/checkout.ts`
**Line:** 12-25

### Data Flow
```
User logged into ecommerce.com
  ↓
Visits attacker.com (in another tab)
  ↓
attacker.com makes POST request to /api/checkout
  ↓
Browser automatically includes auth cookies
  ↓
Purchase made on victim's account
```

### Vulnerable Code
```typescript
// ❌ VULNERABLE - No CSRF token validation
app.post('/api/checkout', authenticate, async (req, res) => {
  const { items, shippingAddress } = req.body;
  const userId = req.user.id;

  // Creates order without verifying CSRF token
  const order = await Order.create({
    userId,
    items,
    shippingAddress,
    total: calculateTotal(items)
  });

  res.json({ orderId: order.id, status: 'pending' });
});
```

### Exploit Scenario
Attacker creates `attacker.com` with hidden form:
```html
<form action="https://ecommerce.com/api/checkout" method="POST" style="display:none;">
  <input name="items" value="[{sku: 'PREMIUM_PLAN', qty: 10}]">
  <input name="shippingAddress" value="{'country': 'RU'}">
</form>
<script>document.forms[0].submit();</script>
```

When authenticated user visits attacker.com:
- Checkout is triggered without user consent
- Order placed on victim's account
- Billing address changed to attacker's location
- Items shipped to attacker

**Impact:** Unauthorized purchases, account compromise, financial loss

### Remediation
```typescript
// ✅ SECURE - CSRF token validation
import { csrfProtection, validateCsrfToken } from '@/middleware/csrf';

app.post('/api/checkout',
  authenticate,
  validateCsrfToken,  // Add CSRF validation
  async (req, res) => {
    const { items, shippingAddress, csrfToken } = req.body;
    const userId = req.user.id;

    // CSRF token is validated by middleware before reaching here
    const order = await Order.create({
      userId,
      items,
      shippingAddress,
      total: calculateTotal(items)
    });

    res.json({ orderId: order.id, status: 'pending' });
  }
);

// GET route to provide CSRF token to frontend
app.get('/api/csrf-token', csrfProtection, (req, res) => {
  res.json({ csrfToken: req.csrfToken() });
});
```

**Frontend Implementation**
```typescript
// Get CSRF token before making request
const response = await fetch('/api/csrf-token');
const { csrfToken } = await response.json();

// Include token in POST request
await fetch('/api/checkout', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({
    items,
    shippingAddress,
    csrfToken  // Include token
  })
});
```

**Remediation Effort:** 45 minutes
**Implementation:**
1. Install CSRF middleware: `npm install csurf`
2. Apply middleware to all state-changing routes (POST, PUT, DELETE, PATCH)
3. Provide CSRF token generation endpoint for frontend
4. Include token in all forms and AJAX requests
5. Test with browser DevTools to verify token validation

---

## Executive Summary

**Total Findings:** 3
**Critical:** 1 | **High:** 1 | **Medium:** 1 | **Low:** 0

### Risk Assessment
- **Overall Risk Level:** HIGH
- **Immediate Action Required:** Yes
- **Estimated Remediation Time:** 1.5 hours

### Key Risks
1. **SQL Injection (CRITICAL)** provides complete database access and can enable data theft of all customer records including PII and payment information
2. **Hardcoded API Key (HIGH)** allows attackers to impersonate the service to payment processor and perform unauthorized transactions
3. **CSRF (MEDIUM)** enables account takeover through unauthorized purchases and account modifications

### Recommendations
1. **Immediately** - Rotate all exposed API keys (Stripe, database credentials)
2. **This sprint** - Implement all three remediations starting with SQL injection
3. **Ongoing** - Implement static analysis tools (SonarQube, Snyk) to catch similar issues earlier
4. **Next sprint** - Security training for team on OWASP Top 10

### Quality Score
- **Code Security:** 4/10
- **Input Validation:** 2/10
- **Secrets Management:** 1/10
- **CSRF Protection:** 3/10

**Recommendation:** Schedule security review meeting with backend team before deploying to production.
