# Money & Amount Handling

> Distilled from profanus-skills-cyber (Effront internal kit). Authorised scope only.


# Business logic & money — the bug a scanner never sees

Business logic / race conditions are the hardest *reasoning* class to catch by scanning (Instacart coupon
stacking, Upserve negative quantity, Shipt decimal overflow, Eternal/Zomato). They need two
requests and an understanding of how the money moves — not a payload list.

## 1. Map the money flow

For every money object (credit, plan, invoice, coupon, refund, subscription, seat, quota):
- what writes the balance? (a row update, a gateway webhook, a cron, an admin action)
- what is the key that makes an operation "once"? (idempotency key, status column, unique index)
- what is checked inside the transaction? what is checked outside?
- what happens on **concurrency**, **retry**, **partial failure**, **negative**, **zero**,
  **max**, **rounding** (cents vs decimal), **currency**?

```bash
rg -n "idempotenc|INSERT INTO .*credits|UPDATE .*balance|credits|cupom|coupon|refund|seat" app --glob '*.{ts,py,sql}' | head -50
```

## 2. The six bugs that pay

1. **Race on a one-time grant** (coupon, credit pack, invite, seat, refund). Fire N concurrent
   requests with the same key; if `unique`/`status` is not enforced inside the transaction,
   you get N grants.
```bash
# 20 concurrent calls on the same idempotency key
seq 1 20 | xargs -P20 -I{} curl -s -o /dev/null -w '%{http_code}\n' -X POST \
  -H "Authorization: Bearer $TOKEN" -H 'Idempotency-Key: fixed-1' https://app/api/credits/claim
# then: how many credits? (expect 1 grant)
```
2. **Idempotency bypass**: key stored after the side effect, or only in app memory, or accepted
   with a different case/whitespace, or replayed after failure. Replay the same key twice
   sequentially → 2 grants?
3. **Negative / zero / decimal**: `quantity: -1`, `0`, `0.001`, `99999999`, currency `R$ 0.01`,
   rounding on split (round each line vs round the total). Negative credit that *adds* to the
   wallet is the classic (Upserve/Zomato).
4. **Coupon / promotion stacking**: apply an expired/other-tenant/other-plan coupon, stack
   "one per user" + "one per order", concurrency on the same coupon, coupon on a discounted price.
5. **Refund / cancellation abuse**: refund twice, cancel after use, partial-refund keeps the
   entitlement, downgrade keeps the old quota, race between gateway webhook and user cancel.
6. **Quota/seat edge**: seat count off-by-one (reserve 0, invite to exactly the limit), plan
   downgrade leaves the higher quota in effect, a race creates N seats on a 1-seat plan.

## 3. Webhook side (the money that arrives by HTTP)

- HMAC verified on the **raw body** (not parsed JSON), constant-time compare, with anti-replay
  (timestamp / event id).
- **amount + currency + order id** checked against the DB before granting anything
  (`payment_mismatch` is the event name).
- Duplicate delivery is **expected**: the handler must be idempotent by provider event id.
- Rejected events must not be retried forever without an alert.
- See also `webhook-hmac-replay` (same file family, same proof).

## 4. Fix recipe

- A unique constraint (or `SELECT … FOR UPDATE` / `UPDATE … WHERE status='pending'`) *inside*
  the DB transaction; never "check then write" without a lock.
- Idempotency key table: `(key, scope)` unique, written in the same transaction as the effect.
- Validate quantity with a typed schema: integer ≥ 1, currency in minor units (integer cents).
- Re-check ownership/plan/coupon state inside the transaction (TOCTOU).
- Enforce quota at the DB (count or a column), re-derive it on plan change.

## The proof

A two-column table: request (concurrent, 2 users, before/after) and expected vs actual balance.
For a race, the proof is `N` successful responses + `N` grants (when only 1 was allowed), or a
response saying "already used" without the balance changing. For a negative, the proof is the
wallet going **up**.

## Gotchas

- A gateway can deliver the webhook *before* the browser redirect returns — your "pending"
  flow must still be idempotent.
- Decimal currency: `0.1 + 0.2` in float; use integer cents.
- `Idempotency-Key` in a header is often ignored by the handler unless you show it is used.
- A test that passes with one request proves nothing for a race: run at least 20 in parallel.
- Concurrency on a single-node dev DB hides the real latency; test against staging.
