---
name: business-logic
author: Bulletdev
description: Business-logic and race-condition abuse - TOCTOU and concurrency (double-spend, balance races), idempotency gaps, coupon/credit/referral abuse, negative and decimal amounts, quantity and workflow-step bypass. The highest-paying, scanner-invisible class. Distilled from profanus-skills-cyber, PayloadsAllTheThings and HackerOne precedent.
---

# Business Logic & Race Conditions

Use this skill against flows that move money, credits, quotas, or state through
multiple steps - scanners do not find these; they come from understanding what
the application is *supposed* to enforce and then breaking the assumption.

**Trigger conditions:** checkout/payment, wallet/balance, coupon/gift-card/
referral, points/credits, quota or rate counters, multi-step wizards
(cart -> pay -> confirm), approval workflows, anything with "apply once"
semantics, file/quantity limits, or a state machine you can drive out of order.

> `references/` holds the concurrency test recipe, the money-handling payload
> set, and the real-world disclosures. Test only in authorised scope, and
> prefer reversible probes (you can refund a test order you created).

---

## 1. Race Conditions (TOCTOU / concurrency)

**Ref:** `references/race-conditions.md`

The classic win: a check and the action it guards are not atomic, so N parallel
requests all pass the check before any of them commits.

```text
# Targets: redeem code, withdraw/transfer, apply coupon, vote/like, claim
# bonus, accept invite, use one-time token, increment/decrement a counter.

Technique: send many identical requests in a tight window.
 - Burp Repeater "send group in parallel" (single-packet attack, HTTP/2)
 - Turbo Intruder: race single-endpoint template
 - ffuf/curl with & (last resort; less precise timing)
```

Single-packet attack (HTTP/2) removes network jitter and is the most reliable
way to prove a race. Look for: balance going below zero, a coupon applied
multiple times, a one-time token used twice, more items than stock.

## 2. Money & Amount Handling

**Ref:** `references/money-handling.md`

```text
# Parameter tampering on price / quantity / currency
price=0            price=-100          price=0.001
quantity=-1        quantity=0          quantity=9999999
amount=1e-2        amount=0x10         amount=1,00   (locale parse)
currency=XXX       currency=BTC        (weakest-currency rounding)

# Integer/float abuse
- negative amount -> refund to attacker / balance increase
- decimal/rounding -> buy for fractions of a cent
- integer overflow on quantity * price
```

Also test: applying a discount after total is computed, reusing a single-use
coupon, stacking coupons, changing the cart after payment authorisation,
replaying the "payment succeeded" callback.

## 3. Workflow & State Bypass

- **Step skipping** - jump straight to the confirmation/fulfilment endpoint
  without completing payment/verification.
- **Forced browsing of later states** - `POST /order/{id}/ship` before pay.
- **Parameter-driven role/plan** - `plan=enterprise`, `role=admin`,
  `is_verified=true` in an update the server trusts.
- **Idempotency gaps** - no idempotency key, or a key the client controls, lets
  a "create once" action run many times (double refund, double payout).
- **Quantity/limit bypass** - per-account limits enforced client-side or per
  request rather than globally.

## 4. Coupon / Credit / Referral Abuse

- Self-referral loops (refer your own new accounts for credit).
- Redeem the same gift card / code across accounts or concurrently (see race).
- Negative-quantity line items to offset a paid item.
- Credit transfer between accounts you control to launder a one-time bonus.

---

## Validation

1. Establish the intended rule (docs, UI limits, normal response).
2. Break it with the minimal change; capture before/after state as evidence.
3. For races, show the invariant violated (balance < 0, count > limit) and the
   number of concurrent requests used.
4. Prefer actions you can reverse; record order/transaction IDs for cleanup.

## Attack Chaining

1. **Coupon race -> stack N discounts -> near-free purchase**
2. **Withdraw race -> balance below zero -> double-spend**
3. **Workflow skip -> unpaid fulfilment -> goods/credit without payment**
4. **Client-controlled idempotency key -> replay payout -> repeated refund**

## Tools

- **Burp Repeater** (parallel group / single-packet attack), **Turbo Intruder**
- **ffuf** / scripted `curl` for coarse concurrency
- The `real-world-disclosures.md` precedent set for each pattern
