# Firestore Security Specification

## 1. Data Invariants
1. Every document in `/lost_items/{itemId}` must belong to a verified authenticated user (`ownerId == request.auth.uid` and `request.auth.token.email_verified == true`).
2. Newly created lost items must always initialize with `status == "보관중"`, strict key allowlist (`name`, `category`, `location`, `status`, `registeredDate`, `ownerId`, `createdAt`, `updatedAt`), and server-verified timestamps (`createdAt == request.time`, `updatedAt == request.time`).
3. Updates are strictly action-scoped to transitioning `status` from `"보관중"` to `"반환 완료"` (`affectedKeys().hasOnly(['status', 'updatedAt'])`), with `ownerId` and `createdAt` immutable and `updatedAt == request.time`.
4. Once `status` reaches `"반환 완료"`, terminal state locking prevents any further updates.
5. `list` queries are strictly bound on the server via `existing().ownerId == request.auth.uid`, preventing cross-user scraping.

## 2. The "Dirty Dozen" Adversarial Payloads
1. **Unauthenticated Create**: Missing `request.auth` -> `PERMISSION_DENIED`.
2. **Unverified Email Create**: `email_verified: false` -> `PERMISSION_DENIED`.
3. **Identity Spoofing**: `ownerId: "victim-uid"` when `auth.uid == "attacker-uid"` -> `PERMISSION_DENIED`.
4. **Shadow / Ghost Field Injection**: Adding `{ isAdmin: true }` on create -> `PERMISSION_DENIED`.
5. **State Shortcutting on Create**: Creating item directly with `status: "반환 완료"` -> `PERMISSION_DENIED`.
6. **Client Timestamp Forgery**: Providing custom past/future `createdAt` instead of `request.time` -> `PERMISSION_DENIED`.
7. **ID Poisoning**: Creating `/lost_items/bad$id` or 200-char ID -> `PERMISSION_DENIED`.
8. **Oversized String / Resource Poisoning**: `name` exceeding 100 chars or `category` exceeding 50 chars -> `PERMISSION_DENIED`.
9. **Unauthorized Cross-User Read/List**: Querying `/lost_items` without `ownerId == auth.uid` -> `PERMISSION_DENIED`.
10. **Immutable Field Tampering on Update**: Modifying `name`, `ownerId`, or `createdAt` during update -> `PERMISSION_DENIED`.
11. **Terminal State Reversal**: Updating an item whose existing `status == "반환 완료"` back to `"보관중"` -> `PERMISSION_DENIED`.
12. **Cross-User Delete**: Deleting another user's `/lost_items/{itemId}` -> `PERMISSION_DENIED`.
