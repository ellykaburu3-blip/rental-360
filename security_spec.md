# KODI360 Firestore Security Specification (Phase 0)

## 1. Data Invariants
1. **User & PII Isolation**: A user may only read and write their own `/users/{userId}` profile and `/users/{userId}/private/info` PII document. Users cannot elevate themselves to admin.
2. **Property Ownership**: A property belongs strictly to `landlordId == request.auth.uid`. Only the owning landlord (or verified admin) may read, create, update, or delete that property.
3. **Room Integrity**: A room cannot exist without an existing parent property (`exists(/databases/$(database)/documents/properties/$(incoming().propertyId))`) owned by the same `landlordId`. `landlordId`, `propertyId`, and `createdAt` are immutable after creation.
4. **Tenancy Integrity & Terminal Locking**: A tenancy requires existing parent property and room owned by `landlordId`. Only the landlord can create or terminate a tenancy. A tenant can only read tenancies matching their `tenantUid` or verified `tenantEmail` (`email_verified == true`), and may only claim their own `tenantUid` when unassigned. Once `status == 'ended'`, non-admin updates are blocked.
5. **Payment Integrity & Terminal Locking**: A payment requires an existing tenancy matching `landlordId`, `propertyId`, and `roomId`. Tenants may submit payments for their own verified tenancy (`status == 'paid'` or `'pending'`), and landlords may record or verify payments for their tenancies. Once `status == 'paid'`, non-admin updates are locked.
6. **Expense Ownership**: Property expenses require an existing parent property owned by `landlordId` and are readable/writable strictly by that landlord.
7. **Maintenance Ticket Integrity & Terminal Locking**: Maintenance tickets require an existing property and room. Landlords can manage tickets for their properties; tenants can read and create tickets for their active tenancy. Once `status == 'resolved'`, non-admin updates are locked.
8. **Temporal & Size Guarantees**: Every `createdAt` on create and `updatedAt` on create/update must equal `request.time`. All string fields enforce explicit `.size()` bounds; all document IDs match `^[a-zA-Z0-9_\-]+$` and `<= 128` chars.

## 2. The "Dirty Dozen" Attack Payloads
1. **Privilege Escalation on User Profile**: `{ uid: attackerUid, displayName: "Attacker", role: "admin", ... }` -> Rejected (`role` enum only `['landlord', 'tenant']`).
2. **Cross-User PII Read**: Attacker attempts `get(/users/victimUid/private/info)` -> Rejected (`isOwner(userId)` fails).
3. **Identity Spoofing on Property Create**: `{ landlordId: victimUid, name: "Fake", ... }` -> Rejected (`incoming().landlordId == request.auth.uid`).
4. **Orphaned Room Write**: `{ landlordId: attackerUid, propertyId: "nonexistent_prop", ... }` -> Rejected (`exists(properties/propertyId)` fails).
5. **Shadow / Ghost Field Injection**: `{ landlordId: uid, name: "Villa", isVerified: true, ... }` -> Rejected (`hasOnly([...])` blocks `isVerified`).
6. **Timestamp Forgery**: `{ ..., createdAt: "2020-01-01T00:00:00Z" }` -> Rejected (`incoming().createdAt == request.time`).
7. **Immortal Field Mutation**: Updating `room.landlordId` or `room.propertyId` or `room.createdAt` -> Rejected (`affectedKeys().hasOnly(...)` + equality check).
8. **Unverified Email Spoofing on Tenancy List**: User with `email_verified: false` querying tenancies by `tenantEmail` -> Rejected (`email_verified == true` required).
9. **Blanket Collection Scraping**: `list /properties` without `where('landlordId', '==', auth.uid)` -> Rejected (`resource.data.landlordId == request.auth.uid`).
10. **Terminal State Bypass on Paid Receipt**: Updating a `paid` payment's `amount` as non-admin -> Rejected (`existing().status != 'paid'`).
11. **Value Poisoning / 1MB String Exhaustion**: Setting `propertyId` or `roomNumber` or `description` to a 10,000-char string -> Rejected (`isValidId` and `.size()` limits).
12. **Tenant Forging Payment for Another Tenant's Tenancy**: Tenant A creates a payment referencing Tenant B's `tenancyId` -> Rejected (`get(tenancies/tenancyId)` checks `tenantUid` / `tenantEmail`).
