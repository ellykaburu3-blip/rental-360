/**
 * Security Rules Verification Suite for KODI360 ("Dirty Dozen" Payloads)
 * Documents expected PERMISSION_DENIED outcomes against DRAFT_firestore.rules.
 */

export interface SecurityTestCase {
  id: number;
  name: string;
  collection: string;
  operation: 'get' | 'list' | 'create' | 'update' | 'delete';
  expected: 'PERMISSION_DENIED';
  reason: string;
  payload: Record<string, unknown>;
}

export const DIRTY_DOZEN_PAYLOADS: SecurityTestCase[] = [
  {
    id: 1,
    name: 'Privilege Escalation on User Profile',
    collection: 'users/attackerUid',
    operation: 'create',
    expected: 'PERMISSION_DENIED',
    reason: 'role must be in ["landlord", "tenant"]',
    payload: { uid: 'attackerUid', displayName: 'Eve', role: 'admin', currency: 'KES' },
  },
  {
    id: 2,
    name: 'Cross-User PII Read',
    collection: 'users/victimUid/private/info',
    operation: 'get',
    expected: 'PERMISSION_DENIED',
    reason: 'isOwner(userId) fails for non-owner non-admin',
    payload: { actorUid: 'attackerUid' },
  },
  {
    id: 3,
    name: 'Identity Spoofing on Property Create',
    collection: 'properties/prop1',
    operation: 'create',
    expected: 'PERMISSION_DENIED',
    reason: 'incoming().landlordId must equal request.auth.uid',
    payload: { landlordId: 'victimUid', name: 'Spoof Court' },
  },
  {
    id: 4,
    name: 'Orphaned Room Write',
    collection: 'rooms/room1',
    operation: 'create',
    expected: 'PERMISSION_DENIED',
    reason: 'exists(/properties/nonexistent) fails',
    payload: { landlordId: 'attackerUid', propertyId: 'nonexistent', roomNumber: 'A1' },
  },
  {
    id: 5,
    name: 'Shadow Ghost Field Injection',
    collection: 'properties/prop2',
    operation: 'create',
    expected: 'PERMISSION_DENIED',
    reason: 'keys().hasOnly(...) rejects unallowed field isVerified',
    payload: { landlordId: 'attackerUid', name: 'Villa', isVerified: true },
  },
  {
    id: 6,
    name: 'Client Timestamp Forgery',
    collection: 'properties/prop3',
    operation: 'create',
    expected: 'PERMISSION_DENIED',
    reason: 'createdAt == request.time rejects backdated timestamps',
    payload: { landlordId: 'attackerUid', createdAt: '2020-01-01T00:00:00Z' },
  },
  {
    id: 7,
    name: 'Immortal Field Mutation on Room Update',
    collection: 'rooms/room1',
    operation: 'update',
    expected: 'PERMISSION_DENIED',
    reason: 'affectedKeys().hasOnly(...) and propertyId immutability block propertyId swap',
    payload: { propertyId: 'anotherPropertyId' },
  },
  {
    id: 8,
    name: 'Unverified Email Spoofing on Tenancy List',
    collection: 'tenancies',
    operation: 'list',
    expected: 'PERMISSION_DENIED',
    reason: 'email_verified == true required for tenantEmail match',
    payload: { email: 'tenant@example.com', email_verified: false },
  },
  {
    id: 9,
    name: 'Blanket Collection Scraping on Properties',
    collection: 'properties',
    operation: 'list',
    expected: 'PERMISSION_DENIED',
    reason: 'allow list requires resource.data.landlordId == request.auth.uid',
    payload: { queryFilter: 'none' },
  },
  {
    id: 10,
    name: 'Terminal State Bypass on Paid Payment',
    collection: 'payments/pay1',
    operation: 'update',
    expected: 'PERMISSION_DENIED',
    reason: 'existing().status != "paid" locks settled payments for non-admins',
    payload: { amount: 1 },
  },
  {
    id: 11,
    name: 'Resource Exhaustion / 1MB ID Injection',
    collection: 'properties/' + 'A'.repeat(500),
    operation: 'create',
    expected: 'PERMISSION_DENIED',
    reason: 'isValidId(propertyId) rejects IDs > 128 chars',
    payload: { name: 'Oversized' },
  },
  {
    id: 12,
    name: 'Cross-Tenant Payment Forgery',
    collection: 'payments/pay2',
    operation: 'create',
    expected: 'PERMISSION_DENIED',
    reason: 'get(tenancies/tenancyId) denies tenant creating payment on another tenant lease',
    payload: { tenancyId: 'victimTenancyId', amount: 15000 },
  },
];
