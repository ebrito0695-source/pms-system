# M/Y Lady K PMS — Firestore Security Specification

## 1. Data Invariants
1. All operational PMS data lives under `/vessels/{vesselId}` and requires a verified authenticated user (`request.auth != null && request.auth.token.email_verified == true`) who is either the bootstrapped System Admin (`e.brito0695@gmail.com` with `email_verified == true`), an entry in `/admins/{uid}`, or an active member in `/vessels/{vesselId}/members/{uid}`.
2. Document IDs across all collections must match `^[a-zA-Z0-9_\-]+$` and be at most 128 characters.
3. `ownerId` and `createdAt` are immutable after creation; `createdAt` and `updatedAt` must equal `request.time`.
4. `surveyLogs` and `auditLogs` are append-only: non-admins cannot update or delete them.
5. `workOrders` lock further edits once `status == 'Completed'` unless performed by an admin.
6. `members` PII (`email`) is readable only by the member themselves or an admin. Non-admins cannot escalate their own permissions (`manageUsers`, `delete*`, etc.).
7. No unbounded base64 blobs are stored in Firestore; attachment arrays are strictly bounded (`<= 20` items).

## 2. Dirty Dozen Adversarial Payloads
1. Unauthenticated read on `/vessels/my-lady-k/equipment/EQ-1` -> **DENIED**
2. Unverified email admin spoof (`email: 'e.brito0695@gmail.com'`, `email_verified: false`) -> **DENIED**
3. ID poisoning (`areaId` = 200-char string with special chars) -> **DENIED**
4. Shadow/ghost field injection (`isAdmin: true` on `spareParts` create) -> **DENIED**
5. Identity spoofing (`ownerId` set to another UID on `pmsTasks` create) -> **DENIED**
6. Client timestamp spoofing (`createdAt` != `request.time`) -> **DENIED**
7. Self privilege escalation (member updates own `manageUsers: true`) -> **DENIED**
8. Cross-member PII read (non-admin reads another member's `/members/{otherUid}`) -> **DENIED**
9. Audit log tampering (non-admin updates or deletes `/auditLogs/{id}`) -> **DENIED**
10. Terminal state bypass (non-admin edits `workOrders` where `status == 'Completed'`) -> **DENIED**
11. Unbounded array poisoning (`attachments` list with 50 items) -> **DENIED**
12. Value poisoning on update (`quantity` changed to string `"lots"` on `spareParts`) -> **DENIED**
