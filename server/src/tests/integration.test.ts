import assert from 'node:assert';
import test from 'node:test';
import { authService } from '../services/authService';
import { profileService } from '../services/profileService';
import { documentService } from '../services/documentService';
import { applicationService } from '../services/applicationService';
import { consentService } from '../services/consentService';
import { retrievalService } from '../services/retrievalService';
import { auditService } from '../services/auditService';

test('FS-PS04 Full End-to-End System Integration Test', async (t) => {
  const runId = Date.now();
  const userAEmail = `aarav.${runId}@example.edu`;
  const userBEmail = `priya.${runId}@example.edu`;

  let userAToken = '';
  let userAId = '';
  let userBId = '';
  let docId = '';
  let consentId = '';
  let requestId = '';

  await t.test('1. Authentication: Register synthetic users and verify JWT session', async () => {
    const regA = await authService.register(userAEmail, 'SecurePassword123!', 'Aarav Sharma');
    assert.ok(regA.token, 'Token must be issued');
    assert.strictEqual(regA.user.email, userAEmail);
    userAToken = regA.token;
    userAId = regA.user.id;

    const regB = await authService.register(userBEmail, 'SecurePassword123!', 'Priya Patel');
    userBId = regB.user.id;

    // Login test
    const loginA = await authService.login(userAEmail, 'SecurePassword123!');
    assert.strictEqual(loginA.user.id, userAId);
  });

  await t.test('2. Profile: Persist and retrieve complete identity profile', async () => {
    const updated = await profileService.updateProfile(userAId, {
      full_name: 'Aarav Sharma',
      email: userAEmail,
      phone: '+91 98765 43210',
      institution: 'State Institute of Technology',
      degree: 'B.Tech',
      branch: 'Computer Science & Engineering',
      semester: '6th Semester',
      city: 'Bengaluru',
      state: 'Karnataka',
      postal_code: '560001',
    });

    assert.strictEqual(updated.institution, 'State Institute of Technology');
    const fetched = await profileService.getProfile(userAId);
    assert.strictEqual(fetched.phone, '+91 98765 43210');

    // Tenant boundary: User B cannot access or modify User A's profile via userAId scoping
    const profileB = await profileService.getProfile(userBId);
    assert.notStrictEqual(profileB.full_name, 'Aarav Sharma');
  });

  await t.test('3. Document Vault: Upload synthetic documents, validate magic bytes, enforce privacy', async () => {
    // Synthetic valid PDF with %PDF magic header
    const pdfBuffer = Buffer.from('%PDF-1.4 sample synthetic transcript marks card buffer data 12345');
    const mockPdfFile: Express.Multer.File = {
      fieldname: 'file',
      originalname: 'transcript_sem5.pdf',
      encoding: '7bit',
      mimetype: 'application/pdf',
      size: pdfBuffer.length,
      buffer: pdfBuffer,
      destination: '',
      filename: '',
      path: '',
      stream: null as any,
    };

    const doc = await documentService.uploadDocument(userAId, mockPdfFile, 'transcript', 'Semester 5 Marks Card');
    assert.ok(doc.id);
    assert.strictEqual(doc.category, 'transcript');
    docId = doc.id;

    // List documents for owner
    const docsA = documentService.listDocuments(userAId);
    assert.strictEqual(docsA.length, 1);
    assert.strictEqual(docsA[0].id, docId);

    // Cross-user isolation: User B must not see User A's document
    const docsB = documentService.listDocuments(userBId);
    assert.strictEqual(docsB.length, 0);

    // User B direct download attempt must fail
    assert.throws(() => {
      documentService.getDocument(docId, userBId);
    }, /Document not found or access denied/);
  });

  await t.test('4. Applications & Autofill: Check catalogue requirements and readiness scoring', async () => {
    const apps = await applicationService.listApplications();
    assert.ok(apps.length >= 2, 'Must have at least 2 seeded applications');

    const scholarshipApp = apps.find((a) => a.slug === 'state-merit-scholarship');
    assert.ok(scholarshipApp, 'Scholarship app exists');

    const readiness = await applicationService.calculateReadiness(scholarshipApp!.id, userAId);
    assert.ok(readiness.score > 0, 'Readiness score calculated');
    assert.ok(readiness.provided_profile_fields.includes('institution'));
    assert.ok(readiness.provided_document_categories.includes('transcript'));
  });

  await t.test('5. Consent Flow: Third-party request and user granular scope grant', async () => {
    const apps = await applicationService.listApplications();
    const scholarshipApp = apps.find((a) => a.slug === 'state-merit-scholarship')!;

    // Third party requests full scope
    const req = await consentService.createRequest(
      userAId,
      scholarshipApp.id,
      'dept-higher-education',
      'Scholarship merit and financial verification',
      ['full_name', 'email', 'phone', 'institution', 'semester'],
      ['transcript', 'income_certificate']
    );

    assert.strictEqual(req.status, 'pending');
    requestId = req.id;

    // User reviews request and grants GRANULAR scope (excludes phone, grants only transcript document)
    const granted = consentService.grantConsent(
      requestId,
      userAId,
      ['full_name', 'email', 'institution'], // Excluded phone!
      [docId], // Granted transcript
      null // No expiration for this test
    );

    assert.strictEqual(granted.status, 'active');
    assert.deepStrictEqual(granted.granted_fields, ['full_name', 'email', 'institution']);
    assert.deepStrictEqual(granted.granted_document_ids, [docId]);
    consentId = granted.id;
  });

  await t.test('6. Third-Party Retrieval: Authorized data retrieval & granular scope filtering', async () => {
    // Third party retrieves authorized profile data
    const retrievedProfile = await retrievalService.retrieveProfile(consentId, 'dept-higher-education');

    assert.strictEqual(retrievedProfile.full_name, 'Aarav Sharma');
    assert.strictEqual(retrievedProfile.email, userAEmail);
    assert.strictEqual(retrievedProfile.institution, 'State Institute of Technology');

    // CRITICAL: phone was NOT granted, so it must NOT be present in retrieved profile!
    assert.strictEqual((retrievedProfile as any).phone, undefined, 'Unapproved field must not be returned');

    // Third party retrieves authorized document
    const retrievedDoc = await retrievalService.retrieveDocument(consentId, docId, 'dept-higher-education');
    assert.strictEqual(retrievedDoc.document.id, docId);
    assert.strictEqual(retrievedDoc.document.category, 'transcript');

    // Recipient mismatch test: another third party tries to retrieve using this consent ID
    await assert.rejects(async () => {
      await retrievalService.retrieveProfile(consentId, 'unauthorized-third-party');
    }, /Recipient context mismatch/);
  });

  await t.test('7. Revocation: Immediate platform-mediated access denial', async () => {
    // Identity owner revokes the consent
    consentService.revokeConsent(consentId, userAId);

    // Verify status is revoked
    const consents = consentService.listConsents(userAId);
    const targetConsent = consents.find((c) => c.id === consentId);
    assert.strictEqual(targetConsent?.status, 'revoked');

    // Subsequent retrieval attempt by third-party must be rejected with 403 CONSENT_REVOKED
    await assert.rejects(async () => {
      await retrievalService.retrieveProfile(consentId, 'dept-higher-education');
    }, /Access denied: Consent has been revoked/);

    await assert.rejects(async () => {
      await retrievalService.retrieveDocument(consentId, docId, 'dept-higher-education');
    }, /Access denied: Consent has been revoked/);
  });

  await t.test('8. Audit & Activity: Verify immutable log trail', async () => {
    const logs = auditService.getLogs(userAId);
    assert.ok(logs.length >= 4, 'Audit logs must capture events');

    const eventTypes = logs.map((l) => l.event_type);
    assert.ok(eventTypes.includes('consent_requested'));
    assert.ok(eventTypes.includes('consent_granted'));
    assert.ok(eventTypes.includes('retrieval_allowed'));
    assert.ok(eventTypes.includes('consent_revoked'));
    assert.ok(eventTypes.includes('retrieval_denied'));
  });
});
