import { v4 as uuidv4 } from 'uuid';
import { consentRepository } from '../repositories/consentRepository';
import { applicationRepository } from '../repositories/applicationRepository';
import { documentRepository } from '../repositories/documentRepository';
import { auditRepository } from '../repositories/auditRepository';
import { ConsentRequest, ConsentRecord } from '@unified-vault/shared';

export class ConsentService {
  public async createRequest(
    ownerId: string,
    applicationId: string,
    recipientId: string,
    purpose: string,
    requestedFields: string[],
    requestedDocumentCategories: string[]
  ): Promise<ConsentRequest> {
    const app = await applicationRepository.findById(applicationId);
    if (!app) {
      const error: any = new Error('Invalid application ID');
      error.status = 400;
      error.code = 'INVALID_APPLICATION';
      throw error;
    }

    const requestId = uuidv4();
    const now = new Date().toISOString();

    const requestRecord: ConsentRequest = {
      id: requestId,
      owner_id: ownerId,
      application_id: app.id,
      recipient_id: recipientId,
      purpose,
      status: 'pending',
      created_at: now,
      updated_at: now,
      requested_fields: requestedFields,
      requested_document_categories: requestedDocumentCategories,
    };

    const created = consentRepository.createRequest(
      requestRecord,
      requestedFields,
      requestedDocumentCategories
    );

    auditRepository.log({
      id: uuidv4(),
      owner_id: ownerId,
      recipient_id: recipientId,
      application_id: app.id,
      event_type: 'consent_requested',
      resource_type: 'consent_request',
      resource_id: requestId,
      outcome: 'success',
      reason: `Recipient '${recipientId}' requested access for purpose: ${purpose}`,
      created_at: now,
    });

    return created;
  }

  public getRequest(requestId: string, currentUserId: string): ConsentRequest {
    const req = consentRepository.findRequestById(requestId);
    if (!req) {
      const error: any = new Error('Consent request not found');
      error.status = 404;
      error.code = 'REQUEST_NOT_FOUND';
      throw error;
    }

    // Must be requested for current user or demo recipient
    if (req.owner_id !== currentUserId && req.recipient_id !== currentUserId) {
      const error: any = new Error('Unauthorized to view this consent request');
      error.status = 403;
      error.code = 'ACCESS_DENIED';
      throw error;
    }

    return req;
  }

  public grantConsent(
    requestId: string,
    ownerId: string,
    selectedFields: string[],
    selectedDocumentIds: string[],
    expiresAt?: string | null
  ): ConsentRecord {
    const req = this.getRequest(requestId, ownerId);

    if (req.owner_id !== ownerId) {
      const error: any = new Error('Only the identity owner can grant consent');
      error.status = 403;
      error.code = 'OWNER_MISMATCH';
      throw error;
    }

    if (req.status !== 'pending') {
      const error: any = new Error(`Cannot grant consent on request with status '${req.status}'`);
      error.status = 400;
      error.code = 'INVALID_REQUEST_STATUS';
      throw error;
    }

    // Verify all selected document IDs actually belong to the owner
    const userDocs = documentRepository.findByOwnerId(ownerId);
    const userDocIds = new Set(userDocs.map((d) => d.id));
    for (const docId of selectedDocumentIds) {
      if (!userDocIds.has(docId)) {
        const error: any = new Error(`Document ID '${docId}' does not belong to the authenticated owner`);
        error.status = 403;
        error.code = 'DOCUMENT_OWNERSHIP_MISMATCH';
        throw error;
      }
    }

    const consentId = uuidv4();
    const now = new Date().toISOString();

    const consent: ConsentRecord = {
      id: consentId,
      owner_id: ownerId,
      application_id: req.application_id,
      recipient_id: req.recipient_id,
      consent_request_id: req.id,
      purpose: req.purpose,
      status: 'active',
      granted_at: now,
      expires_at: expiresAt || null,
      revoked_at: null,
      created_at: now,
      updated_at: now,
      granted_fields: selectedFields,
      granted_document_ids: selectedDocumentIds,
    };

    const created = consentRepository.createConsent(consent, selectedFields, selectedDocumentIds);
    consentRepository.updateRequestStatus(requestId, 'granted');

    auditRepository.log({
      id: uuidv4(),
      owner_id: ownerId,
      recipient_id: req.recipient_id,
      application_id: req.application_id,
      consent_id: consentId,
      event_type: 'consent_granted',
      resource_type: 'consent',
      resource_id: consentId,
      outcome: 'success',
      reason: `User granted ${selectedFields.length} fields and ${selectedDocumentIds.length} documents`,
      created_at: now,
    });

    return created;
  }

  public denyConsent(requestId: string, ownerId: string): void {
    const req = this.getRequest(requestId, ownerId);

    if (req.owner_id !== ownerId) {
      const error: any = new Error('Only the identity owner can deny consent');
      error.status = 403;
      error.code = 'OWNER_MISMATCH';
      throw error;
    }

    if (req.status !== 'pending') {
      const error: any = new Error(`Cannot deny request with status '${req.status}'`);
      error.status = 400;
      error.code = 'INVALID_REQUEST_STATUS';
      throw error;
    }

    consentRepository.updateRequestStatus(requestId, 'denied');

    auditRepository.log({
      id: uuidv4(),
      owner_id: ownerId,
      recipient_id: req.recipient_id,
      application_id: req.application_id,
      event_type: 'consent_denied',
      resource_type: 'consent_request',
      resource_id: requestId,
      outcome: 'denied',
      reason: 'User denied the consent request',
      created_at: new Date().toISOString(),
    });
  }

  public listConsents(ownerId: string): ConsentRecord[] {
    const list = consentRepository.findConsentsByOwner(ownerId);
    const now = new Date();

    // Check expiry
    return list.map((c) => {
      if (c.status === 'active' && c.expires_at) {
        if (new Date(c.expires_at) <= now) {
          return { ...c, status: 'expired' };
        }
      }
      return c;
    });
  }

  public revokeConsent(consentId: string, ownerId: string): void {
    const consent = consentRepository.findConsentById(consentId);
    if (!consent) {
      const error: any = new Error('Consent record not found');
      error.status = 404;
      error.code = 'CONSENT_NOT_FOUND';
      throw error;
    }

    if (consent.owner_id !== ownerId) {
      const error: any = new Error('Unauthorized to revoke this consent');
      error.status = 403;
      error.code = 'ACCESS_DENIED';
      throw error;
    }

    const success = consentRepository.revokeConsent(consentId, ownerId);
    if (success) {
      auditRepository.log({
        id: uuidv4(),
        owner_id: ownerId,
        recipient_id: consent.recipient_id,
        application_id: consent.application_id,
        consent_id: consentId,
        event_type: 'consent_revoked',
        resource_type: 'consent',
        resource_id: consentId,
        outcome: 'success',
        reason: 'User revoked platform consent access',
        created_at: new Date().toISOString(),
      });
    }
  }
}

export const consentService = new ConsentService();
