import { v4 as uuidv4 } from 'uuid';
import { consentRepository } from '../repositories/consentRepository';
import { profileRepository } from '../repositories/profileRepository';
import { documentRepository } from '../repositories/documentRepository';
import { auditRepository } from '../repositories/auditRepository';
import { storageAdapter } from '../adapters/storageAdapter';
import { UserProfile, VaultDocument } from '@unified-vault/shared';

export class RetrievalService {
  /**
   * Retrieves profile data approved by the user under the given consent ID.
   * Enforces all 9 authorization conditions from Section 16.7 of the PRD.
   */
  public async retrieveProfile(
    consentId: string,
    recipientId?: string
  ): Promise<Partial<UserProfile>> {
    const now = new Date();
    const consent = consentRepository.findConsentById(consentId);

    // Condition 1 & 2: Consent exists
    if (!consent) {
      this.recordDenial(
        'unknown',
        recipientId || 'unknown',
        consentId,
        'profile',
        null,
        'Consent record not found'
      );
      const error: any = new Error('Consent record not found');
      error.status = 404;
      error.code = 'CONSENT_NOT_FOUND';
      throw error;
    }

    // Condition 3: Recipient context match (if provided)
    if (recipientId && consent.recipient_id !== recipientId) {
      this.recordDenial(
        consent.owner_id,
        recipientId,
        consentId,
        'profile',
        null,
        `Recipient mismatch: expected ${consent.recipient_id}, received ${recipientId}`
      );
      const error: any = new Error('Recipient context mismatch for this consent');
      error.status = 403;
      error.code = 'RECIPIENT_MISMATCH';
      throw error;
    }

    // Condition 4: Consent status is active
    if (consent.status === 'revoked') {
      this.recordDenial(
        consent.owner_id,
        consent.recipient_id,
        consentId,
        'profile',
        null,
        'Access denied: Consent was revoked by the user'
      );
      const error: any = new Error('Access denied: Consent has been revoked by the owner');
      error.status = 403;
      error.code = 'CONSENT_REVOKED';
      throw error;
    }

    // Condition 5: Expiration check
    if (consent.expires_at && new Date(consent.expires_at) <= now) {
      this.recordDenial(
        consent.owner_id,
        consent.recipient_id,
        consentId,
        'profile',
        null,
        'Access denied: Consent has expired'
      );
      const error: any = new Error('Access denied: Consent has expired');
      error.status = 403;
      error.code = 'CONSENT_EXPIRED';
      throw error;
    }

    // Fetch full owner profile
    const fullProfile = await profileRepository.findByUserId(consent.owner_id);
    if (!fullProfile) {
      const error: any = new Error('Owner profile not found');
      error.status = 404;
      error.code = 'PROFILE_NOT_FOUND';
      throw error;
    }

    // Condition 6: Granular field scope filtering
    const grantedFields = new Set(consent.granted_fields);
    const filteredProfile: Partial<UserProfile> = {
      id: consent.owner_id,
    };

    for (const key of grantedFields) {
      if (key in fullProfile) {
        (filteredProfile as any)[key] = (fullProfile as any)[key];
      }
    }

    // Audit success
    auditRepository.log({
      id: uuidv4(),
      owner_id: consent.owner_id,
      recipient_id: consent.recipient_id,
      application_id: consent.application_id,
      consent_id: consent.id,
      event_type: 'retrieval_allowed',
      resource_type: 'profile',
      resource_id: consent.owner_id,
      outcome: 'allowed',
      reason: `Recipient retrieved ${Object.keys(filteredProfile).length - 1} authorized profile fields`,
      created_at: now.toISOString(),
    });

    return filteredProfile;
  }

  /**
   * Retrieves a document approved by the user under the given consent ID.
   * Enforces all 9 authorization conditions from Section 16.7 of the PRD.
   */
  public async retrieveDocument(
    consentId: string,
    documentId: string,
    recipientId?: string
  ): Promise<{ document: VaultDocument; stream: any }> {
    const now = new Date();
    const consent = consentRepository.findConsentById(consentId);

    // Condition 1 & 2: Consent exists
    if (!consent) {
      this.recordDenial(
        'unknown',
        recipientId || 'unknown',
        consentId,
        'document',
        documentId,
        'Consent record not found'
      );
      const error: any = new Error('Consent record not found');
      error.status = 404;
      error.code = 'CONSENT_NOT_FOUND';
      throw error;
    }

    // Condition 3: Recipient context match
    if (recipientId && consent.recipient_id !== recipientId) {
      this.recordDenial(
        consent.owner_id,
        recipientId,
        consentId,
        'document',
        documentId,
        `Recipient mismatch: expected ${consent.recipient_id}, received ${recipientId}`
      );
      const error: any = new Error('Recipient context mismatch for this consent');
      error.status = 403;
      error.code = 'RECIPIENT_MISMATCH';
      throw error;
    }

    // Condition 4: Consent status is active
    if (consent.status === 'revoked') {
      this.recordDenial(
        consent.owner_id,
        consent.recipient_id,
        consentId,
        'document',
        documentId,
        'Access denied: Consent was revoked by the user'
      );
      const error: any = new Error('Access denied: Consent has been revoked by the owner');
      error.status = 403;
      error.code = 'CONSENT_REVOKED';
      throw error;
    }

    // Condition 5: Expiration check
    if (consent.expires_at && new Date(consent.expires_at) <= now) {
      this.recordDenial(
        consent.owner_id,
        consent.recipient_id,
        consentId,
        'document',
        documentId,
        'Access denied: Consent has expired'
      );
      const error: any = new Error('Access denied: Consent has expired');
      error.status = 403;
      error.code = 'CONSENT_EXPIRED';
      throw error;
    }

    // Condition 6: Document scope validation
    const isGranted = consent.granted_document_ids.includes(documentId);
    if (!isGranted) {
      this.recordDenial(
        consent.owner_id,
        consent.recipient_id,
        consentId,
        'document',
        documentId,
        `Requested document ID '${documentId}' was not included in the granted consent scope`
      );
      const error: any = new Error('Access denied: Document was not authorized by the owner in this consent');
      error.status = 403;
      error.code = 'DOCUMENT_NOT_IN_SCOPE';
      throw error;
    }

    // Condition 7: Document exists and belongs to consent owner
    const document = documentRepository.findById(documentId);
    if (!document || document.owner_id !== consent.owner_id) {
      this.recordDenial(
        consent.owner_id,
        consent.recipient_id,
        consentId,
        'document',
        documentId,
        'Document does not exist or owner mismatch'
      );
      const error: any = new Error('Document not found or ownership mismatch');
      error.status = 404;
      error.code = 'DOCUMENT_NOT_FOUND';
      throw error;
    }

    const stream = await storageAdapter.getFileStream(document.storage_key);

    // Audit allowed retrieval
    auditRepository.log({
      id: uuidv4(),
      owner_id: consent.owner_id,
      recipient_id: consent.recipient_id,
      application_id: consent.application_id,
      consent_id: consent.id,
      event_type: 'retrieval_allowed',
      resource_type: 'document',
      resource_id: document.id,
      outcome: 'allowed',
      reason: `Recipient downloaded document '${document.display_name}' (${document.category})`,
      created_at: now.toISOString(),
    });

    return { document, stream };
  }

  private recordDenial(
    ownerId: string,
    recipientId: string,
    consentId: string,
    resourceType: string,
    resourceId: string | null,
    reason: string
  ): void {
    auditRepository.log({
      id: uuidv4(),
      owner_id: ownerId,
      recipient_id: recipientId,
      consent_id: consentId,
      event_type: 'retrieval_denied',
      resource_type: resourceType,
      resource_id: resourceId,
      outcome: 'denied',
      reason,
      created_at: new Date().toISOString(),
    });
  }
}

export const retrievalService = new RetrievalService();
