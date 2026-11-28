import { Response, NextFunction } from 'express';
import { consentService } from '../services/consentService';
import { AuthenticatedRequest } from '../types';

export class ConsentController {
  public async createRequest(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
    try {
      const { application_id, recipient_id, purpose, requested_fields, requested_document_categories } = req.body;
      const owner_id = req.user!.id;

      if (!application_id || !recipient_id || !purpose) {
        res.status(400).json({
          error: { code: 'VALIDATION_ERROR', message: 'application_id, recipient_id, and purpose are required' },
        });
        return;
      }

      const request = await consentService.createRequest(
        owner_id,
        application_id,
        recipient_id,
        purpose,
        requested_fields || [],
        requested_document_categories || []
      );

      res.status(201).json({
        data: { request },
      });
    } catch (err) {
      next(err);
    }
  }

  public getRequest(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
    try {
      const { id } = req.params;
      const request = consentService.getRequest(id, req.user!.id);
      res.status(200).json({
        data: { request },
      });
    } catch (err) {
      next(err);
    }
  }

  public grant(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
    try {
      const { id } = req.params;
      const { selected_fields, selected_document_ids, expires_at } = req.body;

      const consent = consentService.grantConsent(
        id,
        req.user!.id,
        selected_fields || [],
        selected_document_ids || [],
        expires_at
      );

      res.status(200).json({
        data: { consent },
      });
    } catch (err) {
      next(err);
    }
  }

  public deny(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
    try {
      const { id } = req.params;
      consentService.denyConsent(id, req.user!.id);
      res.status(200).json({
        data: { success: true, message: 'Consent request denied' },
      });
    } catch (err) {
      next(err);
    }
  }

  public listConsents(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
    try {
      const consents = consentService.listConsents(req.user!.id);
      res.status(200).json({
        data: { consents },
      });
    } catch (err) {
      next(err);
    }
  }

  public revoke(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
    try {
      const { id } = req.params;
      consentService.revokeConsent(id, req.user!.id);
      res.status(200).json({
        data: { success: true, message: 'Consent successfully revoked' },
      });
    } catch (err) {
      next(err);
    }
  }
}

export const consentController = new ConsentController();
