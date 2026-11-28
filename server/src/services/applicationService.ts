import { applicationRepository } from '../repositories/applicationRepository';
import { profileRepository } from '../repositories/profileRepository';
import { documentRepository } from '../repositories/documentRepository';
import { DemoApplication, ApplicationReadiness } from '@unified-vault/shared';

export class ApplicationService {
  public async listApplications(): Promise<DemoApplication[]> {
    return await applicationRepository.findAll();
  }

  public async getApplication(id: string): Promise<DemoApplication> {
    const app = await applicationRepository.findById(id);
    if (!app) {
      const error: any = new Error('Application not found');
      error.status = 404;
      error.code = 'APPLICATION_NOT_FOUND';
      throw error;
    }
    return app;
  }

  public async calculateReadiness(applicationId: string, userId: string): Promise<ApplicationReadiness> {
    const app = await this.getApplication(applicationId);
    const profile = await profileRepository.findByUserId(userId);
    const documents = documentRepository.findByOwnerId(userId);

    const requirements = app.requirements || [];
    const profileReqs = requirements.filter((r) => r.requirement_type === 'profile_field' && r.required);
    const docReqs = requirements.filter((r) => r.requirement_type === 'document_category' && r.required);

    const missing_profile_fields: string[] = [];
    const provided_profile_fields: string[] = [];

    profileReqs.forEach((req) => {
      const val = profile ? (profile as any)[req.requirement_key] : null;
      if (val && typeof val === 'string' && val.trim().length > 0) {
        provided_profile_fields.push(req.requirement_key);
      } else {
        missing_profile_fields.push(req.requirement_key);
      }
    });

    const missing_document_categories: string[] = [];
    const provided_document_categories: string[] = [];

    docReqs.forEach((req) => {
      const hasDoc = documents.some((d) => d.category === req.requirement_key);
      if (hasDoc) {
        provided_document_categories.push(req.requirement_key);
      } else {
        missing_document_categories.push(req.requirement_key);
      }
    });

    const totalRequired = profileReqs.length + docReqs.length;
    const totalProvided = provided_profile_fields.length + provided_document_categories.length;
    const score = totalRequired > 0 ? Math.round((totalProvided / totalRequired) * 100) : 100;
    const is_ready = missing_profile_fields.length === 0 && missing_document_categories.length === 0;

    return {
      application_id: app.id,
      is_ready,
      score,
      missing_profile_fields,
      provided_profile_fields,
      missing_document_categories,
      provided_document_categories,
    };
  }
}

export const applicationService = new ApplicationService();
